//! Payout tests.
//!
//! Pure tests pin the deterministic instruction and the two-person rule. The
//! database tests use a disposable schema per test (skipped when neither
//! `TEST_DATABASE_URL` nor `DATABASE_URL` is set) and exercise the full
//! plan -> approve -> instruction -> reconcile flow. Nothing here signs or
//! broadcasts; the last test asserts the crate contains no key or provider
//! write surface.

use std::{
    env, fs,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use glyph_pool_payout::{
    app, approve, build_batch_instruction, build_instruction, cancel, issue_instruction,
    next_approval_status, plan_batches, plan_epoch, reconcile, summary, BatchRecipient, Service,
    MAX_BATCH_RECIPIENTS, REQUIRED_APPROVALS,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use tower::ServiceExt;
use uuid::Uuid;

static SCHEMA_COUNTER: AtomicU64 = AtomicU64::new(0);

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

async fn test_pool() -> Option<PgPool> {
    let url = env::var("TEST_DATABASE_URL")
        .or_else(|_| env::var("DATABASE_URL"))
        .ok()?;
    if url.trim().is_empty() {
        return None;
    }
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(url.trim())
        .await
        .ok()?;
    let schema = format!(
        "payout_test_{}_{}",
        std::process::id(),
        SCHEMA_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&admin)
        .await
        .ok()?;
    let options = url
        .trim()
        .parse::<sqlx::postgres::PgConnectOptions>()
        .ok()?
        .options([("search_path", schema)]);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await
        .ok()?;
    for migration in [
        "../../migrations/0001_init.sql",
        "../../migrations/0002_live_index.sql",
        "../../migrations/0004_control_plane.sql",
        "../../migrations/0005_accounting.sql",
        "../../migrations/0008_payout.sql",
        "../../migrations/0012_accounting_metrics.sql",
        "../../migrations/0013_payout_batches.sql",
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(migration);
        let sql = fs::read_to_string(&path).expect("migration exists");
        sqlx::raw_sql(&sql).execute(&pool).await.ok()?;
    }
    admin.close().await;
    Some(pool)
}

struct Seeds {
    epoch: i64,
    worker: Uuid,
    worker_code: String,
    unmapped_worker: Uuid,
    unmapped_worker_code: String,
    alice: String,
    bob: String,
}

/// One closed epoch with a mapped worker owing 1000 QU, an unmapped worker
/// owing 500 QU, two approver accounts, an indexed tick and revenue for the
/// next epoch (which has no close yet).
async fn seed(pool: &PgPool) -> Seeds {
    let epoch = 100i64;
    let worker: Uuid = sqlx::query_scalar(
        "INSERT INTO workers (worker_id, name, version, token_hash)
         VALUES ('worker-alpha', 'alpha', '0.1.0', 'hash-alpha')
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let unmapped_worker: Uuid = sqlx::query_scalar(
        "INSERT INTO workers (worker_id, name, version, token_hash)
         VALUES ('worker-beta', 'beta', '0.1.0', 'hash-beta')
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO payout_recipients (worker_id, recipient, tenant)
         VALUES ($1, 'RECIPIENT-ALPHA', 'tenant-a')",
    )
    .bind(worker)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO pool_accounts (email, username, display_name, role)
         VALUES ('alice@example.com', 'alice', 'Alice', 'admin'),
                ('bob@example.com', 'bob', 'Bob', 'admin')",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO epoch_cycles (
            epoch, status, gross_qu, provider_fee_qu, pool_fee_qu,
            distributable_qu, provider_fee_ppm, pool_fee_ppm, closed_at
         ) VALUES ($1, 'closed', 2000, 120, 24, 1856, 60000, 12000, now())",
    )
    .bind(epoch)
    .execute(pool)
    .await
    .unwrap();
    for (worker_code, amount) in [("worker-alpha", 1000i64), ("worker-beta", 500i64)] {
        let transaction: Uuid = sqlx::query_scalar(
            "INSERT INTO ledger_transactions (epoch, kind, reference)
             VALUES ($1, 'miner_allocation', $2)
             RETURNING id",
        )
        .bind(epoch)
        .bind(format!("test:miner:{worker_code}"))
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO ledger_postings (transaction_id, account, amount)
             VALUES ($1, $2, $3::numeric)",
        )
        .bind(transaction)
        .bind(format!("L:MINER:UNPAID:{worker_code}"))
        .bind(-amount)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query("UPDATE indexer_state SET tick = 555 WHERE singleton")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO revenue_observations
            (epoch, identity, amount_qu, source, reference, confidence, donation_applied)
         VALUES ($1, 'identity-1', 2000, 'test', 'receipt-100', 'final', true)",
    )
    .bind(epoch)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO revenue_observations
            (epoch, identity, amount_qu, source, reference, confidence, donation_applied)
         VALUES ($1, 'identity-2', 700, 'test', 'receipt-101', 'final', true)",
    )
    .bind(epoch + 1)
    .execute(pool)
    .await
    .unwrap();

    Seeds {
        epoch,
        worker,
        worker_code: "worker-alpha".to_owned(),
        unmapped_worker,
        unmapped_worker_code: "worker-beta".to_owned(),
        alice: "alice".to_owned(),
        bob: "bob".to_owned(),
    }
}

async fn intent_id(pool: &PgPool, epoch: i64, worker: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT id FROM payout_intents WHERE epoch = $1 AND worker_id = $2")
        .bind(epoch)
        .bind(worker)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn approve_twice(pool: &PgPool, id: Uuid, seeds: &Seeds) {
    let first = approve(pool, id, &seeds.alice).await.unwrap();
    assert_eq!(first.status, "planned");
    assert_eq!(first.approval_count, 1);
    let second = approve(pool, id, &seeds.bob).await.unwrap();
    assert_eq!(second.status, "approved");
    assert_eq!(second.approval_count, REQUIRED_APPROVALS);
    assert!(second.approved_at.is_some());
}

#[tokio::test]
async fn instruction_is_deterministic_and_contains_no_secret() {
    let id = Uuid::parse_str("018f4f0e-7d5a-7c3b-9a1e-4f2c8d6b1a30").unwrap();
    let first = build_instruction(7, id, "worker-alpha", "RECIPIENT-ALPHA", "1000", 42);
    let second = build_instruction(7, id, "worker-alpha", "RECIPIENT-ALPHA", "1000", 42);
    assert_eq!(first, second);
    assert_eq!(first.instruction_sha256.len(), 64);
    assert!(first
        .instruction_sha256
        .chars()
        .all(|character| character.is_ascii_hexdigit()));
    assert_eq!(first.nonce.len(), 32);
    assert_eq!(first.reference, format!("glyph-pool:payout:7:{id}"));
    assert_eq!(first.denomination, "QU");

    let other_tick = build_instruction(7, id, "worker-alpha", "RECIPIENT-ALPHA", "1000", 43);
    assert_ne!(first.instruction_sha256, other_tick.instruction_sha256);
    let other_amount = build_instruction(7, id, "worker-alpha", "RECIPIENT-ALPHA", "1001", 42);
    assert_ne!(first.instruction_sha256, other_amount.instruction_sha256);
    let other_recipient = build_instruction(7, id, "worker-alpha", "RECIPIENT-BETA", "1000", 42);
    assert_ne!(first.instruction_sha256, other_recipient.instruction_sha256);

    let mut value = serde_json::to_value(&first).unwrap();
    let claimed = value["instruction_sha256"].as_str().unwrap().to_owned();
    value.as_object_mut().unwrap().remove("instruction_sha256");
    let recomputed = sha256_hex(&serde_json::to_vec(&value).unwrap());
    assert_eq!(
        claimed, recomputed,
        "instruction hash is verifiable from the response"
    );
    let object = value.as_object().unwrap();
    for forbidden in [
        "signature",
        "private_key",
        "secret",
        "seed",
        "signed_transaction",
        "glyph_hash",
    ] {
        assert!(
            !object.contains_key(forbidden),
            "instruction must not contain {forbidden}"
        );
    }
    assert_eq!(object["kind"], "qu_transfer");
}

#[tokio::test]
async fn batch_instruction_is_deterministic_and_has_no_secret() {
    let first_id = Uuid::parse_str("018f4f0e-7d5a-7c3b-9a1e-4f2c8d6b1a30").unwrap();
    let second_id = Uuid::parse_str("018f4f0e-7d5a-7c3b-9a1e-4f2c8d6b1a31").unwrap();
    let recipients = vec![
        BatchRecipient {
            intent_id: first_id,
            worker_id: "worker-alpha".to_owned(),
            recipient: "RECIPIENT-ALPHA".to_owned(),
            amount_qu: "10".to_owned(),
        },
        BatchRecipient {
            intent_id: second_id,
            worker_id: "worker-beta".to_owned(),
            recipient: "RECIPIENT-BETA".to_owned(),
            amount_qu: "20".to_owned(),
        },
    ];
    let first = build_batch_instruction(9, 0, 42, "10", recipients.clone()).unwrap();
    let second = build_batch_instruction(9, 0, 42, "10", recipients.clone()).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.kind, "qu_send_many");
    assert_eq!(first.recipient_count, 2);
    assert_eq!(first.total_qu, "30");
    assert_eq!(first.nonce.len(), 32);
    assert_eq!(first.reference, "glyph-pool:payout-batch:9:0");

    let mut value = serde_json::to_value(&first).unwrap();
    let claimed = value["instruction_sha256"].as_str().unwrap().to_owned();
    value.as_object_mut().unwrap().remove("instruction_sha256");
    assert_eq!(claimed, sha256_hex(&serde_json::to_vec(&value).unwrap()));
    let object = value.as_object().unwrap();
    for forbidden in ["signature", "private_key", "secret", "seed"] {
        assert!(!object.contains_key(forbidden));
    }
}

#[tokio::test]
async fn approval_rule_needs_two_distinct_approvals() {
    assert_eq!(REQUIRED_APPROVALS, 2);
    assert_eq!(next_approval_status("planned", 0), None);
    assert_eq!(next_approval_status("planned", 1), None);
    assert_eq!(next_approval_status("planned", 2), Some("approved"));
    assert_eq!(next_approval_status("planned", 3), Some("approved"));
    assert_eq!(next_approval_status("approved", 2), None);
    assert_eq!(next_approval_status("cancelled", 2), None);
    assert_eq!(next_approval_status("instruction_ready", 2), None);
    assert_eq!(next_approval_status("paid", 2), None);
}

async fn call(
    app: Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    approver: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(approver) = approver {
        builder = builder.header("x-approver-id", approver);
    }
    let payload = body.map(|body| body.to_string()).unwrap_or_default();
    let request = builder
        .header("content-type", "application/json")
        .body(Body::from(payload))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn internal_endpoints_require_token_and_database() {
    let no_token = app(Arc::new(Service::new(None, None)));
    let (status, body) = call(
        no_token,
        "POST",
        "/v1/payout/plan",
        None,
        None,
        Some(json!({"epoch": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "payout_token_unconfigured");

    let with_token = Router::clone(&app(Arc::new(Service::new(
        None,
        Some("payout-token".to_owned()),
    ))));
    let (status, _) = call(
        Router::clone(&with_token),
        "POST",
        "/v1/payout/plan",
        None,
        None,
        Some(json!({"epoch": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = call(
        with_token,
        "POST",
        "/v1/payout/plan",
        Some("payout-token"),
        None,
        Some(json!({"epoch": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "database_unavailable");

    let (status, body) = call(
        app(Arc::new(Service::new(None, Some("t".to_owned())))),
        "GET",
        "/v1/payout/status",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "database_unavailable");

    let (status, body) = call(
        app(Arc::new(Service::new(
            None,
            Some("payout-token".to_owned()),
        ))),
        "GET",
        "/v1/payout/00000000-0000-0000-0000-000000000000/instruction",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
}

#[tokio::test]
async fn plan_is_idempotent_and_uses_trusted_mapping() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;

    let dry = plan_epoch(&pool, seeds.epoch, true).await.unwrap();
    assert_eq!(dry.status, "dry_run");
    assert!(dry.dry_run);
    assert_eq!(dry.created, 1);
    assert_eq!(dry.existing, 0);
    assert_eq!(dry.planned_qu, "1000");
    assert_eq!(dry.entries.len(), 1);
    assert_eq!(dry.entries[0].id, None);
    assert_eq!(dry.entries[0].recipient, "RECIPIENT-ALPHA");
    assert_eq!(dry.entries[0].worker_code, seeds.worker_code);
    assert_eq!(dry.excluded.len(), 1);
    assert_eq!(dry.excluded[0].reason, "recipient_mapping_missing");
    assert_eq!(
        dry.excluded[0].worker_id,
        Some(seeds.unmapped_worker),
        "unmapped worker {} is reported",
        seeds.unmapped_worker_code
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM payout_intents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0, "dry run must not insert");

    let first = plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    assert_eq!(first.status, "planned");
    assert_eq!(first.created, 1);
    assert_eq!(first.existing, 0);
    let id = first.entries[0].id.expect("inserted intent has an id");
    assert_eq!(first.entries[0].status, "planned");

    let second = plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    assert_eq!(second.created, 0);
    assert_eq!(second.existing, 1);
    assert_eq!(second.entries.len(), 1);
    assert_eq!(second.entries[0].id, Some(id));
    assert_eq!(second.entries[0].amount_qu, "1000");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM payout_intents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1, "recompute must not duplicate the intent");

    // Changing the trusted recipient after a plan is reported, not applied.
    sqlx::query("UPDATE payout_recipients SET recipient = 'RECIPIENT-NEW' WHERE worker_id = $1")
        .bind(seeds.worker)
        .execute(&pool)
        .await
        .unwrap();
    let third = plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    assert_eq!(third.created, 0);
    assert_eq!(third.existing, 1);
    assert_eq!(third.entries.len(), 1);
    assert_eq!(third.entries[0].recipient, "RECIPIENT-ALPHA");
    let changed = third
        .excluded
        .iter()
        .find(|entry| entry.reason == "recipient_changed_after_plan")
        .expect("recipient change is reported");
    assert_eq!(changed.existing_intent_id, Some(id));
    assert_eq!(
        changed.existing_recipient.as_deref(),
        Some("RECIPIENT-ALPHA")
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM payout_intents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1, "recipient change must not create a second intent");
}

#[tokio::test]
async fn plan_rejects_open_epochs() {
    let Some(pool) = test_pool().await else {
        return;
    };
    seed(&pool).await;
    let error = plan_epoch(&pool, 101, false).await.unwrap_err();
    assert_eq!(error.code(), "epoch_not_closed");
    sqlx::query("UPDATE epoch_cycles SET status = 'mining' WHERE epoch = 100")
        .execute(&pool)
        .await
        .unwrap();
    let error = plan_epoch(&pool, 100, false).await.unwrap_err();
    assert_eq!(error.code(), "epoch_not_closed");
}

#[tokio::test]
async fn approval_requires_two_distinct_pool_accounts() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    let id = intent_id(&pool, seeds.epoch, seeds.worker).await;

    let first = approve(&pool, id, &seeds.alice).await.unwrap();
    assert_eq!(first.status, "planned");
    assert_eq!(first.approval_count, 1);

    let error = approve(&pool, id, &seeds.alice).await.unwrap_err();
    assert_eq!(error.code(), "duplicate_approval");

    // Same account through a different alias is still the same approver.
    let error = approve(&pool, id, "alice@example.com").await.unwrap_err();
    assert_eq!(error.code(), "duplicate_approval");

    let second = approve(&pool, id, &seeds.bob).await.unwrap();
    assert_eq!(second.status, "approved");
    assert_eq!(second.approval_count, 2);
    assert_eq!(second.approvals.len(), 2);
    assert!(second.approved_at.is_some());

    // A removed mapping does not affect an already-created intent.
    sqlx::query("DELETE FROM payout_recipients WHERE worker_id = $1")
        .bind(seeds.worker)
        .execute(&pool)
        .await
        .unwrap();
    let status: String = sqlx::query_scalar("SELECT status FROM payout_intents WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "approved");
}

#[tokio::test]
async fn unknown_approver_id_is_recorded_verbatim() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    let id = intent_id(&pool, seeds.epoch, seeds.worker).await;

    let first = approve(&pool, id, "custodian-signer-7").await.unwrap();
    assert_eq!(first.status, "planned");
    assert_eq!(first.approval_count, 1);
    assert_eq!(first.approvals[0].approver, "custodian-signer-7");
    assert_eq!(first.approvals[0].label, None);

    let error = approve(&pool, id, "custodian-signer-7").await.unwrap_err();
    assert_eq!(error.code(), "duplicate_approval");
}

#[tokio::test]
async fn instruction_requires_approval_and_freezes_once() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    let id = intent_id(&pool, seeds.epoch, seeds.worker).await;

    let error = issue_instruction(&pool, id).await.unwrap_err();
    assert_eq!(error.code(), "intent_not_approved");

    approve_twice(&pool, id, &seeds).await;
    let first = issue_instruction(&pool, id).await.unwrap();
    assert_eq!(first.tick_hint, 555);
    assert_eq!(first.epoch, seeds.epoch);
    assert_eq!(first.recipient, "RECIPIENT-ALPHA");
    assert_eq!(first.amount_qu, "1000");
    assert_eq!(first.worker_id, seeds.worker_code);
    assert_eq!(first.instruction_sha256.len(), 64);

    let second = issue_instruction(&pool, id).await.unwrap();
    assert_eq!(first, second, "instruction is frozen, including the tick");

    let row = sqlx::query(
        "SELECT status, instruction_sha256, instruction_tick, instruction
         FROM payout_intents WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        row.try_get::<String, _>("status").unwrap(),
        "instruction_ready"
    );
    assert_eq!(
        row.try_get::<String, _>("instruction_sha256").unwrap(),
        first.instruction_sha256
    );
    assert_eq!(row.try_get::<i64, _>("instruction_tick").unwrap(), 555);
    let stored: Value = row.try_get("instruction").unwrap();
    assert_eq!(stored["instruction_sha256"], first.instruction_sha256);
    assert!(stored.get("signature").is_none());
    assert!(stored.get("private_key").is_none());

    // The tick hint moves on, but the frozen instruction does not.
    sqlx::query("UPDATE indexer_state SET tick = 900 WHERE singleton")
        .execute(&pool)
        .await
        .unwrap();
    let third = issue_instruction(&pool, id).await.unwrap();
    assert_eq!(third, first);
}

#[tokio::test]
async fn cancel_records_reason_and_refuses_paid() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    let id = intent_id(&pool, seeds.epoch, seeds.worker).await;

    let error = cancel(&pool, id, "   ", None).await.unwrap_err();
    assert_eq!(error.code(), "missing_reason");

    let cancelled = cancel(&pool, id, "operator freeze", Some("ops-1"))
        .await
        .unwrap();
    assert_eq!(cancelled.status, "cancelled");
    assert_eq!(
        cancelled.cancelled_reason.as_deref(),
        Some("operator freeze")
    );
    assert_eq!(cancelled.cancelled_by.as_deref(), Some("ops-1"));

    let again = cancel(&pool, id, "second reason", None).await.unwrap();
    assert_eq!(again.status, "cancelled");
    assert_eq!(
        again.cancelled_reason.as_deref(),
        Some("operator freeze"),
        "cancellation is idempotent"
    );

    let error = issue_instruction(&pool, id).await.unwrap_err();
    assert_eq!(error.code(), "intent_cancelled");

    sqlx::query("UPDATE payout_intents SET status = 'paid', tx_hash = 'tx-1' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let error = cancel(&pool, id, "too late", None).await.unwrap_err();
    assert_eq!(error.code(), "intent_paid");
    let error = approve(&pool, id, &seeds.alice).await.unwrap_err();
    assert_eq!(error.code(), "intent_paid");
}

#[tokio::test]
async fn summary_reports_states_closed_epochs_and_unmatched_revenue() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    let id = intent_id(&pool, seeds.epoch, seeds.worker).await;
    approve_twice(&pool, id, &seeds).await;

    let report = summary(&pool, None).await.unwrap();
    assert_eq!(report.service, "payout");
    assert!(report.database);
    assert_eq!(report.closed_epoch_count, 1);
    assert_eq!(report.recent_closed_epochs.len(), 1);
    assert_eq!(report.recent_closed_epochs[0].epoch, seeds.epoch);
    assert_eq!(report.intents.intents_total, 1);
    assert_eq!(report.intents.approved_qu, "1000");
    assert_eq!(report.intents.planned_qu, "0");
    assert_eq!(report.intents_by_epoch.len(), 1);
    assert_eq!(report.intents_by_epoch[0].total_qu, "1000");
    assert_eq!(report.unmatched_revenue.len(), 1);
    assert_eq!(report.unmatched_revenue[0].epoch, seeds.epoch + 1);
    assert_eq!(report.unmatched_revenue[0].amount_qu, "700");
    assert_eq!(report.unmatched_revenue_total_qu, "700");
    assert!(report.last_reconciliation.is_none());
}

#[tokio::test]
async fn reconcile_reports_variance_duplicates_and_stores_hash() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    let id = intent_id(&pool, seeds.epoch, seeds.worker).await;
    approve_twice(&pool, id, &seeds).await;

    // Legacy rows that look like a second send to the same recipient and a
    // reused transaction hash.
    sqlx::query(
        "INSERT INTO payouts (epoch, recipient, amount, tx_hash, status)
         VALUES ($1, 'RECIPIENT-ALPHA', 1000, 'tx-duplicate', 'confirmed'),
                ($1, 'RECIPIENT-ALPHA', 1000, 'tx-duplicate', 'confirmed'),
                ($1, 'RECIPIENT-OTHER', 250, 'tx-other', 'confirmed')",
    )
    .bind(seeds.epoch)
    .execute(&pool)
    .await
    .unwrap();

    let first = reconcile(&pool, Some(seeds.epoch), "ops-1").await.unwrap();
    assert_eq!(first.report.report_sha256.len(), 64);
    assert_eq!(first.report.status, "duplicate_suspected");
    assert_eq!(first.report.epoch, Some(seeds.epoch));
    assert_eq!(first.report.totals.intents_qu, "1000");
    assert_eq!(first.report.totals.committed_qu, "1000");
    // The unmapped beta worker stays a liability and therefore a variance.
    assert_eq!(first.report.totals.liability_qu, "1500");
    assert_eq!(first.report.totals.variance_qu, "-500");
    assert_eq!(first.report.totals.revenue_qu, "2000");
    assert_eq!(first.report.totals.received_qu, "2000");
    assert_eq!(first.report.totals.operations_cost_qu, "144");
    assert_eq!(first.report.totals.distributable_qu, "1856");
    assert_eq!(first.report.totals.funded_qu, "1856");
    assert_eq!(first.report.totals.shortfall_qu, "0");
    assert_eq!(first.report.totals.unfunded_commitment_qu, "0");
    assert!(first.report.unmatched_receipts.is_empty());
    let epoch_report = &first.report.epochs[0];
    assert!(epoch_report.funding_ok);
    assert_eq!(epoch_report.batch_count, 1);
    assert_eq!(epoch_report.nonces_saved, 0);
    assert_eq!(first.report.totals.legacy_payouts_qu, "2250");
    let kinds: Vec<&str> = first
        .report
        .duplicate_suspicions
        .iter()
        .map(|entry| entry.kind)
        .collect();
    assert!(kinds.contains(&"legacy_tx_hash_reused"));
    assert!(kinds.contains(&"intent_matches_legacy_payout"));
    assert!(first
        .report
        .unmatched_payouts
        .iter()
        .any(|entry| entry.recipient == "RECIPIENT-OTHER" && entry.amount_qu == "250"));

    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM payout_reconciliation_reports")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 1);

    let second = reconcile(&pool, None, "ops-2").await.unwrap();
    assert_ne!(first.report.report_sha256, second.report.report_sha256);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM payout_reconciliation_reports")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 2, "every reconciliation run is retained");

    let latest = summary(&pool, None).await.unwrap();
    let last = latest.last_reconciliation.expect("report is visible");
    assert_eq!(last.id, second.id);
    assert_eq!(last.report_sha256, second.report.report_sha256);
    assert_eq!(last.created_by.as_deref(), Some("ops-2"));
    // Reconciliation never rewrites the intent or the legacy rows.
    let amount: String =
        sqlx::query_scalar("SELECT amount_qu::text FROM payout_intents WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(amount, "1000");
    let legacy: i64 = sqlx::query_scalar("SELECT count(*) FROM payouts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(legacy, 3);
}

#[tokio::test]
async fn plan_fails_closed_on_received_revenue_shortfall() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    // Replace the final 2000 receipt with 1000: operations cost is 144, so the
    // funded amount (856) cannot cover the 1856 distributable or 1500 liability.
    sqlx::query(
        "UPDATE revenue_observations
            SET amount_qu = 1000
          WHERE epoch = $1 AND reference = 'receipt-100'",
    )
    .bind(seeds.epoch)
    .execute(&pool)
    .await
    .unwrap();

    let error = plan_epoch(&pool, seeds.epoch, false).await.unwrap_err();
    assert_eq!(error.code(), "insufficient_received_revenue");
    let intents: i64 = sqlx::query_scalar("SELECT count(*) FROM payout_intents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(intents, 0, "a shortfall writes no intent");

    let stored = reconcile(&pool, Some(seeds.epoch), "ops-1").await.unwrap();
    assert_eq!(stored.report.status, "shortfall");
    assert_eq!(stored.report.totals.received_qu, "1000");
    assert_eq!(stored.report.totals.funded_qu, "856");
    assert_eq!(stored.report.totals.shortfall_qu, "1000");
    let epoch_report = &stored.report.epochs[0];
    assert!(!epoch_report.funding_ok);
    assert_eq!(epoch_report.shortfall_qu, "1000");
    assert_eq!(epoch_report.unfunded_commitment_qu, "0");
}

#[tokio::test]
async fn plan_fails_closed_on_provisional_receipt() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    sqlx::query(
        "UPDATE revenue_observations
            SET confidence = 'provisional'
          WHERE epoch = $1 AND reference = 'receipt-100'",
    )
    .bind(seeds.epoch)
    .execute(&pool)
    .await
    .unwrap();

    let error = plan_epoch(&pool, seeds.epoch, false).await.unwrap_err();
    assert_eq!(error.code(), "revenue_not_final");
    let stored = reconcile(&pool, Some(seeds.epoch), "ops-1").await.unwrap();
    assert_eq!(stored.report.status, "shortfall");
    assert!(!stored.report.epochs[0].funding_ok);
    assert!(stored
        .report
        .unmatched_receipts
        .iter()
        .any(|entry| entry.reason == "revenue_not_final"));
}

#[tokio::test]
async fn instruction_fails_closed_when_receipt_vanishes() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    let id = intent_id(&pool, seeds.epoch, seeds.worker).await;
    approve_twice(&pool, id, &seeds).await;

    // The intent is approved, but a provisional receipt must still block the
    // unsigned instruction from leaving the service.
    sqlx::query(
        "UPDATE revenue_observations
            SET confidence = 'provisional'
          WHERE epoch = $1",
    )
    .bind(seeds.epoch)
    .execute(&pool)
    .await
    .unwrap();
    let error = issue_instruction(&pool, id).await.unwrap_err();
    assert_eq!(error.code(), "revenue_not_final");
    let status: String = sqlx::query_scalar("SELECT status FROM payout_intents WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "approved");
}

#[tokio::test]
async fn batch_plan_groups_send_many_and_is_idempotent() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    plan_epoch(&pool, seeds.epoch, false).await.unwrap();
    sqlx::query(
        "UPDATE payout_intents
            SET status = 'approved', approval_count = 2
          WHERE epoch = $1 AND worker_id IS NOT NULL",
    )
    .bind(seeds.epoch)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO payout_intents (
            epoch, worker_id, worker_code, recipient, amount_qu, status, approval_count
         )
         SELECT $1, NULL, 'extra-' || i, 'RECIPIENT-EXTRA-' || i, 10, 'approved', 2
           FROM generate_series(1, 59) i",
    )
    .bind(seeds.epoch)
    .execute(&pool)
    .await
    .unwrap();

    let report = plan_batches(&pool, seeds.epoch, false, 10).await.unwrap();
    assert_eq!(report.status, "planned");
    assert_eq!(report.committed_intents, 60);
    assert_eq!(report.batches, 3);
    assert_eq!(report.single_transfer_nonces, 60);
    assert_eq!(report.batch_nonces, 3);
    assert_eq!(report.nonces_saved, 57);
    assert_eq!(report.nonce_efficiency_ppm, 50_000);
    assert_eq!(report.total_qu, "1590");
    assert_eq!(report.total_fee_qu, "30");
    let counts: Vec<u32> = report
        .entries
        .iter()
        .map(|entry| entry.recipient_count)
        .collect();
    assert_eq!(counts, vec![25, 25, 10]);
    assert_eq!(MAX_BATCH_RECIPIENTS, 25);
    let nonces: std::collections::BTreeSet<&str> = report
        .entries
        .iter()
        .map(|entry| entry.nonce.as_str())
        .collect();
    assert_eq!(nonces.len(), report.entries.len());
    let references: std::collections::BTreeSet<&str> = report
        .entries
        .iter()
        .map(|entry| entry.reference.as_str())
        .collect();
    assert_eq!(references.len(), report.entries.len());
    for entry in &report.entries {
        assert_eq!(entry.instruction_sha256.len(), 64);
    }

    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM payout_batches WHERE epoch = $1")
        .bind(seeds.epoch)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 3);
    let items: i64 = sqlx::query_scalar("SELECT count(*) FROM payout_batch_items")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(items, 60);

    let again = plan_batches(&pool, seeds.epoch, false, 10).await.unwrap();
    let original_hashes: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.instruction_sha256.as_str())
        .collect();
    let repeated_hashes: Vec<&str> = again
        .entries
        .iter()
        .map(|entry| entry.instruction_sha256.as_str())
        .collect();
    assert_eq!(original_hashes, repeated_hashes, "batch bytes are frozen");

    let dry = plan_batches(&pool, seeds.epoch, true, 10).await.unwrap();
    assert_eq!(dry.status, "dry_run");
    assert_eq!(dry.entries.len(), report.entries.len());

    // A changed amount changes the batch bytes; the stored hash no longer
    // matches, so the planner fails closed instead of reusing a nonce.
    sqlx::query(
        "UPDATE payout_intents
            SET amount_qu = 11
          WHERE epoch = $1 AND recipient = 'RECIPIENT-EXTRA-1'",
    )
    .bind(seeds.epoch)
    .execute(&pool)
    .await
    .unwrap();
    let error = plan_batches(&pool, seeds.epoch, false, 10)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "batch_plan_changed");
}

#[tokio::test]
async fn canary_statement_reconciles_180_identities() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let epoch = 242i64;
    // One realistic closed cycle: 180 seats at 1,000,000 QU each, provider 6%,
    // pool 1.2%, leaving 167,040,000 QU distributable.
    sqlx::query(
        "INSERT INTO epoch_cycles (
            epoch, status, gross_qu, provider_fee_qu, pool_fee_qu,
            distributable_qu, provider_fee_ppm, pool_fee_ppm, closed_at
         ) VALUES ($1, 'closed', 180000000, 10800000, 2160000,
                   167040000, 60000, 12000, now())",
    )
    .bind(epoch)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workers (worker_id, name, version, token_hash)
         SELECT 'canary-' || lpad(i::text, 3, '0'), 'canary', '0.1.0',
                'canary-hash-' || i
           FROM generate_series(1, 180) i",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO payout_recipients (worker_id, recipient)
         SELECT id, 'RECIPIENT-' || worker_id
           FROM workers
          WHERE worker_id LIKE 'canary-%'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO revenue_observations (
            epoch, identity, amount_qu, source, reference, confidence, donation_applied
         )
         SELECT $1, repeat('C', 57) || lpad(i::text, 3, '0'), 1000000,
                'canary', 'canary-' || i, 'final', true
           FROM generate_series(1, 180) i",
    )
    .bind(epoch)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO ledger_transactions (epoch, kind, reference)
         SELECT $1, 'miner_allocation', 'canary:' || $1 || ':' || worker_id
           FROM workers
          WHERE worker_id LIKE 'canary-%'",
    )
    .bind(epoch)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO ledger_postings (transaction_id, account, amount)
         SELECT t.id, 'L:MINER:UNPAID:' || w.worker_id, -928000
           FROM ledger_transactions t
           JOIN workers w ON t.reference = 'canary:' || $1 || ':' || w.worker_id
          WHERE t.epoch = $1",
    )
    .bind(epoch)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE indexer_state SET tick = 1200 WHERE singleton")
        .execute(&pool)
        .await
        .unwrap();

    let plan = plan_epoch(&pool, epoch, false).await.unwrap();
    assert_eq!(plan.created, 180);
    assert_eq!(plan.planned_qu, "167040000");
    sqlx::query(
        "UPDATE payout_intents
            SET status = 'approved', approval_count = 2
          WHERE epoch = $1",
    )
    .bind(epoch)
    .execute(&pool)
    .await
    .unwrap();

    let batches = plan_batches(&pool, epoch, false, 0).await.unwrap();
    assert_eq!(batches.committed_intents, 180);
    assert_eq!(batches.batches, 8);
    assert_eq!(batches.nonces_saved, 172);
    assert_eq!(batches.nonce_efficiency_ppm, 44_444);
    assert_eq!(batches.total_qu, "167040000");
    let counts: Vec<u32> = batches
        .entries
        .iter()
        .map(|entry| entry.recipient_count)
        .collect();
    assert_eq!(counts, vec![25, 25, 25, 25, 25, 25, 25, 5]);
    let nonces: std::collections::BTreeSet<&str> = batches
        .entries
        .iter()
        .map(|entry| entry.nonce.as_str())
        .collect();
    assert_eq!(nonces.len(), 8);

    let first = reconcile(&pool, Some(epoch), "canary-ops").await.unwrap();
    assert_eq!(first.report.status, "zero_variance");
    assert_eq!(first.report.totals.received_qu, "180000000");
    assert_eq!(first.report.totals.operations_cost_qu, "12960000");
    assert_eq!(first.report.totals.distributable_qu, "167040000");
    assert_eq!(first.report.totals.funded_qu, "167040000");
    assert_eq!(first.report.totals.liability_qu, "167040000");
    assert_eq!(first.report.totals.shortfall_qu, "0");
    assert_eq!(first.report.totals.variance_qu, "0");
    assert!(first.report.duplicate_suspicions.is_empty());
    let epoch_report = &first.report.epochs[0];
    assert!(epoch_report.funding_ok);
    assert_eq!(epoch_report.batch_count, 8);
    assert_eq!(epoch_report.nonces_saved, 172);
    assert_eq!(epoch_report.nonce_efficiency_ppm, 44_444);

    // The statement core is deterministic across runs; only the timestamp and
    // its hash change.
    let second = reconcile(&pool, Some(epoch), "canary-ops").await.unwrap();
    let mut left = serde_json::to_value(&first.report).unwrap();
    let mut right = serde_json::to_value(&second.report).unwrap();
    for value in [&mut left, &mut right] {
        let map = value.as_object_mut().unwrap();
        map.remove("generated_at");
        map.remove("report_sha256");
    }
    assert_eq!(left, right);
}

#[tokio::test]
async fn http_flow_plans_approves_and_freezes_instruction() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let seeds = seed(&pool).await;
    let service = app(Arc::new(Service::new(
        Some(pool.clone()),
        Some("payout-token".into()),
    )));

    let (status, body) = call(
        Router::clone(&service),
        "POST",
        "/v1/payout/plan",
        Some("payout-token"),
        None,
        Some(json!({"epoch": seeds.epoch, "dry_run": false})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["created"], 1);
    let id = body["entries"][0]["id"].as_str().unwrap().to_owned();

    let (status, body) = call(
        Router::clone(&service),
        "GET",
        &format!("/v1/payout/{id}/instruction"),
        Some("payout-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "intent_not_approved");

    let (status, body) = call(
        Router::clone(&service),
        "POST",
        &format!("/v1/payout/{id}/approve"),
        Some("payout-token"),
        Some(seeds.alice.as_str()),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "planned");

    let (status, body) = call(
        Router::clone(&service),
        "POST",
        &format!("/v1/payout/{id}/approve"),
        Some("payout-token"),
        Some(seeds.bob.as_str()),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "approved");

    let (status, first) = call(
        Router::clone(&service),
        "GET",
        &format!("/v1/payout/{id}/instruction"),
        Some("payout-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["tick_hint"], 555);
    assert_eq!(first["amount_qu"], "1000");

    let (status, second) = call(
        Router::clone(&service),
        "GET",
        &format!("/v1/payout/{id}/instruction"),
        Some("payout-token"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        first["instruction_sha256"], second["instruction_sha256"],
        "frozen instruction is stable"
    );

    let (status, batch) = call(
        Router::clone(&service),
        "POST",
        "/v1/payout/batch",
        Some("payout-token"),
        None,
        Some(json!({"epoch": seeds.epoch, "dry_run": true, "fee_qu": 0})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{batch}");
    assert_eq!(batch["batches"], 1);
    assert_eq!(batch["committed_intents"], 1);
    assert_eq!(batch["nonces_saved"], 0);
    assert_eq!(batch["nonce_efficiency_ppm"], 1_000_000);
    assert_eq!(batch["total_qu"], "1000");

    let (status, body) = call(
        service,
        "POST",
        &format!("/v1/payout/{id}/cancel"),
        Some("payout-token"),
        Some("ops-1"),
        Some(json!({"reason": "freeze before broadcast"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "cancelled");
    assert_eq!(body["cancelled_reason"], "freeze before broadcast");
}

/// The payout crate must never gain a signing key or a provider write path.
#[tokio::test]
async fn crate_has_no_signing_key_or_provider_write_path() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = manifest.join("src");
    let mut checked = 0;
    for entry in fs::read_dir(&source).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for forbidden in [
            "private_key",
            "secret_key",
            "seed_phrase",
            "sign_transaction",
            "sign_bytes",
            "ProviderWriter",
            "provider-write",
            "provider_write",
            "sendMoney",
            "SendMany",
        ] {
            assert!(
                !text.contains(forbidden),
                "{} must not contain {forbidden}",
                path.display()
            );
        }
        checked += 1;
    }
    assert!(checked >= 5, "expected the service sources to be checked");

    let cargo = fs::read_to_string(manifest.join("Cargo.toml")).unwrap();
    assert!(!cargo.contains("provider-write"));
    assert!(!cargo.contains("glyph-pool-provider"));
    let lock = fs::read_to_string(manifest.join("../../Cargo.lock")).unwrap();
    assert!(lock.contains("glyph-pool-payout"));
}
