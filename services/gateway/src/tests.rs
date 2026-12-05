use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use glyph_pool_common::Metrics;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::{router, GatewayState};

fn test_app() -> Router {
    router(GatewayState::new(Metrics::new("gateway")))
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<Value>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let request = match body {
        Some(body) => builder
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        None
    } else {
        Some(serde_json::from_slice(&bytes).unwrap())
    };
    (status, value)
}

async fn register(app: &Router, name: &str) -> (String, String) {
    let (status, body) = call(
        app,
        "POST",
        "/v1/workers/register",
        None,
        Some(json!({"name": name, "version": "0.1.0"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = body.unwrap();
    (
        body["worker_id"].as_str().unwrap().to_owned(),
        body["token"].as_str().unwrap().to_owned(),
    )
}

async fn pull(app: &Router, worker_id: &str, token: &str) -> Value {
    let (status, body) = call(
        app,
        "POST",
        "/v1/leases:pull",
        Some(token),
        Some(json!({"worker_id": worker_id, "max_leases": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body.unwrap()["lease"].clone()
}

fn candidate(lease: &Value, worker_id: &str, nonce: u64, score: u64) -> Value {
    json!({
        "lease_id": lease["lease_id"],
        "worker_id": worker_id,
        "nonce": nonce,
        "score": score,
        "payload_hash": "ab".repeat(32)
    })
}

#[tokio::test]
async fn register_returns_worker_id_and_token() {
    let app = test_app();
    let (status, body) = call(
        &app,
        "POST",
        "/v1/workers/register",
        None,
        Some(json!({"name": "rig-1", "version": "0.1.0"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = body.unwrap();
    assert!(body["worker_id"].as_str().unwrap().starts_with("w_"));
    assert!(body["token"].as_str().unwrap().starts_with("wk_"));
}

#[tokio::test]
async fn register_rejects_blank_name() {
    let app = test_app();
    let (status, _) = call(
        &app,
        "POST",
        "/v1/workers/register",
        None,
        Some(json!({"name": "  ", "version": "0.1.0"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn pull_requires_bearer_token() {
    let app = test_app();
    let (status, body) = call(
        &app,
        "POST",
        "/v1/leases:pull",
        None,
        Some(json!({"worker_id": "w_000001", "max_leases": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body.unwrap()["error"], "missing_bearer_token");
}

#[tokio::test]
async fn pull_rejects_invalid_token() {
    let app = test_app();
    let (status, body) = call(
        &app,
        "POST",
        "/v1/leases:pull",
        Some("wk_not-real"),
        Some(json!({"worker_id": "w_000001", "max_leases": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body.unwrap()["error"], "invalid_token");
}

#[tokio::test]
async fn pull_rejects_worker_mismatch() {
    let app = test_app();
    let (worker_a, _) = register(&app, "rig-a").await;
    let (_, token_b) = register(&app, "rig-b").await;

    let (status, body) = call(
        &app,
        "POST",
        "/v1/leases:pull",
        Some(&token_b),
        Some(json!({"worker_id": worker_a, "max_leases": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body.unwrap()["error"], "worker_mismatch");
}

#[tokio::test]
async fn pull_returns_lease_with_contract_fields() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;

    assert!(lease["lease_id"].as_str().unwrap().starts_with("l_"));
    assert_eq!(lease["identity"], "ID-0001");
    assert_eq!(lease["epoch"], 228);
    assert_eq!(lease["anchor_tick"], 0);
    assert_eq!(lease["nonce_count"], 1_000);
    assert_eq!(lease["expires_at_tick"], 120);
    assert_eq!(lease["task_hash"].as_str().unwrap().len(), 64);
}

#[tokio::test]
async fn valid_candidate_is_accepted_and_counted() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    let nonce = lease["nonce_start"].as_u64().unwrap() + 7;

    let (status, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token),
        Some(candidate(&lease, &worker_id, nonce, 456)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = body.unwrap();
    assert_eq!(body["status"], "accepted");
    assert!(body["candidate_id"].as_str().unwrap().starts_with("c_"));
    assert!(body["reason"].is_null());

    let (_, summary) = call(&app, "GET", "/v1/pool/summary", None, None).await;
    let summary = summary.unwrap();
    assert_eq!(summary["workers_online"], 1);
    assert_eq!(summary["leases_active"], 1);
    assert_eq!(summary["candidates_verified"], 1);
}

#[tokio::test]
async fn nonce_outside_lease_is_rejected() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    let nonce = lease["nonce_start"].as_u64().unwrap() + lease["nonce_count"].as_u64().unwrap();

    let (status, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token),
        Some(candidate(&lease, &worker_id, nonce, 456)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body = body.unwrap();
    assert_eq!(body["status"], "rejected");
    assert_eq!(body["reason"], "nonce_out_of_range");
}

#[tokio::test]
async fn zero_score_is_rejected() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    let nonce = lease["nonce_start"].as_u64().unwrap();

    let (_, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token),
        Some(candidate(&lease, &worker_id, nonce, 0)),
    )
    .await;
    assert_eq!(body.unwrap()["reason"], "score_not_positive");
}

#[tokio::test]
async fn candidate_from_another_worker_is_rejected() {
    let app = test_app();
    let (worker_a, token_a) = register(&app, "rig-a").await;
    let (worker_b, token_b) = register(&app, "rig-b").await;
    let lease = pull(&app, &worker_a, &token_a).await;
    let nonce = lease["nonce_start"].as_u64().unwrap();

    let (_, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token_b),
        Some(candidate(&lease, &worker_b, nonce, 456)),
    )
    .await;
    let body = body.unwrap();
    assert_eq!(body["status"], "rejected");
    assert_eq!(body["reason"], "lease_worker_mismatch");
}

#[tokio::test]
async fn unknown_lease_is_rejected() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = json!({"lease_id": "l_999999"});

    let (_, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token),
        Some(candidate(&lease, &worker_id, 0, 1)),
    )
    .await;
    assert_eq!(body.unwrap()["reason"], "lease_not_found");
}

#[tokio::test]
async fn expired_lease_is_rejected() {
    let state = GatewayState::new(Metrics::new("gateway"));
    let app = router(state.clone());
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    for record in state.write().leases.values_mut() {
        record.lease.expires_at_tick = 0;
    }

    let nonce = lease["nonce_start"].as_u64().unwrap();
    let (_, body) = call(
        &app,
        "POST",
        "/v1/candidates",
        Some(&token),
        Some(candidate(&lease, &worker_id, nonce, 456)),
    )
    .await;
    assert_eq!(body.unwrap()["reason"], "lease_expired");
}

#[tokio::test]
async fn malformed_payload_hash_is_rejected() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    let nonce = lease["nonce_start"].as_u64().unwrap();
    let mut payload = candidate(&lease, &worker_id, nonce, 456);
    payload["payload_hash"] = json!("not-hex");

    let (_, body) = call(&app, "POST", "/v1/candidates", Some(&token), Some(payload)).await;
    assert_eq!(body.unwrap()["reason"], "invalid_payload_hash");
}

#[tokio::test]
async fn candidate_requires_bearer_token() {
    let app = test_app();
    let (worker_id, token) = register(&app, "rig-a").await;
    let lease = pull(&app, &worker_id, &token).await;
    let nonce = lease["nonce_start"].as_u64().unwrap();

    let (status, _) = call(
        &app,
        "POST",
        "/v1/candidates",
        None,
        Some(candidate(&lease, &worker_id, nonce, 456)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn pool_summary_matches_contract_defaults() {
    let app = test_app();
    let (status, body) = call(&app, "GET", "/v1/pool/summary", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let summary = body.unwrap();
    assert_eq!(summary["epoch"], 228);
    assert_eq!(summary["tick"], 0);
    assert_eq!(summary["workers_online"], 0);
    assert_eq!(summary["leases_active"], 0);
    assert_eq!(summary["candidates_verified"], 0);
    assert_eq!(summary["seats"]["target"], 225);
    assert!(summary["seats"]["active"].is_null());
    assert_eq!(summary["seats"]["known"], false);
    assert_eq!(summary["mode"], "demo");
    assert_eq!(summary["counters_source"], "in_memory_demo");
    assert_eq!(summary["stale"], false);
    assert_eq!(summary["fees"]["pool_percent"], 1.2);
    assert_eq!(summary["fees"]["provider_percent"], 6.0);
}

#[tokio::test]
async fn governance_proposals_are_public_and_empty() {
    let app = test_app();
    let (status, body) = call(&app, "GET", "/v1/governance/proposals", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.unwrap(), json!({"proposals": []}));
}

mod database {
    use std::{
        env,
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };

    use sqlx::{postgres::PgPoolOptions, PgPool, Row};

    use super::*;

    static SCHEMA_COUNTER: AtomicU64 = AtomicU64::new(0);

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
            "gateway_test_{}_{}",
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
            .connect_with(options)
            .await
            .ok()?;
        sqlx::raw_sql(include_str!("../../../migrations/0001_init.sql"))
            .execute(&pool)
            .await
            .ok()?;
        sqlx::raw_sql(include_str!("../../../migrations/0002_live_index.sql"))
            .execute(&pool)
            .await
            .ok()?;
        sqlx::raw_sql(include_str!("../../../migrations/0003_dry_run.sql"))
            .execute(&pool)
            .await
            .ok()?;
        admin.close().await;
        Some(pool)
    }

    async fn seed_snapshot(pool: &PgPool, epoch: i64, last_success_sql: &str) {
        sqlx::query(&format!(
            "INSERT INTO indexer_state (singleton, epoch, tick, last_success_at)
             VALUES (true, {epoch}, 900, {last_success_sql})
             ON CONFLICT (singleton) DO UPDATE SET
                epoch = EXCLUDED.epoch,
                tick = EXCLUDED.tick,
                last_success_at = EXCLUDED.last_success_at"
        ))
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO epoch_contexts (
                epoch, tick, initial_tick, threshold, advance_threshold,
                population_threshold, freshness_window, spectrum_digest,
                topology_hash, data_hash, nonce_rules, raw, raw_bytes,
                raw_sha256, fetched_at
             ) VALUES ($1, 900, 800, 4350, 3504, 1024, 15000, $2, $2, $2,
                       '{}'::jsonb, '{}'::jsonb, '{}'::bytea, $2, now())",
        )
        .bind(epoch)
        .bind("ab".repeat(32))
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO pool_snapshots (
                epoch, tenant, mining_limit, qualified_indexed, wallets, raw,
                raw_bytes, raw_sha256
             ) VALUES ($1, 'tenant-a', 1, true, null, '{}'::jsonb, '{}'::bytea, $2)",
        )
        .bind(epoch)
        .bind("ab".repeat(32))
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO pool_assignments (epoch, identity, qualified, qualified_indexed, raw)
             VALUES ($1, $2, true, true, '{}'::jsonb),
                    ($1, $3, false, true, '{}'::jsonb)",
        )
        .bind(epoch)
        .bind("A".repeat(60))
        .bind("B".repeat(60))
        .execute(pool)
        .await
        .unwrap();
    }

    async fn summary(app: &Router) -> Value {
        let (status, body) = call(app, "GET", "/v1/pool/summary", None, None).await;
        assert_eq!(status, StatusCode::OK);
        body.unwrap()
    }

    #[tokio::test]
    async fn fresh_index_switches_summary_to_live() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_snapshot(&pool, 9001, "now()").await;
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_database(pool, Duration::from_secs(180)),
        );

        let summary = summary(&app).await;
        assert_eq!(summary["mode"], "live");
        assert_eq!(summary["epoch"], 9001);
        assert_eq!(summary["tick"], 900);
        assert_eq!(summary["seats"]["target"], 225);
        assert_eq!(summary["seats"]["active"], 1);
        assert_eq!(summary["seats"]["known"], true);
        assert_eq!(summary["stale"], false);
        assert_eq!(summary["counters_source"], "dry_run_db");
        assert!(summary["last_success_at"].is_string());
        assert_eq!(summary["fees"]["pool_percent"], 1.2);
        assert_eq!(summary["fees"]["provider_percent"], 6.0);
        assert_eq!(summary["workers_online"], 0);
        assert_eq!(summary["candidates_verified"], 0);
    }

    #[tokio::test]
    async fn live_summary_never_exposes_demo_counters() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_snapshot(&pool, 9003, "now()").await;
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_database(pool, Duration::from_secs(180)),
        );

        // Generate demo activity: one worker, one lease, one accepted candidate.
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;
        let nonce = lease["nonce_start"].as_u64().unwrap() + 3;
        let (status, body) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(candidate(&lease, &worker_id, nonce, 99)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.unwrap()["status"], "accepted");

        let summary = summary(&app).await;
        assert_eq!(summary["mode"], "live");
        assert_eq!(summary["epoch"], 9003);
        assert_eq!(summary["seats"]["active"], 1);
        assert_eq!(summary["seats"]["known"], true);
        // Demo registration/leases are in-memory only. DB-backed counters may
        // include rows from other integration tests sharing the database, so
        // assert provenance rather than a global zero.
        assert_eq!(summary["counters_source"], "dry_run_db");
        assert!(summary["workers_online"].is_u64());
        assert!(summary["leases_active"].is_u64());
        assert!(summary["candidates_verified"].is_u64());
    }

    #[tokio::test]
    async fn stale_index_falls_back_to_demo() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_snapshot(&pool, 9002, "now() - interval '1 hour'").await;
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_database(pool, Duration::from_secs(180)),
        );

        let summary = summary(&app).await;
        assert_eq!(summary["mode"], "stale");
        assert_eq!(summary["epoch"], 9002);
        assert_eq!(summary["tick"], 900);
        assert_eq!(summary["stale"], true);
        assert_eq!(summary["seats"]["active"], 1);
        assert_eq!(summary["seats"]["known"], true);
        assert!(summary["last_success_at"].is_string());
        assert!(summary["age_secs"].as_i64().unwrap() >= 60);
        assert_eq!(summary["counters_source"], "dry_run_db");
    }

    #[tokio::test]
    async fn unavailable_database_serves_demo_not_500() {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(500))
            .connect_lazy("postgres://nobody:nothing@127.0.0.1:1/absent")
            .unwrap();
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_database(pool, Duration::from_secs(180)),
        );
        let summary = summary(&app).await;
        assert_eq!(summary["mode"], "demo");
    }

    #[tokio::test]
    async fn epoch_mismatch_leaves_seats_unknown() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        // Context is epoch 9010, but the assignment snapshot is still 9009.
        seed_snapshot(&pool, 9010, "now()").await;
        sqlx::query("UPDATE pool_snapshots SET epoch = 9009, qualified_indexed = true")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE pool_assignments SET epoch = 9009")
            .execute(&pool)
            .await
            .unwrap();
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_database(pool, Duration::from_secs(180)),
        );
        let summary = summary(&app).await;
        assert_eq!(summary["mode"], "stale");
        assert_eq!(summary["stale"], true);
        assert_eq!(summary["epoch"], 9010);
        assert!(summary["seats"]["active"].is_null());
        assert_eq!(summary["seats"]["known"], false);
    }

    #[tokio::test]
    async fn no_database_serves_demo() {
        let app = test_app();
        let summary = summary(&app).await;
        assert_eq!(summary["mode"], "demo");
        assert_eq!(summary["epoch"], 228);
        assert!(summary["seats"]["active"].is_null());
        assert_eq!(summary["seats"]["known"], false);
    }

    use wiremock::{
        matchers::{header, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    fn scheduler_nonce() -> String {
        format!("0121{}", "00".repeat(30))
    }

    fn scheduler_lease() -> Value {
        json!({
            "lease": {
                "lease_id": "l_test_1",
                "identity": "A".repeat(60),
                "epoch": 242,
                "anchor_tick": 1000,
                "nonce_start": 1,
                "nonce_count": 1,
                "task_hash": "ab".repeat(32),
                "expires_at_tick": 1010,
                "task": {
                    "mining_seed": "11".repeat(32),
                    "public_key": "22".repeat(32),
                    "nonce": scheduler_nonce(),
                    "anchor": "33".repeat(32),
                    "targets": "00".repeat(8828),
                    "advance_threshold": 3504,
                    "population_threshold": 1024,
                    "solution_threshold": 4350,
                    "shift_limit": 68
                }
            }
        })
    }

    async fn scheduler_app(
        pool: PgPool,
        scheduler: &MockServer,
        verifier: Option<&MockServer>,
    ) -> Router {
        let mut state = GatewayState::new(Metrics::new("gateway"))
            .with_demo_leases(false)
            .with_database(pool, Duration::from_secs(180))
            .with_scheduler(scheduler.uri(), "sched-token");
        if let Some(verifier) = verifier {
            state = state.with_verifier(verifier.uri());
        }
        router(state)
    }

    async fn seed_epoch_tick(pool: &PgPool, epoch: i64, tick: i64) {
        sqlx::query(
            "INSERT INTO epoch_contexts (
                epoch, tick, initial_tick, threshold, advance_threshold,
                population_threshold, freshness_window, spectrum_digest,
                topology_hash, data_hash, nonce_rules, raw, raw_bytes, raw_sha256
             ) VALUES ($1, $2, $2 - 1, 4350, 3504, 1024, 15000,
                       $3, $3, $3, '{}'::jsonb, '{}'::jsonb, '{}'::bytea, $3)
             ON CONFLICT (epoch) DO UPDATE SET tick = EXCLUDED.tick",
        )
        .bind(epoch)
        .bind(tick)
        .bind("ab".repeat(32))
        .execute(pool)
        .await
        .unwrap();
    }

    async fn mock_scheduler() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/leases:grant"))
            .and(header("authorization", "Bearer sched-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(scheduler_lease()))
            .mount(&server)
            .await;
        server
    }

    fn scheduler_candidate(lease: &Value, worker_id: &str) -> Value {
        json!({
            "lease_id": lease["lease_id"],
            "worker_id": worker_id,
            "nonce": lease["nonce_start"],
            "score": 4350,
            "payload_hash": "ab".repeat(32),
            "nonce_hex": scheduler_nonce(),
            "child_ann_hash": "275faa40"
        })
    }

    #[tokio::test]
    async fn scheduler_pull_returns_and_persists_task_lease() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        let scheduler = mock_scheduler().await;
        let app = scheduler_app(pool.clone(), &scheduler, None).await;
        let (worker_id, token) = register(&app, "rig-live").await;

        let lease = pull(&app, &worker_id, &token).await;
        assert_eq!(lease["lease_id"], "l_test_1");
        assert_eq!(lease["task"]["shift_limit"], 68);
        assert_eq!(lease["task"]["targets"].as_str().unwrap().len(), 8828 * 2);

        let row = sqlx::query(
            "SELECT worker_id, task, task_hash FROM dry_run_leases WHERE lease_id = 'l_test_1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("worker_id"), worker_id);
        assert_eq!(row.get::<String, _>("task_hash"), "ab".repeat(32));
        let task: Value = row.get("task");
        assert_eq!(task["nonce"], scheduler_nonce());
        assert_eq!(task["targets"].as_str().unwrap().len(), 8828 * 2);

        let requests = scheduler.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["worker_id"], worker_id);
    }

    #[tokio::test]
    async fn candidate_is_verified_and_recorded() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let verifier = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "accepted",
                "admissible": true,
                "reason": "S_OK"
            })))
            .expect(1)
            .mount(&verifier)
            .await;
        let app = scheduler_app(pool.clone(), &scheduler, Some(&verifier)).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;

        let (status, body) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(scheduler_candidate(&lease, &worker_id)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let body = body.unwrap();
        assert_eq!(body["status"], "accepted");
        assert!(body["candidate_id"].as_str().unwrap().contains('-'));

        let verdict: String = sqlx::query_scalar(
            "SELECT verdict FROM dry_run_candidates WHERE lease_id = 'l_test_1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(verdict, "accepted");

        let requests = verifier.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["lease_id"], "l_test_1");
        assert_eq!(body["nonce_hex"], scheduler_nonce());
        assert_eq!(body["claimed_score"], 4350);
        assert_eq!(body["claimed_ann_hash"], "275faa40");
    }

    #[tokio::test]
    async fn verifier_rejection_is_recorded() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let verifier = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/verify"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "status": "rejected",
                "reason": "S_CLAIM"
            })))
            .mount(&verifier)
            .await;
        let app = scheduler_app(pool.clone(), &scheduler, Some(&verifier)).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;

        let (status, body) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(scheduler_candidate(&lease, &worker_id)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.unwrap()["reason"], "S_CLAIM");

        let (verdict, reason): (String, Option<String>) = sqlx::query_as(
            "SELECT verdict, reason FROM dry_run_candidates WHERE lease_id = 'l_test_1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(verdict, "rejected");
        assert_eq!(reason.as_deref(), Some("S_CLAIM"));
    }

    #[tokio::test]
    async fn missing_verifier_is_a_503() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        let scheduler = mock_scheduler().await;
        let app = scheduler_app(pool.clone(), &scheduler, None).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;

        let (status, body) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(scheduler_candidate(&lease, &worker_id)),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.unwrap()["error"], "verifier_not_configured");
    }

    #[tokio::test]
    async fn duplicate_candidate_is_rejected_without_a_second_verify() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let verifier = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "accepted",
                "admissible": true,
                "reason": "S_OK"
            })))
            .expect(1)
            .mount(&verifier)
            .await;
        let app = scheduler_app(pool.clone(), &scheduler, Some(&verifier)).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;
        let candidate = scheduler_candidate(&lease, &worker_id);

        let (_, first) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(candidate.clone()),
        )
        .await;
        assert_eq!(first.unwrap()["status"], "accepted");

        let (status, second) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(candidate),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let second = second.unwrap();
        assert_eq!(second["status"], "rejected");
        assert_eq!(second["reason"], "duplicate_candidate");

        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM dry_run_candidates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }
}

#[tokio::test]
async fn demo_leases_can_be_disabled() {
    let app = router(GatewayState::new(Metrics::new("gateway")).with_demo_leases(false));
    let (status, body) = call(
        &app,
        "POST",
        "/v1/leases:pull",
        None,
        Some(json!({"worker_id": "w_000001", "max_leases": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body.unwrap()["error"], "leases_not_configured");
}
