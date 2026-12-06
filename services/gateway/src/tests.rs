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

async fn call_raw(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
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
    app.clone().oneshot(request).await.unwrap()
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<Value>) {
    let response = call_raw(app, method, uri, token, body).await;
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
        sync::{
            atomic::{AtomicU64, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    };

    use sqlx::{postgres::PgPoolOptions, PgPool, Row};

    use super::*;

    static SCHEMA_COUNTER: AtomicU64 = AtomicU64::new(0);

    async fn test_pool() -> Option<PgPool> {
        pool_with(2, Duration::from_secs(30)).await
    }

    /// A schema-scoped pool with explicit limits, so a load test can compare
    /// the gateway's pool sizing against the previous 5-connection / 2 s pool.
    async fn pool_with(max_connections: u32, acquire_timeout: Duration) -> Option<PgPool> {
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
            .max_connections(max_connections)
            .acquire_timeout(acquire_timeout)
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
        sqlx::raw_sql(include_str!("../../../migrations/0004_control_plane.sql"))
            .execute(&pool)
            .await
            .ok()?;
        sqlx::raw_sql(include_str!("../../../migrations/0010_lease_singleton.sql"))
            .execute(&pool)
            .await
            .ok()?;
        sqlx::raw_sql(include_str!(
            "../../../migrations/0011_root_lease_uniqueness.sql"
        ))
        .execute(&pool)
        .await
        .ok()?;
        sqlx::raw_sql(include_str!(
            "../../../migrations/0018_worker_capabilities.sql"
        ))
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
        assert_eq!(summary["counters_source"], "database");
        assert!(summary["last_success_at"].is_string());
        assert_eq!(summary["fees"]["pool_percent"], 1.2);
        assert_eq!(summary["fees"]["provider_percent"], 6.0);
        assert_eq!(summary["workers_online"], 0);
        assert_eq!(summary["candidates_verified"], 0);
    }

    #[tokio::test]
    async fn live_summary_reads_canonical_counters() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_snapshot(&pool, 9003, "now()").await;
        seed_epoch_tick(&pool, 9003, 900).await;
        let scheduler = mock_scheduler_for(9003).await;
        let verifier = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "accepted",
                "admissible": true,
                "reason": "S_OK"
            })))
            .mount(&verifier)
            .await;
        let app = scheduler_app(pool, &scheduler, Some(&verifier)).await;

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
        assert_eq!(body.unwrap()["status"], "accepted");

        let summary = summary(&app).await;
        assert_eq!(summary["mode"], "live");
        assert_eq!(summary["epoch"], 9003);
        assert_eq!(summary["seats"]["active"], 1);
        assert_eq!(summary["seats"]["known"], true);
        assert_eq!(summary["counters_source"], "database");
        assert_eq!(summary["workers_online"], 1);
        assert_eq!(summary["leases_active"], 1);
        assert_eq!(summary["candidates_verified"], 1);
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
        assert_eq!(summary["counters_source"], "database");
    }

    #[tokio::test]
    async fn unavailable_database_serves_zeroed_database_summary_not_500() {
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
        // A configured database never mixes in-memory demo counters.
        assert_eq!(summary["counters_source"], "database");
        assert_eq!(summary["workers_online"], 0);
        assert_eq!(summary["leases_active"], 0);
        assert_eq!(summary["candidates_verified"], 0);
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

    fn scheduler_nonce_offset(offset: u64) -> String {
        format!("0121{}{offset:016x}", "00".repeat(22))
    }

    fn scheduler_lease(epoch: i64) -> Value {
        json!({
            "lease": {
                "lease_id": "l_test_1",
                "identity": "A".repeat(60),
                "epoch": epoch,
                "anchor_tick": 1000,
                "nonce_start": 0,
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

    fn scheduler_child_lease(epoch: i64) -> Value {
        let mut body = scheduler_lease(epoch);
        let lease = body["lease"].as_object_mut().unwrap();
        lease.insert("parent_tick".to_owned(), json!(500));
        lease.insert("parent_index".to_owned(), json!(1));
        let task = lease["task"].as_object_mut().unwrap();
        task.insert("parent_ann".to_owned(), json!("deadbeef"));
        task.insert("parent_shift".to_owned(), json!(5));
        body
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
        mock_scheduler_for(242).await
    }

    async fn mock_scheduler_for(epoch: i64) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/leases:grant"))
            .and(header("authorization", "Bearer sched-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(scheduler_lease(epoch)))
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
    async fn registration_stores_hash_and_authenticates() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_database(pool.clone(), Duration::from_secs(180)),
        );
        let (worker_id, token) = register(&app, "rig-db").await;
        assert!(worker_id.starts_with("w_"));
        assert!(token.starts_with("wk_"));

        let stored: String =
            sqlx::query_scalar("SELECT token_hash FROM workers WHERE worker_id = $1")
                .bind(&worker_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_ne!(stored, token, "plaintext token must not be stored");
        assert_eq!(stored.len(), 64);

        sqlx::query(
            "UPDATE workers SET last_seen_at = now() - interval '1 hour' WHERE worker_id = $1",
        )
        .bind(&worker_id)
        .execute(&pool)
        .await
        .unwrap();
        // Authentication runs before the missing-scheduler branch, so this
        // request proves the bearer token resolves and refreshes last_seen_at.
        let (status, body) = call(
            &app,
            "POST",
            "/v1/leases:pull",
            Some(&token),
            Some(json!({"worker_id": worker_id, "max_leases": 1})),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.unwrap()["error"], "leases_not_configured");
        let fresh: bool = sqlx::query_scalar(
            "SELECT last_seen_at > now() - interval '1 minute' FROM workers WHERE worker_id = $1",
        )
        .bind(&worker_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(fresh);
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
            "SELECT l.worker_id, w.worker_id AS worker_text, w.token_hash,
                    l.worker_key, l.task, l.task_hash, l.class, l.parent_tick,
                    l.parent_index, l.task_payload_hash
               FROM leases l JOIN workers w ON w.id = l.worker_id
              WHERE l.lease_id = 'l_test_1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("worker_text"), worker_id);
        let token_hash: String = row.get("token_hash");
        assert_ne!(token_hash, token);
        assert_eq!(row.get::<String, _>("worker_key"), token_hash);
        assert_eq!(row.get::<i64, _>("parent_tick"), 0);
        assert_eq!(row.get::<i64, _>("parent_index"), 4_294_967_295);
        assert_eq!(row.get::<String, _>("class"), "start");
        assert_eq!(row.get::<String, _>("task_hash"), "ab".repeat(32));
        assert_eq!(row.get::<String, _>("task_payload_hash").len(), 64);
        let task: Value = row.get("task");
        assert_eq!(task["nonce"], scheduler_nonce());
        assert_eq!(task["targets"].as_str().unwrap().len(), 8828 * 2);

        let requests = scheduler.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["worker_id"], worker_id);
    }

    #[tokio::test]
    async fn scheduler_pull_persists_and_returns_parent_fields() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/leases:grant"))
            .and(header("authorization", "Bearer sched-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(scheduler_child_lease(242)))
            .mount(&server)
            .await;
        let app = scheduler_app(pool.clone(), &server, None).await;
        let (worker_id, token) = register(&app, "rig-live").await;

        let lease = pull(&app, &worker_id, &token).await;
        assert_eq!(lease["parent_tick"], 500);
        assert_eq!(lease["parent_index"], 1);
        assert_eq!(lease["task"]["parent_ann"], "deadbeef");
        assert_eq!(lease["task"]["parent_shift"], 5);

        let row = sqlx::query(
            "SELECT parent_tick, parent_index, task
               FROM leases WHERE lease_id = 'l_test_1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.get::<i64, _>("parent_tick"), 500);
        assert_eq!(row.get::<i64, _>("parent_index"), 1);
        let task: Value = row.get("task");
        assert_eq!(task["parent_ann"], "deadbeef");
        assert_eq!(task["parent_shift"], 5);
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
        let candidate_id = body["candidate_id"].as_str().unwrap();
        assert!(uuid::Uuid::parse_str(candidate_id).is_ok());
        assert!(body["reason"].is_null());

        let row = sqlx::query(
            "SELECT c.status, c.admissible, c.verifier, c.nonce_hex, c.child_ann_hash
               FROM candidates c JOIN leases l ON l.id = c.lease_id
              WHERE l.lease_id = 'l_test_1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("status"), "accepted");
        assert_eq!(row.get::<Option<bool>, _>("admissible"), Some(true));
        let verifier_json: Value = row.get("verifier");
        assert_eq!(verifier_json["status"], "accepted");
        assert_eq!(verifier_json["admissible"], true);
        assert_eq!(
            row.get::<Option<String>, _>("nonce_hex").as_deref(),
            Some(scheduler_nonce().as_str())
        );
        assert_eq!(
            row.get::<Option<String>, _>("child_ann_hash").as_deref(),
            Some("275faa40")
        );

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

        let (status, reason, verifier_json): (String, Option<String>, Value) = sqlx::query_as(
            "SELECT c.status, c.reason, c.verifier
               FROM candidates c JOIN leases l ON l.id = c.lease_id
              WHERE l.lease_id = 'l_test_1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status, "rejected");
        assert_eq!(reason.as_deref(), Some("S_CLAIM"));
        assert_eq!(verifier_json["status"], "rejected");
        assert_eq!(verifier_json["reason"], "S_CLAIM");
    }

    #[tokio::test]
    async fn missing_verifier_is_a_503() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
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
    async fn duplicate_candidate_returns_the_existing_verdict() {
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
        let first = first.unwrap();
        assert_eq!(first["status"], "accepted");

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
        assert_eq!(second["status"], "accepted");
        assert_eq!(second["candidate_id"], first["candidate_id"]);

        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM candidates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn released_lease_is_idempotent_and_frees_the_identity() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let app = scheduler_app(pool.clone(), &scheduler, None).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;
        let lease_id = lease["lease_id"].as_str().unwrap();

        for _ in 0..2 {
            let (status, body) = call(
                &app,
                "POST",
                &format!("/v1/leases/{lease_id}/release"),
                Some(&token),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body.unwrap()["released"], true);
        }

        let status: String = sqlx::query_scalar("SELECT status FROM leases WHERE lease_id = $1")
            .bind(lease_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "released");
    }

    #[tokio::test]
    async fn accepted_but_not_admissible_is_rejected_and_not_admissible() {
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
                "admissible": false,
                "reason": "S_OK"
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
        let body = body.unwrap();
        assert_eq!(body["status"], "rejected");
        assert_eq!(body["reason"], "not_admissible");

        let (candidate_status, admissible): (String, Option<bool>) = sqlx::query_as(
            "SELECT c.status, c.admissible
               FROM candidates c JOIN leases l ON l.id = c.lease_id
              WHERE l.lease_id = 'l_test_1'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(candidate_status, "rejected");
        assert_eq!(admissible, Some(false));
    }

    #[tokio::test]
    async fn nonce_outside_the_lease_range_is_rejected_before_verification() {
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
            .expect(0)
            .mount(&verifier)
            .await;
        let app = scheduler_app(pool.clone(), &scheduler, Some(&verifier)).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;

        // The claimed full nonce carries offset 1 but the payload says 0.
        let mut payload = scheduler_candidate(&lease, &worker_id);
        payload["nonce_hex"] = json!(scheduler_nonce_offset(1));

        let (status, body) =
            call(&app, "POST", "/v1/candidates", Some(&token), Some(payload)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.unwrap()["reason"], "nonce_out_of_range");
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM candidates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn restart_reloads_the_lease_from_postgres() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let first = scheduler_app(pool.clone(), &scheduler, None).await;
        let (worker_id, token) = register(&first, "rig-live").await;
        let lease = pull(&first, &worker_id, &token).await;
        drop(first);

        // A fresh state instance has no in-memory lease; it must find the
        // canonical row to answer the candidate.
        let verifier = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "accepted",
                "admissible": true,
                "reason": "S_OK"
            })))
            .mount(&verifier)
            .await;
        let second = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_database(pool.clone(), Duration::from_secs(180))
                .with_verifier(verifier.uri()),
        );
        let (status, body) = call(
            &second,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(scheduler_candidate(&lease, &worker_id)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.unwrap()["status"], "accepted");
    }

    #[tokio::test]
    async fn retried_pull_returns_the_open_lease_without_a_second_grant() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/leases:grant"))
            .respond_with(ResponseTemplate::new(200).set_body_json(scheduler_lease(242)))
            .expect(1)
            .mount(&scheduler)
            .await;
        let app = scheduler_app(pool.clone(), &scheduler, None).await;
        let (worker_id, token) = register(&app, "rig-live").await;

        let first = pull(&app, &worker_id, &token).await;
        let second = pull(&app, &worker_id, &token).await;
        let (third, fourth) = tokio::join!(
            pull(&app, &worker_id, &token),
            pull(&app, &worker_id, &token),
        );
        assert_eq!(first["lease_id"], "l_test_1");
        assert_eq!(second["lease_id"], first["lease_id"]);
        assert_eq!(third["lease_id"], first["lease_id"]);
        assert_eq!(fourth["lease_id"], first["lease_id"]);
        let leases: i64 = sqlx::query_scalar("SELECT count(*) FROM leases")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(leases, 1);
    }

    #[tokio::test]
    async fn concurrent_duplicate_posts_share_one_verification() {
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
        let body = scheduler_candidate(&lease, &worker_id);

        let (first, second) = tokio::join!(
            call(
                &app,
                "POST",
                "/v1/candidates",
                Some(&token),
                Some(body.clone())
            ),
            call(&app, "POST", "/v1/candidates", Some(&token), Some(body)),
        );
        assert_eq!(first.0, StatusCode::OK);
        assert_eq!(second.0, StatusCode::OK);
        let first = first.1.unwrap();
        let second = second.1.unwrap();
        assert_eq!(first["status"], "accepted");
        assert_eq!(second["status"], "accepted");
        assert_eq!(first["candidate_id"], second["candidate_id"]);

        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM candidates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn abandoned_pending_candidate_is_reverified_from_stored_evidence() {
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

        // Simulate a request that died between the pending insert and the
        // verifier verdict.
        sqlx::query(
            "INSERT INTO candidates (candidate_id, lease_id, worker_id, nonce,
                score, payload_hash, status, nonce_hex, child_ann_hash)
             SELECT 'pending_recover', l.id, l.worker_id, $1, 4350, $2, 'pending', $3, '275faa40'
               FROM leases l WHERE l.lease_id = 'l_test_1'",
        )
        .bind(lease["nonce_start"].as_i64().unwrap())
        .bind("ab".repeat(32))
        .bind(scheduler_nonce())
        .execute(&pool)
        .await
        .unwrap();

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
        assert_eq!(body["candidate_id"], "pending_recover");

        let (candidate_status, reason): (String, Option<String>) =
            sqlx::query_as("SELECT status, reason FROM candidates WHERE candidate_id = $1")
                .bind("pending_recover")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(candidate_status, "accepted");
        assert!(reason.is_none());
    }

    #[tokio::test]
    async fn duplicate_accepted_claim_mismatch_is_rejected() {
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

        let (_, first) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(scheduler_candidate(&lease, &worker_id)),
        )
        .await;
        assert_eq!(first.unwrap()["status"], "accepted");

        let mut replay = scheduler_candidate(&lease, &worker_id);
        replay["score"] = json!(9999);
        let (status, body) = call(&app, "POST", "/v1/candidates", Some(&token), Some(replay)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.unwrap()["reason"], "duplicate_candidate");

        let score: i64 = sqlx::query_scalar("SELECT score FROM candidates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(score, 4350);
    }

    #[tokio::test]
    async fn accepted_replay_after_expiry_returns_the_stored_verdict() {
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
        let first = first.unwrap();
        assert_eq!(first["status"], "accepted");

        // The client times out and retries after the lease TTL. The recorded
        // verdict is still returned; the expiry must not hide it.
        sqlx::query("UPDATE leases SET expires_at_tick = 0 WHERE lease_id = $1")
            .bind(lease["lease_id"].as_str().unwrap())
            .execute(&pool)
            .await
            .unwrap();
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
        assert_eq!(second["status"], "accepted");
        assert_eq!(second["candidate_id"], first["candidate_id"]);
    }

    #[tokio::test]
    async fn released_lease_rejects_candidates_without_verifying() {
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
            .expect(0)
            .mount(&verifier)
            .await;
        let app = scheduler_app(pool.clone(), &scheduler, Some(&verifier)).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;
        let lease_id = lease["lease_id"].as_str().unwrap();

        let (status, _) = call(
            &app,
            "POST",
            &format!("/v1/leases/{lease_id}/release"),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(scheduler_candidate(&lease, &worker_id)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.unwrap()["reason"], "lease_expired");
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM candidates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn release_requires_lease_ownership_and_keeps_the_reservation() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let app = scheduler_app(pool.clone(), &scheduler, None).await;
        let (owner_id, owner_token) = register(&app, "rig-owner").await;
        let (_, other_token) = register(&app, "rig-other").await;
        let lease = pull(&app, &owner_id, &owner_token).await;
        let lease_id = lease["lease_id"].as_str().unwrap();

        // A live scheduler reservation for the owner's lease.
        sqlx::query(
            "INSERT INTO lease_reservations (lease_id, worker_id, epoch, identity, expires_at_tick)
             SELECT l.lease_id, w.worker_id, l.epoch, l.identity, l.expires_at_tick
               FROM leases l JOIN workers w ON w.id = l.worker_id
              WHERE l.lease_id = $1",
        )
        .bind(lease_id)
        .execute(&pool)
        .await
        .unwrap();

        let (status, body) = call(
            &app,
            "POST",
            &format!("/v1/leases/{lease_id}/release"),
            Some(&other_token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body.unwrap()["error"], "lease_unknown");
        let status: String = sqlx::query_scalar("SELECT status FROM leases WHERE lease_id = $1")
            .bind(lease_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "issued");
        let reservations: i64 = sqlx::query_scalar("SELECT count(*) FROM lease_reservations")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(reservations, 1);

        let (status, _) = call(
            &app,
            "POST",
            &format!("/v1/leases/{lease_id}/release"),
            Some(&owner_token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let status: String = sqlx::query_scalar("SELECT status FROM leases WHERE lease_id = $1")
            .bind(lease_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "released");
        let reservations: i64 = sqlx::query_scalar("SELECT count(*) FROM lease_reservations")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(reservations, 0);
    }

    #[tokio::test]
    async fn concurrent_releases_are_idempotent() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let app = scheduler_app(pool.clone(), &scheduler, None).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;
        let lease_id = lease["lease_id"].as_str().unwrap().to_owned();

        let release = |token: &str| {
            let app = app.clone();
            let lease_id = lease_id.clone();
            let token = token.to_owned();
            async move {
                call(
                    &app,
                    "POST",
                    &format!("/v1/leases/{lease_id}/release"),
                    Some(&token),
                    None,
                )
                .await
            }
        };
        let (first, second) = tokio::join!(release(&token), release(&token));
        assert_eq!(first.0, StatusCode::OK);
        assert_eq!(second.0, StatusCode::OK);
        let status: String = sqlx::query_scalar("SELECT status FROM leases WHERE lease_id = $1")
            .bind(&lease_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "released");
    }

    #[tokio::test]
    async fn release_after_accept_keeps_the_lease_accepted() {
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
            .mount(&verifier)
            .await;
        let app = scheduler_app(pool.clone(), &scheduler, Some(&verifier)).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;
        let lease_id = lease["lease_id"].as_str().unwrap().to_owned();

        let (_, body) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(scheduler_candidate(&lease, &worker_id)),
        )
        .await;
        assert_eq!(body.unwrap()["status"], "accepted");

        let (status, _) = call(
            &app,
            "POST",
            &format!("/v1/leases/{lease_id}/release"),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let status: String = sqlx::query_scalar("SELECT status FROM leases WHERE lease_id = $1")
            .bind(&lease_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "accepted");
    }

    #[tokio::test]
    async fn concurrent_candidates_both_close_the_lease_as_accepted() {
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
            .expect(2)
            .mount(&verifier)
            .await;
        let app = scheduler_app(pool.clone(), &scheduler, Some(&verifier)).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;
        sqlx::query("UPDATE leases SET nonce_count = 2 WHERE lease_id = $1")
            .bind(lease["lease_id"].as_str().unwrap())
            .execute(&pool)
            .await
            .unwrap();

        let mut second_nonce = scheduler_candidate(&lease, &worker_id);
        second_nonce["nonce"] = json!(1);
        second_nonce["nonce_hex"] = json!(scheduler_nonce_offset(1));
        let first_nonce = scheduler_candidate(&lease, &worker_id);

        let (first, second) = tokio::join!(
            call(
                &app,
                "POST",
                "/v1/candidates",
                Some(&token),
                Some(first_nonce)
            ),
            call(
                &app,
                "POST",
                "/v1/candidates",
                Some(&token),
                Some(second_nonce)
            ),
        );
        assert_eq!(first.0, StatusCode::OK);
        assert_eq!(second.0, StatusCode::OK);
        assert_eq!(first.1.unwrap()["status"], "accepted");
        assert_eq!(second.1.unwrap()["status"], "accepted");

        let status: String = sqlx::query_scalar("SELECT status FROM leases WHERE lease_id = $1")
            .bind("l_test_1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "accepted");
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM candidates WHERE status = 'accepted'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn release_during_verification_keeps_the_lease_released() {
        use std::sync::Arc;

        use tokio::sync::Notify;

        #[derive(Clone)]
        struct Pause {
            started: Arc<Notify>,
            resume: Arc<Notify>,
        }

        async fn verify(
            axum::extract::State(pause): axum::extract::State<Pause>,
            axum::Json(_body): axum::Json<Value>,
        ) -> axum::Json<Value> {
            pause.started.notify_one();
            pause.resume.notified().await;
            axum::Json(json!({
                "status": "accepted",
                "admissible": true,
                "reason": "S_OK"
            }))
        }

        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let pause = Pause {
            started: Arc::new(Notify::new()),
            resume: Arc::new(Notify::new()),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let verifier_url = format!("http://{}", listener.local_addr().unwrap());
        let server_pause = pause.clone();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/v1/verify", axum::routing::post(verify))
                    .with_state(server_pause),
            )
            .await
            .unwrap();
        });
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_demo_leases(false)
                .with_database(pool.clone(), Duration::from_secs(180))
                .with_scheduler(scheduler.uri(), "sched-token")
                .with_verifier(verifier_url),
        );
        let (worker_id, token) = register(&app, "rig-live").await;
        let lease = pull(&app, &worker_id, &token).await;
        let lease_id = lease["lease_id"].as_str().unwrap().to_owned();

        let candidate_app = app.clone();
        let candidate_token = token.clone();
        let candidate_body = scheduler_candidate(&lease, &worker_id);
        let candidate = tokio::spawn(async move {
            call(
                &candidate_app,
                "POST",
                "/v1/candidates",
                Some(&candidate_token),
                Some(candidate_body),
            )
            .await
        });
        // Deterministically interleave: the verifier is paused inside the
        // candidate request when the worker releases the lease.
        pause.started.notified().await;
        let (status, _) = call(
            &app,
            "POST",
            &format!("/v1/leases/{lease_id}/release"),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        pause.resume.notify_one();

        let (status, body) = candidate.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.unwrap()["status"], "accepted");
        // The conditional accepted transition must not reopen a closed lease.
        let lease_status: String =
            sqlx::query_scalar("SELECT status FROM leases WHERE lease_id = $1")
                .bind(&lease_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(lease_status, "released");
        server.abort();
    }

    #[tokio::test]
    async fn candidate_for_another_workers_lease_is_not_verified() {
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
            .expect(0)
            .mount(&verifier)
            .await;
        let app = scheduler_app(pool.clone(), &scheduler, Some(&verifier)).await;
        let (owner_id, owner_token) = register(&app, "rig-owner").await;
        let (other_id, other_token) = register(&app, "rig-other").await;
        let lease = pull(&app, &owner_id, &owner_token).await;

        let (status, body) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&other_token),
            Some(scheduler_candidate(&lease, &other_id)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.unwrap()["reason"], "lease_not_found");
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM candidates")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn scheduler_lease_conflict_is_a_retryable_503() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/leases:grant"))
            .respond_with(
                ResponseTemplate::new(409).set_body_json(json!({"error": "lease_conflict"})),
            )
            .mount(&scheduler)
            .await;
        let app = scheduler_app(pool.clone(), &scheduler, None).await;
        let (worker_id, token) = register(&app, "rig-live").await;

        let (status, body) = call(
            &app,
            "POST",
            "/v1/leases:pull",
            Some(&token),
            Some(json!({"worker_id": worker_id, "max_leases": 1})),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.unwrap()["error"], "lease_conflict");
        let leases: i64 = sqlx::query_scalar("SELECT count(*) FROM leases")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(leases, 0);
    }

    /// A verifier that signals when a replay arrives and blocks until the test
    /// releases it, so cancellation and admission can be interleaved exactly.
    #[derive(Clone)]
    struct PausedVerifier {
        started: Arc<tokio::sync::Notify>,
        release: tokio::sync::watch::Receiver<bool>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    fn paused_verifier() -> (PausedVerifier, tokio::sync::watch::Sender<bool>) {
        let (sender, receiver) = tokio::sync::watch::channel(false);
        (
            PausedVerifier {
                started: Arc::new(tokio::sync::Notify::new()),
                release: receiver,
                calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            },
            sender,
        )
    }

    fn verifier_calls(pause: &PausedVerifier) -> usize {
        pause.calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn paused_verify(
        axum::extract::State(pause): axum::extract::State<PausedVerifier>,
        axum::Json(_body): axum::Json<Value>,
    ) -> axum::Json<Value> {
        pause
            .calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        pause.started.notify_one();
        let mut release = pause.release.clone();
        while !*release.borrow() {
            if release.changed().await.is_err() {
                break;
            }
        }
        axum::Json(json!({
            "status": "accepted",
            "admissible": true,
            "reason": "S_OK"
        }))
    }

    async fn paused_verifier_server(
        pause: &PausedVerifier,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server_pause = pause.clone();
        let handle = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/v1/verify", axum::routing::post(paused_verify))
                    .with_state(server_pause),
            )
            .await
            .unwrap();
        });
        (url, handle)
    }

    async fn stored_candidate(pool: &PgPool) -> (String, String) {
        sqlx::query_as(
            "SELECT c.candidate_id, c.status
               FROM candidates c JOIN leases l ON l.id = c.lease_id
              WHERE l.lease_id = 'l_test_1'",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn cancelled_submit_still_records_its_verdict() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let (pause, release) = paused_verifier();
        let (verifier_url, server) = paused_verifier_server(&pause).await;
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_demo_leases(false)
                .with_database(pool.clone(), Duration::from_secs(180))
                .with_scheduler(scheduler.uri(), "sched-token")
                .with_verifier(verifier_url),
        );
        let (worker_id, token) = register(&app, "rig-cancel").await;
        let lease = pull(&app, &worker_id, &token).await;
        let candidate = scheduler_candidate(&lease, &worker_id);

        let request_app = app.clone();
        let request_token = token.clone();
        let request = tokio::spawn(async move {
            call(
                &request_app,
                "POST",
                "/v1/candidates",
                Some(&request_token),
                Some(candidate),
            )
            .await
        });
        pause.started.notified().await;
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        release.send(true).unwrap();

        let mut stored = stored_candidate(&pool).await;
        for _ in 0..200 {
            if stored.1 != "pending" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            stored = stored_candidate(&pool).await;
        }
        assert_eq!(stored.1, "accepted", "cancellation lost the verdict");

        let (status, replay) = call(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(scheduler_candidate(&lease, &worker_id)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let replay = replay.unwrap();
        assert_eq!(replay["status"], "accepted");
        assert_eq!(replay["candidate_id"], stored.0);
        assert_eq!(verifier_calls(&pause), 1, "replay must reuse the verdict");
        server.abort();
    }

    #[tokio::test]
    async fn overloaded_verifier_answers_a_retryable_503() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let (pause, release) = paused_verifier();
        let (verifier_url, server) = paused_verifier_server(&pause).await;
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_demo_leases(false)
                .with_database(pool.clone(), Duration::from_secs(180))
                .with_scheduler(scheduler.uri(), "sched-token")
                .with_verifier(verifier_url)
                .with_verifier_limits(1, Duration::from_millis(50)),
        );
        let (worker_id, token) = register(&app, "rig-busy").await;
        let lease = pull(&app, &worker_id, &token).await;
        sqlx::query("UPDATE leases SET nonce_count = 2 WHERE lease_id = 'l_test_1'")
            .execute(&pool)
            .await
            .unwrap();
        let first = scheduler_candidate(&lease, &worker_id);
        let mut second = first.clone();
        second["nonce"] = json!(1);
        second["nonce_hex"] = json!(scheduler_nonce_offset(1));

        let first_app = app.clone();
        let first_token = token.clone();
        let first_request = tokio::spawn(async move {
            call(
                &first_app,
                "POST",
                "/v1/candidates",
                Some(&first_token),
                Some(first),
            )
            .await
        });
        pause.started.notified().await;

        let response = call_raw(
            &app,
            "POST",
            "/v1/candidates",
            Some(&token),
            Some(second.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .unwrap(),
            "1"
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "verifier_busy");
        assert_eq!(verifier_calls(&pause), 1, "overload must not replay");

        release.send(true).unwrap();
        let (status, admitted) = first_request.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(admitted.unwrap()["status"], "accepted");

        let (status, retried) =
            call(&app, "POST", "/v1/candidates", Some(&token), Some(second)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(retried.unwrap()["status"], "accepted");
        assert_eq!(verifier_calls(&pause), 2);
        server.abort();
    }

    fn perf_setting(name: &str, default: u64) -> u64 {
        env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    }

    /// Load harness: `GATEWAY_PERF_SUBMITS` concurrent candidate POSTs against
    /// a verifier with `GATEWAY_PERF_LATENCY_MS` per replay. The pool limits
    /// are explicit (`GATEWAY_PERF_DB_MAX_CONNECTIONS`, `..._ACQUIRE_MS`) so
    /// the same run compares the old 5/2000 pool with the current default.
    #[tokio::test]
    #[ignore = "load test: fires concurrent candidates at a slow verifier"]
    async fn concurrent_candidate_throughput() {
        let submits = perf_setting("GATEWAY_PERF_SUBMITS", 12).max(1);
        let latency = Duration::from_millis(perf_setting("GATEWAY_PERF_LATENCY_MS", 10_000));
        let max_connections = perf_setting(
            "GATEWAY_PERF_DB_MAX_CONNECTIONS",
            u64::from(crate::DEFAULT_DB_MAX_CONNECTIONS),
        ) as u32;
        let acquire = Duration::from_millis(perf_setting(
            "GATEWAY_PERF_DB_ACQUIRE_MS",
            crate::DEFAULT_DB_ACQUIRE_TIMEOUT_MS,
        ));
        let slots = perf_setting("GATEWAY_PERF_VERIFIER_SLOTS", 12) as usize;
        let queue_wait =
            Duration::from_millis(perf_setting("GATEWAY_PERF_VERIFIER_WAIT_MS", 1_000));
        let Some(pool) = pool_with(max_connections, acquire).await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let verifier = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/verify"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({
                        "status": "accepted",
                        "admissible": true,
                        "reason": "S_OK"
                    }))
                    .set_delay(latency),
            )
            .mount(&verifier)
            .await;
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_demo_leases(false)
                .with_database(pool.clone(), Duration::from_secs(180))
                .with_scheduler(scheduler.uri(), "sched-token")
                .with_verifier(verifier.uri())
                .with_verifier_limits(slots, queue_wait),
        );
        let (worker_id, token) = register(&app, "rig-load").await;
        let lease = pull(&app, &worker_id, &token).await;
        sqlx::query("UPDATE leases SET nonce_count = $1 WHERE lease_id = 'l_test_1'")
            .bind(submits as i64)
            .execute(&pool)
            .await
            .unwrap();

        let started = Instant::now();
        let mut requests = Vec::new();
        for index in 0..submits {
            let mut body = scheduler_candidate(&lease, &worker_id);
            body["nonce"] = json!(index);
            body["nonce_hex"] = json!(scheduler_nonce_offset(index));
            let task_app = app.clone();
            let task_token = token.clone();
            requests.push(tokio::spawn(async move {
                call(
                    &task_app,
                    "POST",
                    "/v1/candidates",
                    Some(&task_token),
                    Some(body),
                )
                .await
            }));
        }
        let (mut ok, mut busy, mut failed) = (0usize, 0usize, 0usize);
        for request in requests {
            match request.await.unwrap() {
                (StatusCode::OK, Some(body)) if body["status"] == "accepted" => ok += 1,
                (StatusCode::SERVICE_UNAVAILABLE, Some(body))
                    if body["error"] == "verifier_busy" =>
                {
                    busy += 1
                }
                (status, body) => {
                    failed += 1;
                    eprintln!("unexpected candidate result: {status} {body:?}");
                }
            }
        }
        let elapsed = started.elapsed();
        let per_minute = ok as f64 * 60.0 / elapsed.as_secs_f64();
        println!(
            "perf: {submits} concurrent candidates at {} ms verifier latency, pool {max_connections}/{} ms -> {} ms, {per_minute:.1} accepted candidates/min (ok={ok} busy={busy} failed={failed})",
            latency.as_millis(),
            acquire.as_millis(),
            elapsed.as_millis()
        );
        let stored: i64 =
            sqlx::query_scalar("SELECT count(*) FROM candidates WHERE status = 'accepted'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            stored, ok as i64,
            "one durable row per verdict, no duplicates"
        );
        let replays = verifier.received_requests().await.unwrap().len();
        assert_eq!(replays, ok, "no duplicate verifier replays");
        assert_eq!(failed, 0);
    }

    #[tokio::test]
    async fn reaper_rejects_only_stale_pending_candidates() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch_tick(&pool, 242, 900).await;
        let scheduler = mock_scheduler().await;
        let app = scheduler_app(pool.clone(), &scheduler, None).await;
        let (worker_id, token) = register(&app, "rig-live").await;
        pull(&app, &worker_id, &token).await;

        sqlx::query(
            "INSERT INTO candidates (candidate_id, lease_id, worker_id, nonce,
                score, payload_hash, status, nonce_hex)
             SELECT tag, l.id, l.worker_id, nonce, 4350, $1, 'pending', $2
               FROM leases l
               CROSS JOIN (VALUES ('stale_pending', 0), ('fresh_pending', 1)) AS v(tag, nonce)
              WHERE l.lease_id = 'l_test_1'",
        )
        .bind("ab".repeat(32))
        .bind(scheduler_nonce())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE candidates SET updated_at = now() - interval '10 minutes'
              WHERE candidate_id = 'stale_pending'",
        )
        .execute(&pool)
        .await
        .unwrap();

        let reaped = crate::reap_stale_pending(&pool, Duration::from_secs(180))
            .await
            .unwrap();
        assert_eq!(reaped, 1);
        let (stale_status, stale_reason): (String, Option<String>) = sqlx::query_as(
            "SELECT status, reason FROM candidates WHERE candidate_id = 'stale_pending'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stale_status, "rejected");
        assert_eq!(stale_reason.as_deref(), Some("verification_abandoned"));
        let fresh_status: String = sqlx::query_scalar(
            "SELECT status FROM candidates WHERE candidate_id = 'fresh_pending'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(fresh_status, "pending");
    }

    async fn register_with(pool: &PgPool, body: Value) -> (StatusCode, Option<Value>) {
        let app = router(
            GatewayState::new(Metrics::new("gateway"))
                .with_database(pool.clone(), Duration::from_secs(180)),
        );
        call(&app, "POST", "/v1/workers/register", None, Some(body)).await
    }

    #[tokio::test]
    async fn registration_persists_cpu_capability() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        let (status, body) = register_with(
            &pool,
            json!({
                "name": "rig-cpu",
                "version": "0.1.0",
                "device_mode": "cpu",
                "cpu_threads": 8,
                "gpu_count": 0,
                "engine": "bpp9000",
                "variant": "avx2"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let worker_id = body.unwrap()["worker_id"].as_str().unwrap().to_owned();
        let row = sqlx::query(
            "SELECT device_mode, cpu_threads, gpu_count, engine, variant
               FROM workers WHERE worker_id = $1",
        )
        .bind(&worker_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("device_mode"), "cpu");
        assert_eq!(row.get::<i32, _>("cpu_threads"), 8);
        assert_eq!(row.get::<i32, _>("gpu_count"), 0);
        assert_eq!(
            row.get::<Option<String>, _>("engine").as_deref(),
            Some("bpp9000")
        );
        assert_eq!(
            row.get::<Option<String>, _>("variant").as_deref(),
            Some("avx2")
        );
    }

    #[tokio::test]
    async fn legacy_registration_persists_gpu_defaults() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        let (status, body) =
            register_with(&pool, json!({"name": "rig-legacy", "version": "0.1.0"})).await;
        assert_eq!(status, StatusCode::OK);
        let worker_id = body.unwrap()["worker_id"].as_str().unwrap().to_owned();
        let row = sqlx::query(
            "SELECT device_mode, cpu_threads, gpu_count, engine, variant
               FROM workers WHERE worker_id = $1",
        )
        .bind(&worker_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("device_mode"), "gpu");
        assert_eq!(row.get::<i32, _>("cpu_threads"), 0);
        assert_eq!(row.get::<i32, _>("gpu_count"), 0);
        assert!(row.get::<Option<String>, _>("engine").is_none());
        assert!(row.get::<Option<String>, _>("variant").is_none());
    }

    #[tokio::test]
    async fn registration_rejects_inconsistent_capabilities() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        for body in [
            json!({"name": "rig", "version": "0.1.0", "device_mode": "quantum"}),
            json!({"name": "rig", "version": "0.1.0", "device_mode": "auto"}),
            json!({"name": "rig", "version": "0.1.0", "cpu_threads": 4}),
            json!({"name": "rig", "version": "0.1.0", "device_mode": "cpu", "cpu_threads": 4, "gpu_count": 1}),
            json!({"name": "rig", "version": "0.1.0", "device_mode": "gpu", "cpu_threads": 4, "gpu_count": 1}),
            json!({"name": "rig", "version": "0.1.0", "device_mode": "gpu", "cpu_threads": 0, "gpu_count": 0}),
            json!({"name": "rig", "version": "0.1.0", "device_mode": "cpu", "cpu_threads": 0}),
            json!({"name": "rig", "version": "0.1.0", "device_mode": "cpu", "cpu_threads": 2, "engine": "bpp 9000"}),
        ] {
            let (status, response) = register_with(&pool, body.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
            assert!(response.unwrap()["error"].is_string());
        }
        let workers: i64 = sqlx::query_scalar("SELECT count(*) FROM workers")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(workers, 0);
    }
}

#[tokio::test]
async fn demo_leases_can_be_disabled() {
    let app = router(GatewayState::new(Metrics::new("gateway")).with_demo_leases(false));
    let (worker_id, token) = register(&app, "rig-a").await;
    let (status, body) = call(
        &app,
        "POST",
        "/v1/leases:pull",
        Some(&token),
        Some(json!({"worker_id": worker_id, "max_leases": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body.unwrap()["error"], "leases_not_configured");
}

mod stream {
    use std::{collections::HashSet, env, time::Duration, time::Instant};

    use axum::Router;
    use futures_util::{SinkExt, StreamExt};
    use glyph_pool_common::Metrics;
    use glyph_pool_protocol::proto::{self, envelope::Body as ProtoBody, ErrorCode};
    use serde_json::{json, Value};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{client::IntoClientRequest, Message as WsMessage},
    };
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    use super::{candidate, register, router, GatewayState};

    type Client = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    fn lease() -> Value {
        json!({
            "lease_id": "l_stream_1",
            "identity": "A".repeat(60),
            "epoch": 242,
            "anchor_tick": 7,
            "nonce_start": 1_000_000,
            "nonce_count": 1_000,
            "task_hash": "ab".repeat(32),
            "expires_at_tick": 120,
            "parent_tick": 0,
            "parent_index": 4_294_967_295_u64,
            "task": {
                "mining_seed": "11".repeat(32),
                "public_key": "22".repeat(32),
                "nonce": "23".repeat(32),
                "targets": "00".repeat(4),
                "advance_threshold": 3504,
                "population_threshold": 1024,
                "solution_threshold": 4350,
                "shift_limit": 68
            }
        })
    }

    fn verdict() -> Value {
        json!({
            "candidate_id": "c_stream_1",
            "status": "accepted",
            "reason": null
        })
    }

    async fn mock_http(lease: &Value, verdict: &Value) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/leases:pull"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "lease": lease })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/candidates"))
            .respond_with(ResponseTemplate::new(200).set_body_json(verdict))
            .mount(&server)
            .await;
        server
    }

    async fn serve(app: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("ws://{addr}")
    }

    async fn setup() -> (String, String, String, MockServer) {
        let lease = lease();
        let verdict = verdict();
        let mock = mock_http(&lease, &verdict).await;
        let app = router(GatewayState::new(Metrics::new("gateway")).with_loopback_url(mock.uri()));
        let (worker_id, token) = register(&app, "rig-stream").await;
        let base = serve(app).await;
        (base, worker_id, token, mock)
    }

    async fn connect(
        base: &str,
        path: &str,
        token: &str,
        protocol: Option<&str>,
    ) -> (Client, Option<String>) {
        let mut request = format!("{base}{path}")
            .into_client_request()
            .expect("valid websocket request");
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        if let Some(protocol) = protocol {
            request
                .headers_mut()
                .insert("sec-websocket-protocol", protocol.parse().unwrap());
        }
        let (socket, response) =
            tokio::time::timeout(Duration::from_secs(5), connect_async(request))
                .await
                .expect("handshake timed out")
                .expect("handshake failed");
        let selected = response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        (socket, selected)
    }

    async fn next_message(socket: &mut Client) -> WsMessage {
        tokio::time::timeout(Duration::from_secs(5), socket.next())
            .await
            .expect("frame timed out")
            .expect("socket closed")
            .expect("websocket error")
    }

    async fn next_envelope_within(socket: &mut Client, limit: Duration) -> proto::Envelope {
        loop {
            match tokio::time::timeout(limit, socket.next())
                .await
                .expect("frame timed out")
                .expect("socket closed")
                .expect("websocket error")
            {
                WsMessage::Binary(bytes) => {
                    return proto::Envelope::decode_frame(&bytes).expect("invalid gateway frame")
                }
                WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
                other => panic!("unexpected gateway frame: {other:?}"),
            }
        }
    }

    async fn next_envelope(socket: &mut Client) -> proto::Envelope {
        next_envelope_within(socket, Duration::from_secs(5)).await
    }

    async fn next_text(socket: &mut Client) -> Value {
        loop {
            match next_message(socket).await {
                WsMessage::Text(text) => return serde_json::from_str(text.as_str()).unwrap(),
                WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
                other => panic!("unexpected gateway frame: {other:?}"),
            }
        }
    }

    async fn send_envelope(socket: &mut Client, envelope: proto::Envelope) {
        socket
            .send(WsMessage::Binary(
                envelope.encode_frame().expect("encode frame").into(),
            ))
            .await
            .unwrap();
    }

    async fn slow_candidate_mock(latency: Duration) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/leases:pull"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "lease": lease() })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/candidates"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(verdict())
                    .set_delay(latency),
            )
            .mount(&server)
            .await;
        server
    }

    fn submit_frame(correlation: &str, nonce: u64, seq: u64) -> proto::Envelope {
        let body = json!({
            "lease_id": "l_stream_1",
            "worker_id": "w_stream",
            "nonce": nonce,
            "score": 4400,
            "payload_hash": "ab".repeat(32),
        });
        let mut envelope = proto::Envelope::new(
            seq,
            ProtoBody::Submit(proto::Submit {
                candidate_json: serde_json::to_vec(&body).unwrap(),
            }),
        );
        envelope.correlation_id = correlation.to_owned();
        envelope
    }

    #[tokio::test]
    async fn pipelined_submits_verify_concurrently_and_keep_correlation() {
        // Serial forwarding would take 3 x 400 ms; one pipelined batch must
        // finish close to a single replay.
        let latency = Duration::from_millis(400);
        let mock = slow_candidate_mock(latency).await;
        let app = router(GatewayState::new(Metrics::new("gateway")).with_loopback_url(mock.uri()));
        let (_worker_id, token) = register(&app, "rig-pipe").await;
        let base = serve(app).await;
        let (mut socket, _) = connect(&base, "/v1/stream", &token, Some(proto::SUBPROTOCOL)).await;
        let _welcome = next_envelope(&mut socket).await;

        let started = Instant::now();
        for index in 0..3u64 {
            send_envelope(
                &mut socket,
                submit_frame(&format!("c{index}"), index, 2 + index),
            )
            .await;
        }
        let mut seen = HashSet::new();
        for _ in 0..3 {
            let reply = next_envelope(&mut socket).await;
            match reply.body {
                Some(ProtoBody::Verdict(_)) => {
                    seen.insert(reply.correlation_id);
                }
                other => panic!("expected verdict, got {other:?}"),
            }
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(800),
            "submits were serialized: {elapsed:?}"
        );
        assert_eq!(
            seen,
            HashSet::from(["c0".to_owned(), "c1".to_owned(), "c2".to_owned()]),
            "every pipelined submit got exactly one correlated verdict"
        );
    }

    #[tokio::test]
    async fn ping_is_answered_while_a_submit_is_in_flight() {
        let mock = slow_candidate_mock(Duration::from_millis(800)).await;
        let app = router(GatewayState::new(Metrics::new("gateway")).with_loopback_url(mock.uri()));
        let (_worker_id, token) = register(&app, "rig-ping").await;
        let base = serve(app).await;
        let (mut socket, _) = connect(&base, "/v1/stream", &token, Some(proto::SUBPROTOCOL)).await;
        let _welcome = next_envelope(&mut socket).await;

        send_envelope(&mut socket, submit_frame("slow", 0, 2)).await;
        let mut ping = proto::Envelope::new(3, ProtoBody::Ping(proto::Ping { ts_tick: 42 }));
        ping.correlation_id = "ping".to_owned();
        send_envelope(&mut socket, ping).await;

        let first = next_envelope(&mut socket).await;
        match first.body {
            Some(ProtoBody::Pong(pong)) => assert_eq!(pong.ts_tick, 42),
            other => panic!("verdict arrived before the pong: {other:?}"),
        }
    }

    fn perf_env(name: &str, default: u64) -> u64 {
        env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    }

    /// Measure candidate throughput for a client that pipelines submits on one
    /// /v1/stream session against a verifier with `GATEWAY_PERF_LATENCY_MS`
    /// (default 10 s) per replay. `GATEWAY_PERF_SUBMITS` sets the batch size.
    ///
    /// This is the load harness for the gateway's verification concurrency; it
    /// is ignored because one run deliberately takes tens of seconds.
    #[tokio::test]
    #[ignore = "load test: pipelines submits against a slow verifier"]
    async fn pipelined_candidate_throughput_is_not_serialized_by_replay() {
        let latency = Duration::from_millis(perf_env("GATEWAY_PERF_LATENCY_MS", 10_000));
        let submits = perf_env("GATEWAY_PERF_SUBMITS", 8).max(1);

        let mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/leases:pull"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"lease": lease()}))
                    .set_delay(latency),
            )
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/candidates"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(verdict())
                    .set_delay(latency),
            )
            .mount(&mock)
            .await;

        let app = router(GatewayState::new(Metrics::new("gateway")).with_loopback_url(mock.uri()));
        let (_worker_id, token) = register(&app, "rig-perf").await;
        let base = serve(app).await;
        let (mut socket, _) = connect(&base, "/v1/stream", &token, Some(proto::SUBPROTOCOL)).await;
        let _welcome = next_envelope(&mut socket).await;

        let started = Instant::now();
        for index in 0..submits {
            let body = json!({
                "lease_id": "l_perf",
                "worker_id": "w_perf",
                "nonce": index,
                "score": 4400,
                "payload_hash": "ab".repeat(32),
                "nonce_hex": format!("{:064x}", index),
            });
            let mut envelope = proto::Envelope::new(
                2 + index,
                ProtoBody::Submit(proto::Submit {
                    candidate_json: serde_json::to_vec(&body).unwrap(),
                }),
            );
            envelope.correlation_id = format!("perf-{index}");
            send_envelope(&mut socket, envelope).await;
        }

        let mut seen = HashSet::new();
        for _ in 0..submits {
            let reply = next_envelope_within(&mut socket, Duration::from_secs(180)).await;
            match reply.body {
                Some(ProtoBody::Verdict(_)) => {
                    seen.insert(reply.correlation_id);
                }
                other => panic!("expected verdict, got {other:?}"),
            }
        }
        let elapsed = started.elapsed();
        let per_minute = submits as f64 * 60.0 / elapsed.as_secs_f64();
        println!(
            "perf: {submits} pipelined submits at {} ms verifier latency -> {} ms, {per_minute:.1} candidates/min",
            latency.as_millis(),
            elapsed.as_millis()
        );
        assert_eq!(
            seen.len(),
            submits as usize,
            "one verdict per correlation id"
        );
    }

    #[tokio::test]
    async fn stream_requires_bearer_at_upgrade() {
        let (base, _worker_id, _token, _mock) = setup().await;
        let request = format!("{base}/v1/stream")
            .into_client_request()
            .expect("valid websocket request");
        let error = connect_async(request).await.expect_err("401 expected");
        match error {
            tokio_tungstenite::tungstenite::Error::Http(response) => {
                assert_eq!(response.status(), 401);
            }
            other => panic!("expected HTTP 401, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn binary_stream_grants_lease_and_returns_verdict() {
        let (base, worker_id, token, mock) = setup().await;
        let (mut socket, selected) =
            connect(&base, "/v1/stream", &token, Some(proto::SUBPROTOCOL)).await;
        assert_eq!(selected.as_deref(), Some(proto::SUBPROTOCOL));

        let welcome = next_envelope(&mut socket).await;
        assert_eq!(welcome.proto, proto::PROTO_VERSION);
        match welcome.body {
            Some(ProtoBody::Welcome(welcome)) => {
                assert_eq!(welcome.proto, proto::PROTO_VERSION);
                assert_eq!(welcome.min_supported, proto::MIN_SUPPORTED_PROTO);
            }
            other => panic!("expected welcome, got {other:?}"),
        }

        send_envelope(
            &mut socket,
            proto::Envelope::new(
                1,
                ProtoBody::LeaseRequest(proto::LeaseRequest {
                    want: 1,
                    max_cpu_ms: 0,
                    epoch: 242,
                }),
            ),
        )
        .await;
        let grant = next_envelope(&mut socket).await;
        let lease_json = match grant.body {
            Some(ProtoBody::LeaseGrant(grant)) => grant.lease_json,
            other => panic!("expected lease grant, got {other:?}"),
        };
        assert_eq!(lease_json, serde_json::to_vec(&lease()).unwrap());
        let granted: Value = serde_json::from_slice(&lease_json).unwrap();
        assert_eq!(granted, lease());

        let lease_for_candidate = granted;
        let body = candidate(&lease_for_candidate, &worker_id, 1_000_007, 4_400);
        let submit = proto::Envelope::new(
            2,
            ProtoBody::Submit(proto::Submit {
                candidate_json: serde_json::to_vec(&body).unwrap(),
            }),
        );
        send_envelope(&mut socket, submit).await;
        let verdict_env = next_envelope(&mut socket).await;
        let verdict_json = match verdict_env.body {
            Some(ProtoBody::Verdict(verdict)) => verdict.verdict_json,
            other => panic!("expected verdict, got {other:?}"),
        };
        let returned: Value = serde_json::from_slice(&verdict_json).unwrap();
        assert_eq!(returned, verdict());

        let requests = mock.received_requests().await.expect("mock requests");
        let submitted = requests
            .iter()
            .find(|request| request.url.path() == "/v1/candidates")
            .expect("candidate was forwarded");
        assert_eq!(
            submitted.headers.get("authorization").unwrap(),
            &format!("Bearer {token}")
        );
        let forwarded: Value = serde_json::from_slice(&submitted.body).unwrap();
        assert_eq!(forwarded, body);
    }

    #[tokio::test]
    async fn legacy_json_websocket_still_works() {
        let (base, worker_id, token, _mock) = setup().await;
        let (mut socket, selected) = connect(&base, "/ws/miner", &token, None).await;
        assert!(selected.is_none());

        let welcome = next_text(&mut socket).await;
        assert_eq!(welcome["type"], "welcome");

        socket
            .send(WsMessage::Text(
                json!({"type": "lease_request", "max_leases": 1})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let grant = next_text(&mut socket).await;
        assert_eq!(grant["type"], "lease");
        assert_eq!(grant["lease"], lease());

        let body = candidate(&grant["lease"], &worker_id, 1_000_007, 4_400);
        socket
            .send(WsMessage::Text(
                json!({"type": "candidate", "candidate": body})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let verdict_frame = next_text(&mut socket).await;
        assert_eq!(verdict_frame["type"], "verdict");
        assert_eq!(verdict_frame["verdict"], verdict());
    }

    async fn send_lease_request(socket: &mut Client, seq: u64) {
        send_envelope(
            socket,
            proto::Envelope::new(
                seq,
                ProtoBody::LeaseRequest(proto::LeaseRequest {
                    want: 1,
                    max_cpu_ms: 0,
                    epoch: 0,
                }),
            ),
        )
        .await;
    }

    #[tokio::test]
    async fn binary_no_eligible_identity_is_no_lease_and_polling_continues() {
        let mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/leases:pull"))
            .respond_with(
                ResponseTemplate::new(404).set_body_json(json!({"error": "no_eligible_identity"})),
            )
            .mount(&mock)
            .await;
        let app = router(GatewayState::new(Metrics::new("gateway")).with_loopback_url(mock.uri()));
        let (_worker_id, token) = register(&app, "rig-stream").await;
        let base = serve(app).await;

        let (mut socket, _) = connect(&base, "/v1/stream", &token, Some(proto::SUBPROTOCOL)).await;
        let _ = next_envelope(&mut socket).await;
        for seq in 1..=2 {
            send_lease_request(&mut socket, seq).await;
            match next_envelope(&mut socket).await.body {
                Some(ProtoBody::NoLease(_)) => {}
                other => panic!("expected no lease, got {other:?}"),
            }
        }
        let requests = mock.received_requests().await.expect("mock requests");
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.url.path() == "/v1/leases:pull")
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn legacy_no_eligible_identity_is_no_lease() {
        let mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/leases:pull"))
            .respond_with(
                ResponseTemplate::new(404).set_body_json(json!({"error": "no_eligible_identity"})),
            )
            .mount(&mock)
            .await;
        let app = router(GatewayState::new(Metrics::new("gateway")).with_loopback_url(mock.uri()));
        let (_worker_id, token) = register(&app, "rig-stream").await;
        let base = serve(app).await;

        let (mut socket, _) = connect(&base, "/ws/miner", &token, None).await;
        let welcome = next_text(&mut socket).await;
        assert_eq!(welcome["type"], "welcome");
        for _ in 0..2 {
            socket
                .send(WsMessage::Text(
                    json!({"type": "lease_request", "max_leases": 1})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
            let reply = next_text(&mut socket).await;
            assert_eq!(reply["type"], "no_lease");
        }
    }

    #[tokio::test]
    async fn binary_backend_errors_keep_auth_and_status_codes_distinct() {
        let cases = [
            (
                401u16,
                json!({"error": "invalid_token"}),
                ErrorCode::AuthFailed,
                "invalid_token",
            ),
            (
                400u16,
                json!({"error": "worker_mismatch"}),
                ErrorCode::Internal,
                "worker_mismatch",
            ),
            (
                503u16,
                json!({"error": "scheduler_unavailable"}),
                ErrorCode::UpstreamUnavailable,
                "scheduler_unavailable",
            ),
        ];
        for (status, body, expected_code, expected_message) in cases {
            let mock = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1/leases:pull"))
                .respond_with(ResponseTemplate::new(status).set_body_json(body))
                .mount(&mock)
                .await;
            let app =
                router(GatewayState::new(Metrics::new("gateway")).with_loopback_url(mock.uri()));
            let (_worker_id, token) = register(&app, "rig-stream").await;
            let base = serve(app).await;

            let (mut socket, _) =
                connect(&base, "/v1/stream", &token, Some(proto::SUBPROTOCOL)).await;
            let _ = next_envelope(&mut socket).await;
            send_lease_request(&mut socket, 1).await;
            match next_envelope(&mut socket).await.body {
                Some(ProtoBody::Error(error)) => {
                    assert_eq!(error.code, expected_code as i32, "status {status}");
                    assert_eq!(error.message, expected_message, "status {status}");
                    assert!(!error.fatal);
                }
                other => panic!("status {status}: expected an error, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn binary_ping_gets_pong() {
        let (base, _worker_id, token, _mock) = setup().await;
        let (mut socket, _) = connect(&base, "/v1/stream", &token, None).await;
        let _ = next_envelope(&mut socket).await;

        send_envelope(
            &mut socket,
            proto::Envelope::new(1, ProtoBody::Ping(proto::Ping { ts_tick: 42 })),
        )
        .await;
        let pong = next_envelope(&mut socket).await;
        match pong.body {
            Some(ProtoBody::Pong(pong)) => assert_eq!(pong.ts_tick, 42),
            other => panic!("expected pong, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn invalid_binary_frame_is_fatal() {
        let (base, _worker_id, token, _mock) = setup().await;
        let (mut socket, _) = connect(&base, "/v1/stream", &token, None).await;
        let _ = next_envelope(&mut socket).await;

        socket
            .send(WsMessage::Binary(vec![0xff, 0xff, 0xff].into()))
            .await
            .unwrap();
        let error = next_envelope(&mut socket).await;
        match error.body {
            Some(ProtoBody::Error(error)) => {
                assert_eq!(error.code, ErrorCode::InvalidFrame as i32);
                assert!(error.fatal);
            }
            other => panic!("expected error, got {other:?}"),
        }
        assert!(matches!(
            next_message(&mut socket).await,
            WsMessage::Close(_)
        ));
    }

    #[tokio::test]
    async fn oversized_binary_frame_is_fatal() {
        let (base, _worker_id, token, _mock) = setup().await;
        let (mut socket, _) = connect(&base, "/v1/stream", &token, None).await;
        let _ = next_envelope(&mut socket).await;

        socket
            .send(WsMessage::Binary(
                vec![0u8; proto::MAX_FRAME_BYTES + 1].into(),
            ))
            .await
            .unwrap();
        let error = next_envelope(&mut socket).await;
        match error.body {
            Some(ProtoBody::Error(error)) => {
                assert_eq!(error.code, ErrorCode::InvalidFrame as i32);
                assert!(error.fatal);
            }
            other => panic!("expected error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn unsupported_protocol_version_is_fatal() {
        let (base, _worker_id, token, _mock) = setup().await;
        let (mut socket, _) = connect(&base, "/v1/stream", &token, None).await;
        let _ = next_envelope(&mut socket).await;

        let mut envelope = proto::Envelope::new(1, ProtoBody::Ping(proto::Ping { ts_tick: 1 }));
        envelope.proto = 2;
        send_envelope(&mut socket, envelope).await;
        let error = next_envelope(&mut socket).await;
        match error.body {
            Some(ProtoBody::Error(error)) => {
                assert_eq!(error.code, ErrorCode::UnsupportedProtocol as i32);
                assert!(error.fatal);
            }
            other => panic!("expected error, got {other:?}"),
        }
    }
}
