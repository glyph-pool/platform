use std::{
    env,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use glyph_pool_common::Metrics;
use glyph_pool_provider::{ProviderClient, ProviderConfig};
use glyph_pool_provider_write::{ProviderWriter, WriteConfig};
use glyph_pool_submitter::{
    config::{CanaryPolicy, SubmitterConfig, SubmitterMode},
    router, SubmitterState,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use tower::ServiceExt;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

fn identity(character: char) -> String {
    character.to_string().repeat(60)
}

fn config(mode: SubmitterMode, canary_csv: &str) -> SubmitterConfig {
    SubmitterConfig::new(
        mode,
        Some(glyph_pool_provider_write::SecretToken::new(
            "internal-token",
        )),
        CanaryPolicy::from_csv(canary_csv, 1).unwrap(),
        3,
    )
}

fn state(config: SubmitterConfig) -> SubmitterState {
    SubmitterState::new(config, Metrics::new("submitter-test"))
}

fn with_providers(state: SubmitterState, server: &MockServer) -> SubmitterState {
    let writer = ProviderWriter::new(
        WriteConfig::new(server.uri(), "provider-token")
            .unwrap()
            .with_timeout(Duration::from_secs(2))
            .with_max_retries(0),
    )
    .unwrap();
    let reader =
        ProviderClient::new(ProviderConfig::new(server.uri(), Some("provider-token")).unwrap())
            .unwrap();
    state.with_providers(writer, reader)
}

async fn call(
    app: Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
) -> (StatusCode, Option<Value>) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let response = app
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).ok();
    (status, body)
}

#[tokio::test]
async fn status_without_database_is_unavailable() {
    let (status, body) = call(
        router(state(config(SubmitterMode::Disabled, ""))),
        "GET",
        "/v1/submitter/status",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body.unwrap()["reason"], "database_not_configured");
}

#[tokio::test]
async fn run_requires_internal_bearer_and_is_disabled_by_default() {
    let app = router(state(config(SubmitterMode::Disabled, "")));
    let (status, body) = call(app.clone(), "POST", "/v1/submitter/run", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body.unwrap()["error"], "missing_bearer_token");

    let (status, _) = call(
        app.clone(),
        "POST",
        "/v1/submitter/run",
        Some("wrong-token"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = call(app, "POST", "/v1/submitter/run", Some("internal-token")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body.unwrap()["error"], "submitter_disabled");
}

#[tokio::test]
async fn reset_requires_internal_bearer() {
    let (status, body) = call(
        router(state(config(SubmitterMode::Disabled, ""))),
        "POST",
        "/v1/submitter/reset",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body.unwrap()["error"], "missing_bearer_token");
}

mod database {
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
            "submitter_test_{}_{}",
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
        for migration in [
            include_str!("../../../migrations/0001_init.sql"),
            include_str!("../../../migrations/0002_live_index.sql"),
            include_str!("../../../migrations/0003_dry_run.sql"),
            include_str!("../../../migrations/0004_control_plane.sql"),
        ] {
            sqlx::raw_sql(migration).execute(&pool).await.ok()?;
        }
        admin.close().await;
        Some(pool)
    }

    struct Seeded {
        anchor_tick: i64,
    }

    async fn seed(pool: &PgPool, verifier: Value) -> Seeded {
        let epoch = 242i64;
        let anchor_tick = 92_900_000i64;
        let context_tick = anchor_tick + 10;
        sqlx::query(
            "INSERT INTO epoch_contexts
                (epoch, network_epoch, tick, threshold, advance_threshold,
                 population_threshold, freshness_window, spectrum_digest,
                 topology_hash, data_hash, nonce_rules, raw, raw_bytes, raw_sha256)
             VALUES ($1, $1, $2, 4350, 3504, 1024, 15000,
                     repeat('11', 32), repeat('22', 32), repeat('33', 32),
                     '{}'::jsonb, '{}'::jsonb, '\\x00'::bytea, '0')",
        )
        .bind(epoch)
        .bind(context_tick)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("UPDATE indexer_state SET epoch = $1, tick = $2, last_success_at = now()")
            .bind(epoch)
            .bind(context_tick)
            .execute(pool)
            .await
            .unwrap();

        let worker_id: uuid::Uuid = sqlx::query(
            "INSERT INTO workers (worker_id, name, version, token_hash)
             VALUES ('w-1', 'rig', '0.1.0', 'hash-1')
             RETURNING id",
        )
        .fetch_one(pool)
        .await
        .unwrap()
        .get("id");

        let lease_id: uuid::Uuid = sqlx::query(
            "INSERT INTO leases
                (lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
                 nonce_count, task_hash, status, expires_at_tick)
             VALUES ('l-1', $1, $2, $3, $4, 0, 1000, 'task', 'issued', $5)
             RETURNING id",
        )
        .bind(worker_id)
        .bind(identity('A'))
        .bind(epoch)
        .bind(anchor_tick)
        .bind(anchor_tick + 100)
        .fetch_one(pool)
        .await
        .unwrap()
        .get("id");

        sqlx::query(
            "INSERT INTO candidates
                (candidate_id, lease_id, worker_id, nonce, score, payload_hash,
                 status, nonce_hex, admissible, verifier)
             VALUES ('c-1', $1, $2, 1, 5258, 'hash',
                     'accepted', $3, true, $4)",
        )
        .bind(lease_id)
        .bind(worker_id)
        .bind("01220000000000000000000000000000000000000000000000000000000000ff")
        .bind(verifier)
        .execute(pool)
        .await
        .unwrap();

        Seeded { anchor_tick }
    }

    fn verdict(status: &str, verdict: &str, code: i64, dedup: &str) -> Value {
        json!({
            "mode": "live",
            "dedupId": dedup,
            "status": status,
            "verdict": verdict,
            "verdictCode": code,
            "epoch": 242,
            "receivedTick": 92900012,
            "hosted": true
        })
    }

    fn solution(dedup: &str, scored: bool, onchain: bool) -> Value {
        json!({
            "dedupId": dedup,
            "epoch": 242,
            "identity": identity('A'),
            "source": "ant-bus",
            "seed": "0".repeat(64),
            "nonce": "01220000000000000000000000000000000000000000000000000000000000ff",
            "status": if scored { "scored" } else { "queued" },
            "stagedAt": "2026-12-05T00:00:00Z",
            "onchain": if onchain { json!({"tick": 92900020, "index": 4, "depth": 5}) } else { Value::Null },
            "computedScore": 5258,
            "computedShift": 0
        })
    }

    async fn mount_submit(server: &MockServer, response: Value) {
        Mock::given(method("POST"))
            .and(path("/v1/ant/solutions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .mount(server)
            .await;
    }

    async fn post_count(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() == "POST")
            .count()
    }

    #[tokio::test]
    async fn submitted_candidate_is_polled_and_counted_once() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        let seeded = seed(
            &pool,
            json!({"status": "accepted", "admissible": true, "verdict": "accepted"}),
        )
        .await;
        assert!(seeded.anchor_tick > 0);

        let server = MockServer::start().await;
        mount_submit(&server, verdict("accepted", "accepted", 0, "ant-1")).await;
        Mock::given(method("GET"))
            .and(path("/v1/ant/solutions/ant-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(solution("ant-1", true, true)))
            .mount(&server)
            .await;

        let state = with_providers(
            state(config(SubmitterMode::Canary, &identity('A'))).with_database(pool.clone()),
            &server,
        );
        state.initialize().await.unwrap();
        let app = router(state);

        let (status, body) = call(
            app.clone(),
            "POST",
            "/v1/submitter/run",
            Some("internal-token"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        let body = body.unwrap();
        assert_eq!(body["submitted"], 1);
        assert_eq!(body["submissions"]["accepted"], 1);

        let row = sqlx::query(
            "SELECT status, dedup_id, onchain, attempts
               FROM submissions
              WHERE candidate_id = (SELECT id FROM candidates WHERE candidate_id = 'c-1')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("status"), "accepted");
        assert_eq!(row.get::<String, _>("dedup_id"), "ant-1");
        assert!(row.get::<Option<Value>, _>("onchain").is_some());
        assert_eq!(row.get::<i32, _>("attempts"), 1);

        let (status, body) = call(app, "POST", "/v1/submitter/run", Some("internal-token")).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(body.unwrap()["submitted"], 0);
        assert_eq!(post_count(&server).await, 1);
    }

    #[tokio::test]
    async fn accepted_child_ann_is_published_with_exact_hashes() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        // The verifier retains the child ANN; only its exact bytes and their
        // SHA-256 may reach `parent_anns`, never the K12 folded digest.
        let ann_hex = "deadbeef";
        seed(
            &pool,
            json!({
                "status": "accepted",
                "admissible": true,
                "verdict": "accepted",
                "recomputed": {"child_ann_hex": ann_hex}
            }),
        )
        .await;

        let server = MockServer::start().await;
        mount_submit(&server, verdict("accepted", "accepted", 0, "ant-1")).await;
        Mock::given(method("GET"))
            .and(path("/v1/ant/solutions/ant-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(solution("ant-1", true, true)))
            .mount(&server)
            .await;

        let state = with_providers(
            state(config(SubmitterMode::Canary, &identity('A'))).with_database(pool.clone()),
            &server,
        );
        state.initialize().await.unwrap();
        let (status, body) = call(
            router(state),
            "POST",
            "/v1/submitter/run",
            Some("internal-token"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body:?}");

        let row = sqlx::query(
            "SELECT ann_bytes, ann_hex, ann_sha256, raw_sha256, raw_bytes
               FROM parent_anns
              WHERE epoch = 242 AND tick = 92900020 AND index = 4",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.get::<Option<i64>, _>("ann_bytes"), Some(4));
        assert_eq!(
            row.get::<Option<String>, _>("ann_hex").as_deref(),
            Some(ann_hex)
        );
        assert_eq!(
            row.get::<Option<String>, _>("ann_sha256").as_deref(),
            Some("5f78c33274e43fa9de5659265c1d917e25c03722dcb0b8d27db8d5feaa813953")
        );
        assert_eq!(
            row.get::<String, _>("raw_sha256"),
            "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
        assert_eq!(row.get::<Vec<u8>, _>("raw_bytes"), b"{}");
    }

    #[tokio::test]
    async fn canary_gate_skips_identities_outside_the_csv() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed(
            &pool,
            json!({"status": "accepted", "admissible": true, "verdict": "accepted"}),
        )
        .await;
        let server = MockServer::start().await;
        mount_submit(&server, verdict("accepted", "accepted", 0, "ant-1")).await;

        let state = with_providers(
            state(config(SubmitterMode::Canary, &identity('B'))).with_database(pool),
            &server,
        );
        state.initialize().await.unwrap();
        let (status, body) = call(
            router(state),
            "POST",
            "/v1/submitter/run",
            Some("internal-token"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(body.unwrap()["submitted"], 0);
        assert_eq!(post_count(&server).await, 0);
    }

    #[tokio::test]
    async fn unauthorized_post_opens_the_breaker_and_stops_new_posts() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed(
            &pool,
            json!({"status": "accepted", "admissible": true, "verdict": "accepted"}),
        )
        .await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/ant/solutions"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;

        let state = with_providers(
            state(config(SubmitterMode::Canary, &identity('A'))).with_database(pool.clone()),
            &server,
        );
        state.initialize().await.unwrap();
        let app = router(state);

        let (status, body) = call(
            app.clone(),
            "POST",
            "/v1/submitter/run",
            Some("internal-token"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
        let body = body.unwrap();
        assert_eq!(body["breaker_open"], true);
        assert_eq!(body["breaker_reason"], "auth_failed");

        let state_row = sqlx::query("SELECT open, reason FROM submitter_state")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(state_row.get::<bool, _>("open"));
        assert_eq!(
            state_row.get::<Option<String>, _>("reason").unwrap(),
            "auth_failed"
        );
        let row = sqlx::query(
            "SELECT status FROM submissions
              WHERE candidate_id = (SELECT id FROM candidates WHERE candidate_id = 'c-1')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("status"), "retryable");

        let (status, _) = call(app, "POST", "/v1/submitter/run", Some("internal-token")).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(post_count(&server).await, 1);
    }

    #[tokio::test]
    async fn publish_failed_is_retracted_and_opens_the_breaker() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed(
            &pool,
            json!({"status": "accepted", "admissible": true, "verdict": "accepted"}),
        )
        .await;
        let server = MockServer::start().await;
        mount_submit(&server, verdict("rejected", "publish_failed", 11, "ant-pf")).await;

        let state = with_providers(
            state(config(SubmitterMode::Canary, &identity('A'))).with_database(pool.clone()),
            &server,
        );
        state.initialize().await.unwrap();
        let (status, body) = call(
            router(state),
            "POST",
            "/v1/submitter/run",
            Some("internal-token"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
        assert_eq!(body.unwrap()["breaker_reason"], "deposit_loss");

        let row = sqlx::query(
            "SELECT status, verdict FROM submissions
              WHERE candidate_id = (SELECT id FROM candidates WHERE candidate_id = 'c-1')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("status"), "retracted");
        assert_eq!(
            row.get::<Option<String>, _>("verdict").unwrap(),
            "publish_failed"
        );
        let state_row = sqlx::query("SELECT open, reason FROM submitter_state")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(state_row.get::<bool, _>("open"));
        assert_eq!(
            state_row.get::<Option<String>, _>("reason").unwrap(),
            "deposit_loss"
        );
    }

    #[tokio::test]
    async fn missing_verifier_signal_opens_the_breaker_without_posting() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed(&pool, json!({})).await;
        let server = MockServer::start().await;
        mount_submit(&server, verdict("accepted", "accepted", 0, "ant-1")).await;

        let state = with_providers(
            state(config(SubmitterMode::Canary, &identity('A'))).with_database(pool.clone()),
            &server,
        );
        state.initialize().await.unwrap();
        let state = with_providers(state, &server);
        let (status, body) = call(
            router(state),
            "POST",
            "/v1/submitter/run",
            Some("internal-token"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
        assert_eq!(body.unwrap()["breaker_reason"], "verifier_signal_absent");
        assert_eq!(post_count(&server).await, 0);
        let state_row = sqlx::query("SELECT open, reason FROM submitter_state")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(state_row.get::<bool, _>("open"));
        assert_eq!(
            state_row.get::<Option<String>, _>("reason").unwrap(),
            "verifier_signal_absent"
        );
    }

    #[tokio::test]
    async fn one_solution_per_identity_per_tick_selects_a_single_candidate() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed(
            &pool,
            json!({"status": "accepted", "admissible": true, "verdict": "accepted"}),
        )
        .await;
        // A second accepted candidate for the same identity: only one may be
        // claimed per pass, and no retry may race it.
        sqlx::query(
            "INSERT INTO leases
                (lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
                 nonce_count, task_hash, status, expires_at_tick)
             SELECT 'l-2', worker_id, $1, epoch, anchor_tick, 0, 1000,
                    'task', 'issued', expires_at_tick
               FROM leases WHERE lease_id = 'l-1'",
        )
        .bind(identity('A'))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO candidates
                (candidate_id, lease_id, worker_id, nonce, score, payload_hash,
                 status, nonce_hex, admissible, verifier)
             SELECT 'c-2', l.id, l.worker_id, 1, 5000, 'hash', 'accepted',
                    $1, true, $2
               FROM leases l WHERE l.lease_id = 'l-2'",
        )
        .bind("ff".to_owned() + &"00".repeat(31))
        .bind(json!({"status": "accepted", "admissible": true, "verdict": "accepted"}))
        .execute(&pool)
        .await
        .unwrap();

        let server = MockServer::start().await;
        mount_submit(&server, verdict("accepted", "accepted", 0, "ant-1")).await;
        Mock::given(method("GET"))
            .and(path("/v1/ant/solutions/ant-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(solution("ant-1", true, true)))
            .mount(&server)
            .await;

        let state = with_providers(
            state(config(SubmitterMode::Canary, &identity('A'))).with_database(pool.clone()),
            &server,
        );
        state.initialize().await.unwrap();
        let (status, body) = call(
            router(state),
            "POST",
            "/v1/submitter/run",
            Some("internal-token"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(body.unwrap()["submitted"], 1);
        assert_eq!(post_count(&server).await, 1);
        let rows: i64 = sqlx::query("SELECT count(*) AS count FROM submissions")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("count");
        assert_eq!(rows, 1);
    }

    #[tokio::test]
    async fn status_reports_counts_and_reset_closes_a_manual_breaker() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed(
            &pool,
            json!({"status": "accepted", "admissible": true, "verdict": "accepted"}),
        )
        .await;
        sqlx::query(
            "INSERT INTO submissions (candidate_id, epoch, identity, parent_tick, parent_index,
                                      anchor_tick, nonce, claimed_score, mode, status)
             VALUES ((SELECT id FROM candidates LIMIT 1), 242, $1, 0, 4294967295,
                     92900000, $2, 5258, 'canary', 'submitted')",
        )
        .bind(identity('A'))
        .bind("01220000000000000000000000000000000000000000000000000000000000ff")
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE submitter_state SET open = true, reason = 'auth_failed', opened_at = now()",
        )
        .execute(&pool)
        .await
        .unwrap();

        let state =
            state(config(SubmitterMode::Canary, &identity('A'))).with_database(pool.clone());
        let app = router(state);

        let (status, body) = call(app.clone(), "GET", "/v1/submitter/status", None).await;
        assert_eq!(status, StatusCode::OK);
        let body = body.unwrap();
        assert_eq!(body["mode"], "canary");
        assert_eq!(body["open"], true);
        assert_eq!(body["reason"], "auth_failed");
        assert_eq!(body["submissions"]["total"], 1);
        assert_eq!(body["submissions"]["pending"], 1);

        let (status, body) = call(
            app.clone(),
            "POST",
            "/v1/submitter/reset",
            Some("internal-token"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.unwrap()["open"], false);

        let (_, body) = call(app, "GET", "/v1/submitter/status", None).await;
        assert_eq!(body.unwrap()["open"], false);
    }
}
