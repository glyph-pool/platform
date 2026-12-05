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
use base64::Engine as _;
use glyph_pool_common::Metrics;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;

use crate::{router, targets_from_bits, SchedulerState, WINDOW_WIDTH};

const TOKEN: &str = "sched-secret";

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
        "scheduler_test_{}_{}",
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
    ] {
        sqlx::raw_sql(migration).execute(&pool).await.ok()?;
    }
    admin.close().await;
    Some(pool)
}

fn hex32(byte: &str) -> String {
    byte.repeat(32)
}

fn public_key_base64() -> String {
    base64::engine::general_purpose::STANDARD.encode([0x42u8; 32])
}

fn targets_bits(shift_limit: usize) -> String {
    // Provider task data is one character per target.
    "0".repeat(WINDOW_WIDTH + shift_limit)
}

async fn seed_index(pool: &PgPool, epoch: i64, last_success_sql: &str) {
    sqlx::query(&format!(
        "INSERT INTO indexer_state (singleton, epoch, tick, last_success_at)
         VALUES (true, {epoch}, 92900000, {last_success_sql})
         ON CONFLICT (singleton) DO UPDATE SET
            epoch = EXCLUDED.epoch,
            tick = EXCLUDED.tick,
            last_success_at = EXCLUDED.last_success_at"
    ))
    .execute(pool)
    .await
    .unwrap();

    let nonce_rules = json!({
        "modeMin": 2, "modeMax": 2, "lMask": 15, "algoByte": 1,
        "lMin": 1, "lMax": 10, "kMin": 0, "kMax": 255
    });
    sqlx::query(
        "INSERT INTO epoch_contexts (
            epoch, network_epoch, tick, initial_tick, threshold,
            advance_threshold, population_threshold, freshness_window,
            spectrum_digest, topology_hash, data_hash, nonce_rules, raw,
            raw_bytes, raw_sha256
         ) VALUES ($1, 242, 92900000, 92800000, 4350, 3504, 1024, 15000,
                   $2, $3, $4, $5::jsonb, '{}'::jsonb, '{}'::bytea, $6)",
    )
    .bind(epoch)
    .bind(hex32("11"))
    .bind(hex32("22"))
    .bind(hex32("33"))
    .bind(nonce_rules)
    .bind(hex32("aa"))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO pool_assignments (
            epoch, identity, public_key, live, should_mine_for, qualified, priority, raw
         ) VALUES ($1, $2, $3, true, true, true, 5, '{}'::jsonb)",
    )
    .bind(epoch)
    .bind("A".repeat(60))
    .bind(public_key_base64())
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO provider_roots (
            epoch, identity, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES ($1, $2, 'ok', 1, $3, 'aa', $3, '{}'::bytea, '{}'::jsonb)",
    )
    .bind(epoch)
    .bind("A".repeat(60))
    .bind(hex32("bb"))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO anchors (
            epoch, tick, status, digest, raw, raw_bytes, raw_sha256
         ) VALUES ($1, 1000, 'ok', $2, '{}'::jsonb, '{}'::bytea, $3)",
    )
    .bind(epoch)
    .bind(hex32("33"))
    .bind(hex32("cc"))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO task_data (
            epoch, anchor_tick, valid, tick, base_hour, shift_limit, targets,
            data_hash, payload_hash, raw, raw_bytes
         ) VALUES ($1, 1000, true, 92900000, 92800000, 68, $2, $3, $4,
                   '{}'::jsonb, '{}'::bytea)",
    )
    .bind(epoch)
    .bind(targets_bits(68))
    .bind(hex32("33"))
    .bind(hex32("dd"))
    .execute(pool)
    .await
    .unwrap();
}

fn app(pool: PgPool) -> Router {
    router(SchedulerState::new(
        pool,
        TOKEN,
        Duration::from_secs(180),
        &Metrics::new("scheduler"),
    ))
}

async fn grant(app: &Router, token: Option<&str>, worker_id: &str) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/v1/leases:grant")
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let request = builder
        .body(Body::from(json!({ "worker_id": worker_id }).to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[test]
fn targets_require_window_plus_shift_and_keep_one_byte_per_target() {
    assert!(targets_from_bits("1000000", 68).is_err());
    let negative = targets_from_bits("10000001", -1).unwrap_err();
    assert!(negative.contains("negative"));
    assert!(targets_from_bits("2".repeat(WINDOW_WIDTH + 68).as_str(), 68).is_err());

    // A real provider target string is one character per target.
    let mut raw = String::from("0101");
    raw.push_str(&"1".repeat(WINDOW_WIDTH + 68 - 4));
    let bytes = targets_from_bits(&raw, 68).unwrap();
    assert_eq!(bytes.len(), 8828);
    assert_eq!(&bytes[..4], &[0, 1, 0, 1]);
    assert_eq!(bytes[4], 1);

    // Trailing characters past the required window are ignored.
    let mut longer = raw.clone();
    longer.push_str("0101");
    assert_eq!(targets_from_bits(&longer, 68).unwrap(), bytes);
}

#[tokio::test]
async fn grant_returns_task_bearing_lease() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let app = app(pool.clone());

    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    let lease = &body["lease"];
    assert_eq!(lease["epoch"], 242);
    assert_eq!(lease["anchor_tick"], 1000);
    assert_eq!(lease["nonce_count"], 1);
    assert_eq!(lease["identity"], "A".repeat(60));

    let task = &lease["task"];
    assert_eq!(task["mining_seed"], hex32("11"));
    assert_eq!(task["anchor"], hex32("33"));
    assert_eq!(task["advance_threshold"], 3504);
    assert_eq!(task["population_threshold"], 1024);
    assert_eq!(task["solution_threshold"], 4350);
    assert_eq!(task["shift_limit"], 68);

    let targets_hex = task["targets"].as_str().unwrap();
    let targets = hex_decode(targets_hex);
    assert_eq!(targets.len(), 8828);
    assert_eq!(lease["task_hash"], super::sha256_hex(&targets));

    let nonce_hex = task["nonce"].as_str().unwrap();
    let nonce = hex_decode(nonce_hex);
    assert_eq!(nonce.len(), 32);
    assert_eq!(nonce[0], 1);
    assert_eq!(nonce[1], 0x21);
    assert_eq!(nonce[2], 0);
    assert_eq!(lease["nonce_start"].as_u64().unwrap(), 0);
    assert_eq!(&nonce[24..], &[0u8; 8]);

    let public_key = task["public_key"].as_str().unwrap();
    assert_eq!(public_key, hex_encode(&[0x42u8; 32]));
}

#[tokio::test]
async fn grant_prefers_a_verified_parent_tree_node() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    // Ant children draw K from the epoch rules, so require a non-zero K.
    sqlx::query(
        "UPDATE epoch_contexts
            SET nonce_rules = jsonb_set(nonce_rules, '{kMin}', '1')
          WHERE epoch = 242",
    )
    .execute(&pool)
    .await
    .unwrap();

    let parent_ann = "deadbeef";
    let parent_ann_sha = super::sha256_hex(&hex_decode(parent_ann));
    sqlx::query(
        "INSERT INTO parent_anns (
            epoch, tick, index, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES (242, 500, 1, 'ok', 4, $1, $2, $1, '{}'::bytea, '{}'::jsonb)",
    )
    .bind(&parent_ann_sha)
    .bind(parent_ann)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tree_nodes (
            epoch, identity, self_tick, self_index, parent_tick, parent_index,
            anchor_tick, depth, score, shift, child_count, nonce,
            raw, raw_bytes, raw_sha256
         ) VALUES (242, $1, 500, 1, 400, 2, 92900000, 1, 5000, 5, 0, 'aa',
                   '{}'::jsonb, '{}'::bytea, $2)",
    )
    .bind("A".repeat(60))
    .bind(hex32("ee"))
    .execute(&pool)
    .await
    .unwrap();

    let app = app(pool);
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    let lease = &body["lease"];
    assert_eq!(lease["parent_tick"], 500);
    assert_eq!(lease["parent_index"], 1);
    let task = &lease["task"];
    assert_eq!(task["parent_ann"], parent_ann);
    assert_eq!(task["parent_shift"], 5);
    let nonce = hex_decode(task["nonce"].as_str().unwrap());
    assert_eq!(nonce[2], 1);
}

#[tokio::test]
async fn grant_ignores_a_parent_outside_anchor_freshness() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let parent_ann = "deadbeef";
    let parent_ann_sha = super::sha256_hex(&hex_decode(parent_ann));
    sqlx::query(
        "INSERT INTO parent_anns (
            epoch, tick, index, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES (242, 500, 1, 'ok', 4, $1, $2, $1, '{}'::bytea, '{}'::jsonb)",
    )
    .bind(&parent_ann_sha)
    .bind(parent_ann)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tree_nodes (
            epoch, identity, self_tick, self_index, parent_tick, parent_index,
            anchor_tick, depth, score, shift, child_count, nonce,
            raw, raw_bytes, raw_sha256
         ) VALUES (242, $1, 500, 1, 400, 2, 1, 1, 5000, 5, 0, 'aa',
                   '{}'::jsonb, '{}'::bytea, $2)",
    )
    .bind("A".repeat(60))
    .bind(hex32("ee"))
    .execute(&pool)
    .await
    .unwrap();

    let app = app(pool);
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 0);
    assert_eq!(body["lease"]["parent_index"], u32::MAX as u64);
    assert!(body["lease"]["task"].get("parent_ann").is_none());
}

#[tokio::test]
async fn grant_requires_scheduler_token() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let app = app(pool);

    let (status, body) = grant(&app, Some("wrong"), "w_test").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_scheduler_token");

    let (status, _) = grant(&app, None, "w_test").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn grant_without_task_data_is_a_typed_404() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    sqlx::query("DELETE FROM task_data")
        .execute(&pool)
        .await
        .unwrap();
    let app = app(pool);

    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "no_task_data");
}

#[tokio::test]
async fn grant_without_a_live_root_is_a_typed_404() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    sqlx::query("DELETE FROM provider_roots")
        .execute(&pool)
        .await
        .unwrap();
    let app = app(pool);

    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "no_eligible_identity");
}

#[tokio::test]
async fn grant_with_a_stale_index_is_a_typed_503() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now() - interval '1 hour'").await;
    let app = app(pool);

    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "no_fresh_epoch");
}

fn hex_decode(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
