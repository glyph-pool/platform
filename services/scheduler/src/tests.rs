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

use crate::{
    policy::SeatMode, router, targets_from_bits, AntColonyConfig, PhaseArmConfig, SchedulerState,
    WINDOW_WIDTH,
};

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
        .max_connections(4)
        .connect_with(options)
        .await
        .ok()?;
    for migration in [
        include_str!("../../../migrations/0001_init.sql"),
        include_str!("../../../migrations/0002_live_index.sql"),
        include_str!("../../../migrations/0003_dry_run.sql"),
        include_str!("../../../migrations/0004_control_plane.sql"),
        include_str!("../../../migrations/0010_lease_singleton.sql"),
        include_str!("../../../migrations/0014_scheduler_ant_colony.sql"),
        include_str!("../../../migrations/0018_worker_capabilities.sql"),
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
    app_with_policy(pool, SeatMode::default(), 0, 4)
}

fn app_with_policy(
    pool: PgPool,
    seat_mode: SeatMode,
    explore_percent: u8,
    frontier_top_n: usize,
) -> Router {
    router(
        SchedulerState::new(
            pool,
            TOKEN,
            Duration::from_secs(180),
            &Metrics::new("scheduler"),
        )
        .with_seat_policy(seat_mode, explore_percent, frontier_top_n),
    )
}

fn app_with_ant_colony(
    pool: PgPool,
    focus_size: usize,
    parent_attempts: i64,
    arms: Vec<(u8, u8)>,
    ant_colony: AntColonyConfig,
) -> Router {
    router(
        SchedulerState::new(
            pool,
            TOKEN,
            Duration::from_secs(180),
            &Metrics::new("scheduler"),
        )
        .with_focus(
            None,
            196,
            focus_size,
            0,
            parent_attempts,
            64,
            arms,
            0.0,
            false,
            false,
        )
        .with_ant_colony(ant_colony),
    )
}

/// Router with phase-specific L/K arm selection and no other overrides.
fn app_with_phase_arms(pool: PgPool, arm_phases: PhaseArmConfig) -> Router {
    router(
        SchedulerState::new(
            pool,
            TOKEN,
            Duration::from_secs(180),
            &Metrics::new("scheduler"),
        )
        .with_phase_arms(true, arm_phases),
    )
}

/// Router that prefers a fresh parent anchor and only widens to the hard bound.
fn app_with_parent_freshness(pool: PgPool, fresh_ticks: i64, max_ticks: i64) -> Router {
    router(
        SchedulerState::new(
            pool,
            TOKEN,
            Duration::from_secs(180),
            &Metrics::new("scheduler"),
        )
        .with_parent_freshness(fresh_ticks, max_ticks),
    )
}

/// Router configured like the live focus experiment: one allowlisted identity,
/// one frontier slot, no exploration/UCT, a fixed L/K arm, and the live plateau
/// knobs passed explicitly so tests can shrink them.
fn app_with_focus_policy(
    pool: PgPool,
    parent_attempts: i64,
    plateau_ticks: i64,
    parent_score_band: i64,
) -> Router {
    let ant_colony = AntColonyConfig {
        plateau_ticks,
        stats_refresh_secs: 0,
        ..AntColonyConfig::default()
    };
    router(
        SchedulerState::new(
            pool,
            TOKEN,
            Duration::from_secs(180),
            &Metrics::new("scheduler"),
        )
        .with_identity_allowlist(vec!["A".repeat(60)])
        .with_focus(
            None,
            0,
            1,
            32,
            parent_attempts,
            parent_score_band,
            vec![(1, 0)],
            0.0,
            false,
            false,
        )
        .with_seat_policy(SeatMode::Incumbent, 0, 1)
        .with_ant_colony(ant_colony),
    )
}

/// Router with explicit GPU root/parent budgets and a CPU-only budget.
fn app_with_budgets(pool: PgPool, gpu_root: u64, gpu_parent: u64, cpu: u64) -> Router {
    router(
        SchedulerState::new(
            pool,
            TOKEN,
            Duration::from_secs(180),
            &Metrics::new("scheduler"),
        )
        .with_nonce_count(gpu_root)
        .with_parent_nonce_count(gpu_parent)
        .with_cpu_nonce_count(cpu),
    )
}

async fn seed_worker(
    pool: &PgPool,
    worker_id: &str,
    device_mode: &str,
    cpu_threads: i64,
    gpu_count: i64,
) {
    sqlx::query(
        "INSERT INTO workers (
            worker_id, name, version, token_hash, device_mode, cpu_threads,
            gpu_count
         ) VALUES ($1, $1, '0.1.0', $2, $3, $4, $5)",
    )
    .bind(worker_id)
    .bind(format!("token-{worker_id}"))
    .bind(device_mode)
    .bind(cpu_threads as i32)
    .bind(gpu_count as i32)
    .execute(pool)
    .await
    .unwrap();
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

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn seed_identity(pool: &PgPool, epoch: i64, identity: &str, qualified: bool) {
    sqlx::query(
        "INSERT INTO pool_assignments (
            epoch, identity, public_key, live, should_mine_for, qualified,
            priority, effective_bc_score, raw
         ) VALUES ($1, $2, $3, true, true, $4, 1, 0, '{}'::jsonb)",
    )
    .bind(epoch)
    .bind(identity)
    .bind(public_key_base64())
    .bind(qualified)
    .execute(pool)
    .await
    .unwrap();
}

async fn seed_root(pool: &PgPool, epoch: i64, identity: &str) {
    sqlx::query(
        "INSERT INTO provider_roots (
            epoch, identity, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES ($1, $2, 'ok', 1, $3, 'aa', $3, '{}'::bytea, '{}'::jsonb)",
    )
    .bind(epoch)
    .bind(identity)
    .bind(hex32("bb"))
    .execute(pool)
    .await
    .unwrap();
}

async fn seed_prediction(
    pool: &PgPool,
    epoch: i64,
    identity: &str,
    qualified: bool,
    position: Option<i64>,
    observed_tick: Option<i64>,
    raw: Value,
) {
    sqlx::query(
        "INSERT INTO prediction_identities (
            epoch, identity, qualified, next_epoch_position, observed_tick,
            raw, raw_bytes, raw_sha256
         ) VALUES ($1, $2, $3, $4, $5, $6, '{}'::bytea, $7)",
    )
    .bind(epoch)
    .bind(identity)
    .bind(qualified)
    .bind(position)
    .bind(observed_tick)
    .bind(raw)
    .bind(hex32("ab"))
    .execute(pool)
    .await
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn seed_parent(
    pool: &PgPool,
    identity: &str,
    tick: i64,
    index: i64,
    shift: i64,
    score: i64,
    child_count: i64,
    ann: &str,
) {
    seed_parent_full(
        pool,
        identity,
        tick,
        index,
        shift,
        score,
        child_count,
        ann,
        92_900_000,
        1,
    )
    .await;
}

/// Seed the anchor digest and task snapshot a fresh parent lease reuses, the
/// way the live indexer keeps a task snapshot per accepted anchor.
async fn seed_task_anchor(pool: &PgPool, epoch: i64, anchor_tick: i64) {
    let digest = format!("{:064x}", u64::try_from(anchor_tick).unwrap_or(0));
    sqlx::query(
        "INSERT INTO anchors (epoch, tick, status, digest, raw, raw_bytes, raw_sha256)
         VALUES ($1, $2, 'ok', $3, '{}'::jsonb, '{}'::bytea, $4)
         ON CONFLICT (epoch, tick) DO NOTHING",
    )
    .bind(epoch)
    .bind(anchor_tick)
    .bind(&digest)
    .bind(hex32("cc"))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO task_data (
            epoch, anchor_tick, valid, tick, base_hour, shift_limit, targets,
            data_hash, payload_hash, raw, raw_bytes
         ) VALUES ($1, $2, true, 92900000, 92800000, 68, $3, $4, $5,
                   '{}'::jsonb, '{}'::bytea)
         ON CONFLICT (epoch, anchor_tick) DO NOTHING",
    )
    .bind(epoch)
    .bind(anchor_tick)
    .bind(targets_bits(68))
    .bind(&digest)
    .bind(hex32("dd"))
    .execute(pool)
    .await
    .unwrap();
}

/// Seed a task-bearing parent tree node that a child lease can descend from.
async fn seed_verified_parent(pool: &PgPool) {
    seed_task_anchor(pool, 242, 92_900_000).await;
    // Ant children draw K from the epoch rules, so require a non-zero K.
    sqlx::query(
        "UPDATE epoch_contexts
            SET nonce_rules = jsonb_set(nonce_rules, '{kMin}', '1')
          WHERE epoch = 242",
    )
    .execute(pool)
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
    .execute(pool)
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
    .execute(pool)
    .await
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn seed_parent_full(
    pool: &PgPool,
    identity: &str,
    tick: i64,
    index: i64,
    shift: i64,
    score: i64,
    child_count: i64,
    ann: &str,
    anchor_tick: i64,
    depth: i64,
) {
    seed_task_anchor(pool, 242, anchor_tick).await;
    let sha = super::sha256_hex(&hex_decode(ann));
    sqlx::query(
        "INSERT INTO parent_anns (
            epoch, tick, index, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES (242, $1, $2, 'ok', $3, $4, $5, $4, '{}'::bytea, '{}'::jsonb)",
    )
    .bind(tick)
    .bind(index)
    .bind(hex_decode(ann).len() as i64)
    .bind(&sha)
    .bind(ann)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tree_nodes (
            epoch, identity, self_tick, self_index, parent_tick, parent_index,
            anchor_tick, depth, score, shift, child_count, nonce,
            raw, raw_bytes, raw_sha256
         ) VALUES (242, $1, $2, $3, 400, 2, $4, $5, $6, $7, $8, 'aa',
                   '{}'::jsonb, '{}'::bytea, $9)",
    )
    .bind(identity)
    .bind(tick)
    .bind(index)
    .bind(anchor_tick)
    .bind(depth)
    .bind(score)
    .bind(shift)
    .bind(child_count)
    .bind(hex32("ee"))
    .execute(pool)
    .await
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn seed_tree_node(
    pool: &PgPool,
    identity: &str,
    tick: i64,
    index: i64,
    parent_tick: i64,
    parent_index: i64,
    anchor_tick: i64,
    depth: i64,
    score: i64,
    shift: i64,
    ann: &str,
) {
    let ann_bytes = hex_decode(ann);
    let sha = super::sha256_hex(&ann_bytes);
    sqlx::query(
        "INSERT INTO parent_anns (
            epoch, tick, index, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES (242, $1, $2, 'ok', $3, $4, $5, $4, '{}'::bytea, '{}'::jsonb)",
    )
    .bind(tick)
    .bind(index)
    .bind(ann_bytes.len() as i64)
    .bind(&sha)
    .bind(ann)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tree_nodes (
            epoch, identity, self_tick, self_index, parent_tick, parent_index,
            anchor_tick, depth, score, shift, child_count, nonce,
            raw, raw_bytes, raw_sha256
         ) VALUES (242, $1, $2, $3, $4, $5, $6, $7, $8, $9, 0, 'aa',
                   '{}'::jsonb, '{}'::bytea, $10)",
    )
    .bind(identity)
    .bind(tick)
    .bind(index)
    .bind(parent_tick)
    .bind(parent_index)
    .bind(anchor_tick)
    .bind(depth)
    .bind(score)
    .bind(shift)
    .bind(hex32("ee"))
    .execute(pool)
    .await
    .unwrap();
}

/// Seed `count` historical leases against one parent. The plateau policy counts
/// leases regardless of status, so this reproduces an exhausted attempt budget
/// without tripping the one-in-flight indexes.
async fn seed_attempt_leases(
    pool: &PgPool,
    identity: &str,
    parent_tick: i64,
    parent_index: i64,
    count: i64,
    status: &str,
) {
    sqlx::query(
        "INSERT INTO workers (worker_id, name, version, token_hash)
         VALUES ('w_plateau', 'worker', '0.1.0', 'hash-plateau')
         ON CONFLICT (worker_id) DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO leases (
            lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
            nonce_count, task_hash, status, expires_at_tick, parent_tick,
            parent_index, task
         ) SELECT 'l_attempt_' || g, w.id, $1, 242, 1000, 0, 16, 'task', $2,
                  1, $3, $4, '{}'::jsonb
             FROM workers w, generate_series(1, $5) g
            WHERE w.worker_id = 'w_plateau'",
    )
    .bind(identity)
    .bind(status)
    .bind(parent_tick)
    .bind(parent_index)
    .bind(count)
    .execute(pool)
    .await
    .unwrap();
}

/// Record a finished lease so the seat-fairness signals advance, mirroring the
/// gateway/worker lifecycle after each pull.
async fn seed_released_lease(pool: &PgPool, lease_id: &str, identity: &str, round: i64) {
    sqlx::query(
        "INSERT INTO workers (worker_id, name, version, token_hash)
         VALUES ('w_fair', 'worker', '0.1.0', 'hash-fair')
         ON CONFLICT (worker_id) DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO leases (
            lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
            nonce_count, task_hash, status, expires_at_tick, created_at
         ) SELECT $1, w.id, $2, 242, 1000, 0, 16, 'task', 'released', 1,
                  now() + make_interval(secs => $3)
             FROM workers w WHERE w.worker_id = 'w_fair'",
    )
    .bind(lease_id)
    .bind(identity)
    .bind(round)
    .execute(pool)
    .await
    .unwrap();
}

async fn seed_expired_lease(
    pool: &PgPool,
    lease_id: &str,
    identity: &str,
    parent_tick: i64,
    parent_index: i64,
) {
    sqlx::query(
        "INSERT INTO workers (worker_id, name, version, token_hash)
         VALUES ('w_plateau', 'worker', '0.1.0', 'hash-plateau')
         ON CONFLICT (worker_id) DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO leases (
            lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
            nonce_count, task_hash, status, expires_at_tick, parent_tick,
            parent_index, task
         ) SELECT $1, id, $2, 242, 1000, 0, 16, 'task', 'expired', 1, $3, $4,
                  '{}'::jsonb
             FROM workers WHERE worker_id = 'w_plateau'",
    )
    .bind(lease_id)
    .bind(identity)
    .bind(parent_tick)
    .bind(parent_index)
    .execute(pool)
    .await
    .unwrap();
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
    // Keep the first grant on the plain root probe so this vector checks the
    // canonical L10/K0 root arm rather than the bounded K36 bootstrap.
    let app = app_with_phase_arms(
        pool.clone(),
        PhaseArmConfig {
            root_bootstrap_percent: 0,
            ..PhaseArmConfig::default()
        },
    );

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
    // Phase root probe: L10 with K0 (0x20 | 10).
    assert_eq!(nonce[1], 0x2a);
    assert_eq!(nonce[2], 0);
    assert_eq!(lease["nonce_start"].as_u64().unwrap(), 0);
    assert_eq!(&nonce[24..], &[0u8; 8]);

    let public_key = task["public_key"].as_str().unwrap();
    assert_eq!(public_key, hex_encode(&[0x42u8; 32]));
}

#[tokio::test]
async fn cpu_only_worker_gets_the_small_cpu_budget() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    seed_worker(&pool, "w_cpu", "cpu", 8, 0).await;
    let app = app_with_budgets(pool.clone(), 512, 2048, 16);

    let (status, body) = grant(&app, Some(TOKEN), "w_cpu").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["nonce_count"], 16);

    let (status, body) = get(&app, "/v1/scheduler/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["capability_budgets"]["cpu_nonce_count"], 16);
    assert_eq!(body["capability_budgets"]["gpu_nonce_count"], 512);
    assert_eq!(body["capability_budgets"]["gpu_parent_nonce_count"], 2048);
    assert_eq!(body["last_selection"]["device_mode"], "cpu");
    assert_eq!(body["last_selection"]["cpu_threads"], 8);
    assert_eq!(body["last_selection"]["gpu_count"], 0);
    assert_eq!(body["last_selection"]["nonce_count"], 16);
}

#[tokio::test]
async fn gpu_worker_gets_the_configured_root_budget() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    seed_worker(&pool, "w_gpu", "gpu", 0, 2).await;
    let app = app_with_budgets(pool, 512, 2048, 16);

    let (status, body) = grant(&app, Some(TOKEN), "w_gpu").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["nonce_count"], 512);
}

#[tokio::test]
async fn both_worker_gets_the_configured_root_budget() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    seed_worker(&pool, "w_both", "both", 4, 1).await;
    let app = app_with_budgets(pool, 512, 2048, 16);

    let (status, body) = grant(&app, Some(TOKEN), "w_both").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["nonce_count"], 512);
}

#[tokio::test]
async fn legacy_worker_without_a_capability_row_keeps_the_gpu_budget() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let app = app_with_budgets(pool, 512, 2048, 16);

    let (status, body) = grant(&app, Some(TOKEN), "w_legacy").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["nonce_count"], 512);
}

#[tokio::test]
async fn cpu_budget_is_capped_below_the_gpu_range() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let app = app_with_budgets(pool, 512, 2048, 4096);
    let (status, body) = get(&app, "/v1/scheduler/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["capability_budgets"]["cpu_nonce_count"], 32);
}

#[tokio::test]
async fn cpu_only_worker_never_gets_the_gpu_parent_range() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    seed_verified_parent(&pool).await;
    seed_worker(&pool, "w_cpu_parent", "cpu", 4, 0).await;

    let app = app_with_budgets(pool, 512, 2048, 16);
    let (status, body) = grant(&app, Some(TOKEN), "w_cpu_parent").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 500);
    assert_eq!(body["lease"]["nonce_count"], 16);
}

#[tokio::test]
async fn gpu_worker_gets_the_configured_parent_budget() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    seed_verified_parent(&pool).await;
    seed_worker(&pool, "w_gpu_parent", "gpu", 0, 2).await;

    let app = app_with_budgets(pool, 512, 2048, 16);
    let (status, body) = grant(&app, Some(TOKEN), "w_gpu_parent").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 500);
    assert_eq!(body["lease"]["nonce_count"], 2048);
}

#[tokio::test]
async fn both_worker_gets_the_configured_parent_budget() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    seed_verified_parent(&pool).await;
    seed_worker(&pool, "w_both_parent", "both", 4, 1).await;

    let app = app_with_budgets(pool, 512, 2048, 16);
    let (status, body) = grant(&app, Some(TOKEN), "w_both_parent").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 500);
    assert_eq!(body["lease"]["nonce_count"], 2048);
}

#[tokio::test]
async fn root_probe_uses_l10_k0() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let app = app_with_phase_arms(
        pool,
        PhaseArmConfig {
            root_bootstrap_percent: 0,
            ..PhaseArmConfig::default()
        },
    );
    let (status, body) = grant(&app, Some(TOKEN), "w_root").await;
    assert_eq!(status, StatusCode::OK);
    let plan = &body["lease"]["task"]["search_plan"];
    assert_eq!(plan["arm_l"], 10);
    assert_eq!(plan["arm_k"], 0);
}

#[tokio::test]
async fn root_bootstrap_uses_l10_k36() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let app = app_with_phase_arms(
        pool,
        PhaseArmConfig {
            root_bootstrap_percent: 100,
            ..PhaseArmConfig::default()
        },
    );
    let (status, body) = grant(&app, Some(TOKEN), "w_boot").await;
    assert_eq!(status, StatusCode::OK);
    let plan = &body["lease"]["task"]["search_plan"];
    assert_eq!(plan["arm_l"], 10);
    assert_eq!(plan["arm_k"], 36);
}

#[tokio::test]
async fn chain_leases_use_l1_k0() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    seed_parent(&pool, &a, 500, 1, 0, 5_000, 0, "aa").await;

    let app = app_with_phase_arms(
        pool,
        PhaseArmConfig {
            frontier_shift: 5,
            ..PhaseArmConfig::default()
        },
    );
    let (status, body) = grant(&app, Some(TOKEN), "w_chain").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 500);
    let plan = &body["lease"]["task"]["search_plan"];
    assert_eq!(plan["arm_l"], 1);
    assert_eq!(plan["arm_k"], 0);
}

#[tokio::test]
async fn frontier_shift_crossing_uses_l1_k1() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // The parent sits at the configured frontier shift, so the child probes the
    // barrier with the K-wandering arm instead of the chain exploitation arm.
    seed_parent(&pool, &a, 500, 1, 5, 5_000, 0, "aa").await;

    let app = app_with_phase_arms(
        pool,
        PhaseArmConfig {
            frontier_shift: 5,
            ..PhaseArmConfig::default()
        },
    );
    let (status, body) = grant(&app, Some(TOKEN), "w_frontier").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 500);
    let plan = &body["lease"]["task"]["search_plan"];
    assert_eq!(plan["arm_l"], 1);
    assert_eq!(plan["arm_k"], 1);

    let (status, status_body) = get(&app, "/v1/scheduler/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_body["last_selection"]["arm_phase"], "frontier");
    assert_eq!(status_body["phase_arms"]["frontier"], "1:1");
}

#[tokio::test]
async fn a_second_grant_waits_for_the_first_reservation() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let app = app(pool.clone());

    let (status, _) = grant(&app, Some(TOKEN), "w_first").await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = grant(&app, Some(TOKEN), "w_second").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "no_eligible_identity");
    let reservations: i64 = sqlx::query_scalar("SELECT count(*) FROM lease_reservations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(reservations, 1);
}

#[tokio::test]
async fn grant_prefers_a_verified_parent_tree_node() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    // The child reuses the parent's anchor, so the indexer must hold that
    // anchor's task snapshot.
    seed_task_anchor(&pool, 242, 92_900_000).await;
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
async fn an_old_parent_anchor_is_not_reanchored() {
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
    assert_eq!(body["lease"]["parent_reason"], "stale_root");
    assert_eq!(body["lease"]["task"]["parent_ann"], Value::Null);
}

#[tokio::test]
async fn a_fresh_worse_parent_beats_a_stale_best_parent() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // The lower-error parent sits ~10,000 ticks behind the current tick; the
    // fresh sibling is 100 ticks old and one order worse. Freshness wins.
    seed_parent_full(&pool, &a, 500, 1, 0, 4_000, 0, "aa", 92_890_000, 1).await;
    seed_parent_full(&pool, &a, 501, 2, 0, 5_000, 0, "bb", 92_899_900, 1).await;

    let app = app_with_parent_freshness(pool, 500, 1_688);
    let (status, body) = grant(&app, Some(TOKEN), "w_fresh").await;
    assert_eq!(status, StatusCode::OK);
    let lease = &body["lease"];
    assert_eq!(lease["parent_tick"], 501);
    assert_eq!(lease["parent_index"], 2);
    assert_eq!(lease["parent_reason"], "best");
    assert_eq!(lease["task"]["parent_ann"], "bb");
    assert_eq!(lease["task"]["parent_score"], 5_000);
}

#[tokio::test]
async fn a_stale_only_parent_grants_a_virtual_root() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // ~9,000 ticks old: inside the 15k epoch freshness window, but far past
    // the parent-anchor bound. It must not be re-anchored and issued.
    seed_parent_full(&pool, &a, 500, 1, 0, 4_000, 0, "aa", 92_891_000, 1).await;

    let app = app_with_parent_freshness(pool, 500, 1_688);
    let (status, body) = grant(&app, Some(TOKEN), "w_stale").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 0);
    assert_eq!(body["lease"]["parent_reason"], "stale_root");
    assert_eq!(body["lease"]["task"]["parent_ann"], Value::Null);
    assert_eq!(body["lease"]["task"]["search_plan"]["phase"], "root");
}

#[tokio::test]
async fn parent_freshness_widens_before_granting_a_root() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // Nothing fits the strong 100-tick window, but this parent is inside the
    // 1,688-tick hard bound, so it is used after widening.
    seed_parent_full(&pool, &a, 500, 1, 0, 4_000, 0, "aa", 92_899_000, 1).await;

    let app = app_with_parent_freshness(pool, 100, 1_688);
    let (status, body) = grant(&app, Some(TOKEN), "w_widen").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 500);
    assert_eq!(body["lease"]["parent_index"], 1);
    assert_eq!(body["lease"]["parent_reason"], "best");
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

#[tokio::test]
async fn incumbent_ignores_a_stale_prediction() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    let b = "B".repeat(60);
    sqlx::query(
        "UPDATE pool_assignments
            SET qualified = false, effective_bc_score = 1000, priority = 10
          WHERE epoch = 242 AND identity = $1",
    )
    .bind(&a)
    .execute(&pool)
    .await
    .unwrap();
    seed_identity(&pool, 242, &b, true).await;
    seed_root(&pool, 242, &b).await;
    // A stale prediction would make A look qualified at position 1. It must be
    // ignored in favour of the fresh assignment facts, so B keeps the seat.
    seed_prediction(&pool, 242, &a, true, Some(1), Some(100), json!({})).await;

    let app = app_with_policy(pool, SeatMode::Incumbent, 0, 4);
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["identity"], b);
    assert_eq!(body["lease"]["parent_reason"], "bootstrap_root");
}

#[tokio::test]
async fn incumbent_uses_a_fresh_prediction_identity() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    let b = "B".repeat(60);
    sqlx::query(
        "UPDATE pool_assignments
            SET qualified = false, effective_bc_score = 1000, priority = 10
          WHERE epoch = 242 AND identity = $1",
    )
    .bind(&a)
    .execute(&pool)
    .await
    .unwrap();
    seed_identity(&pool, 242, &b, true).await;
    seed_root(&pool, 242, &b).await;
    seed_prediction(&pool, 242, &a, true, Some(1), Some(92_900_000), json!({})).await;

    let app = app_with_policy(pool, SeatMode::Incumbent, 0, 4);
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["identity"], a);
}

#[tokio::test]
async fn prediction_desk_marks_stale_rows_and_unavailable_history() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    let b = "B".repeat(60);
    seed_prediction(
        &pool,
        242,
        &a,
        true,
        Some(5),
        Some(92_900_000),
        json!({
            "bestShift": 3,
            "bestError": 7,
            "bestTick": 1000,
            "solutionTick": 1000,
            "solutionIndexInTick": 2,
            "updatedAt": "2026-01-01T00:00:00Z"
        }),
    )
    .await;
    seed_prediction(&pool, 242, &b, false, None, Some(1), json!({})).await;

    let app = app(pool);
    let (status, body) = get(&app, "/v1/scheduler/predictions").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["epoch"], 242);
    assert_eq!(body["feed"]["present"], true);
    assert_eq!(body["feed"]["count"], 2);
    assert!(body["feed"]["stale"].as_u64().unwrap() >= 1);
    assert!(body["feed"]["prediction_required"].as_u64().unwrap() >= 1);
    assert_eq!(body["limitations"][0], "answers_history_is_not_indexed");

    let rows = body["identities"].as_array().unwrap();
    let a_row = rows
        .iter()
        .find(|row| row["identity"].as_str() == Some(a.as_str()))
        .unwrap();
    assert_eq!(a_row["qualified"], true);
    assert_eq!(a_row["next_epoch_position"], 5);
    assert_eq!(a_row["prediction"]["fresh"], true);
    assert_eq!(a_row["prediction_required"], false);
    assert_eq!(a_row["deadline_tick"], 92_915_000);
    assert_eq!(a_row["best_shift"], 3);
    assert_eq!(a_row["best_error"], 7);
    assert_eq!(a_row["last_accepted_anchor"]["tick"], 1000);
    assert_eq!(a_row["last_accepted_anchor"]["index"], 2);
    assert_eq!(a_row["answers_history_available"], false);
    assert_eq!(a_row["answers_history"], Value::Null);

    let b_row = rows
        .iter()
        .find(|row| row["identity"].as_str() == Some(b.as_str()))
        .unwrap();
    assert_eq!(b_row["prediction"]["fresh"], false);
    assert_eq!(b_row["prediction_required"], true);
    assert_eq!(b_row["best_shift"], Value::Null);
    assert_eq!(b_row["last_accepted_anchor"], Value::Null);
    assert_eq!(b_row["answers_history"], Value::Null);
}

#[tokio::test]
async fn status_exposes_the_seat_policy_and_last_selection() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let app = app_with_policy(pool, SeatMode::Balanced, 100, 3);
    let (status, _) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = get(&app, "/v1/scheduler/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["seat_mode"], "balanced");
    assert_eq!(body["explore_percent"], 100);
    assert_eq!(body["frontier_top_n"], 3);
    assert_eq!(body["parent_attempts"], 0);
    assert_eq!(body["parent_score_band"], 8760);
    assert_eq!(body["focus_size"], 0);
    assert_eq!(body["allowlist_size"], 0);
    assert_eq!(body["last_selection"]["identity"], "A".repeat(60));
    assert_eq!(body["last_selection"]["parent_reason"], "bootstrap_root");
    assert_eq!(body["last_selection"]["seat_reason"], "balanced_bootstrap");
}

#[tokio::test]
async fn explore_selects_an_alternate_top_parent() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    seed_parent(&pool, &a, 500, 1, 5, 5_000, 0, "aa").await;
    seed_parent(&pool, &a, 501, 2, 4, 4_000, 0, "bb").await;
    seed_parent(&pool, &a, 502, 3, 3, 3_000, 0, "cc").await;

    let app = app_with_policy(pool, SeatMode::Balanced, 100, 3);
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 501);
    assert_eq!(body["lease"]["parent_index"], 2);
    assert_eq!(body["lease"]["parent_reason"], "explore_top_n");
    assert_eq!(body["lease"]["task"]["parent_ann"], "bb");
}

#[tokio::test]
async fn child_cap_falls_back_to_a_virtual_root_lease() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    sqlx::query(
        "UPDATE epoch_contexts
            SET raw = '{\"maxChildrenPerParent\": 1}'::jsonb
          WHERE epoch = 242",
    )
    .execute(&pool)
    .await
    .unwrap();
    let a = "A".repeat(60);
    seed_parent(&pool, &a, 500, 1, 5, 5_000, 1, "aa").await;

    let app = app(pool);
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 0);
    assert_eq!(body["lease"]["parent_reason"], "bootstrap_root");
}

#[tokio::test]
async fn an_invalid_best_parent_is_rescued_by_the_next_one() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    sqlx::query(
        "INSERT INTO parent_anns (
            epoch, tick, index, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES (242, 510, 1, 'ok', NULL, NULL, 'zz', $1, '{}'::bytea, '{}'::jsonb)",
    )
    .bind(hex32("ee"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tree_nodes (
            epoch, identity, self_tick, self_index, parent_tick, parent_index,
            anchor_tick, depth, score, shift, child_count, nonce,
            raw, raw_bytes, raw_sha256
         ) VALUES (242, $1, 510, 1, 400, 2, 92900000, 1, 100, 6, 0, 'aa',
                   '{}'::jsonb, '{}'::bytea, $2)",
    )
    .bind(&a)
    .bind(hex32("ff"))
    .execute(&pool)
    .await
    .unwrap();
    seed_parent(&pool, &a, 509, 1, 5, 5_000, 0, "aa").await;

    let app = app(pool);
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 509);
    assert_eq!(body["lease"]["parent_reason"], "rescue");
}

#[tokio::test]
async fn focus_starts_from_the_lowest_tree_score() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    let b = "B".repeat(60);
    seed_identity(&pool, 242, &b, true).await;
    seed_root(&pool, 242, &b).await;
    // A has the lower best node (3_710) but a weak root (4_100); B only has
    // a 3_800 root child. Root screening starts from the lowest observed
    // score, so A wins despite the weaker root.
    seed_parent(&pool, &a, 500, 1, 5, 4_100, 0, "aa").await;
    seed_parent_full(&pool, &a, 501, 2, 4, 3_710, 0, "bb", 92_900_000, 3).await;
    seed_parent(&pool, &b, 600, 1, 5, 3_800, 0, "cc").await;
    let (root_score, root_child_score): (Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT root_score, root_child_score
           FROM scheduler_root_frontier
          WHERE epoch = 242 AND identity = $1",
    )
    .bind(&a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(root_score, None);
    assert_eq!(root_child_score, Some(4_100));

    let app = app_with_ant_colony(pool, 1, 0, Vec::new(), AntColonyConfig::default());
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["identity"], a);
}

#[tokio::test]
async fn focus_breaks_equal_best_scores_by_root() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    let b = "B".repeat(60);
    seed_identity(&pool, 242, &b, true).await;
    seed_root(&pool, 242, &b).await;
    // Both identities bottom out at 3_710, so the root frontier decides: B's
    // 3_800 root child beats A's 4_100.
    seed_parent(&pool, &a, 500, 1, 5, 4_100, 0, "aa").await;
    seed_parent_full(&pool, &a, 501, 2, 4, 3_710, 0, "bb", 92_900_000, 3).await;
    seed_parent(&pool, &b, 600, 1, 5, 3_800, 0, "cc").await;
    seed_parent_full(&pool, &b, 601, 2, 4, 3_710, 0, "dd", 92_900_000, 3).await;

    let app = app_with_ant_colony(pool, 1, 0, Vec::new(), AntColonyConfig::default());
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["identity"], b);
}

#[tokio::test]
async fn pheromone_breaks_a_parent_tie() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    seed_parent(&pool, &a, 500, 1, 5, 5_000, 0, "aa").await;
    seed_parent(&pool, &a, 501, 2, 5, 5_000, 0, "bb").await;
    sqlx::query(
        "INSERT INTO scheduler_pheromone (
            epoch, identity, parent_tick, parent_index, pheromone,
            visits, accepted_children, best_improvement, updated_tick
         ) VALUES
            (242, $1, 500, 1, 0.05, 0, 0, 0, 92_900_000),
            (242, $1, 501, 2, 3.0, 4, 2, 400, 92_900_000)",
    )
    .bind(&a)
    .execute(&pool)
    .await
    .unwrap();

    let ant_colony = AntColonyConfig {
        pheromone_weight: 1.0,
        stats_refresh_secs: 0,
        ..AntColonyConfig::default()
    };
    let app = app_with_ant_colony(pool, 0, 0, Vec::new(), ant_colony);
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 501);
    assert_eq!(body["lease"]["parent_index"], 2);
}

#[tokio::test]
async fn persisted_arm_stats_drive_the_lk_bandit() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    sqlx::query(
        "INSERT INTO scheduler_arm_stats (
            epoch, arm_kind, arm, pulls, accepted, reward_sum, updated_tick
         ) VALUES
            (242, 'lk', '5:128', 10, 8, 9.0, 92_900_000),
            (242, 'lk', '3:64', 10, 1, 1.0, 92_900_000)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let ant_colony = AntColonyConfig {
        stats_refresh_secs: 0,
        ..AntColonyConfig::default()
    };
    let app = app_with_ant_colony(pool, 0, 0, vec![(5, 128), (3, 64)], ant_colony);
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    let plan = &body["lease"]["task"]["search_plan"];
    assert_eq!(plan["arm_l"], 5);
    assert_eq!(plan["arm_k"], 128);
}

#[tokio::test]
async fn a_stale_parent_plateau_triggers_a_reroot() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    seed_parent(&pool, &a, 500, 1, 5, 5_000, 0, "aa").await;
    seed_parent(&pool, &a, 501, 2, 5, 5_000, 0, "bb").await;
    // An old improving child makes parent 500 stale by tick age, while it is
    // still below the hard attempt cap.
    sqlx::query(
        "INSERT INTO tree_nodes (
            epoch, identity, self_tick, self_index, parent_tick, parent_index,
            anchor_tick, depth, score, shift, child_count, nonce,
            raw, raw_bytes, raw_sha256
         ) VALUES (242, $1, 100, 1, 500, 1, 92_900_000, 2, 4_000, 5, 0, 'aa',
                   '{}'::jsonb, '{}'::bytea, $2)",
    )
    .bind(&a)
    .bind(hex32("ef"))
    .execute(&pool)
    .await
    .unwrap();
    seed_expired_lease(&pool, "l_plateau_1", &a, 500, 1).await;
    seed_expired_lease(&pool, "l_plateau_2", &a, 500, 1).await;

    let ant_colony = AntColonyConfig {
        plateau_ticks: 1,
        stats_refresh_secs: 0,
        ..AntColonyConfig::default()
    };
    let app = app_with_ant_colony(pool, 0, 6, Vec::new(), ant_colony);
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 501);
    assert_eq!(body["lease"]["parent_index"], 2);
    assert_eq!(body["lease"]["task"]["search_plan"]["phase"], "descend");
    assert_eq!(body["lease"]["task"]["search_plan"]["reroot"], false);
}

#[tokio::test]
async fn refresh_derives_pheromone_and_arm_stats_from_accepted_children() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    seed_parent(&pool, &a, 500, 1, 5, 5_000, 0, "aa").await;
    sqlx::query(
        "INSERT INTO workers (worker_id, name, version, token_hash)
         VALUES ('w_aco', 'worker', '0.1.0', 'hash-aco')",
    )
    .execute(&pool)
    .await
    .unwrap();
    // Canonical nonce bytes: algo 1, mode 2 + L=5, K=128.
    let nonce = format!("012580{}", "00".repeat(29));
    sqlx::query(
        "INSERT INTO leases (
            lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
            nonce_count, task_hash, status, expires_at_tick, parent_tick,
            parent_index, task
         ) SELECT 'l_aco', id, $1, 242, 1000, 0, 16, 'task', 'accepted', 1,
                  500, 1, jsonb_build_object('nonce', $2)
             FROM workers WHERE worker_id = 'w_aco'",
    )
    .bind(&a)
    .bind(&nonce)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO candidates (
            candidate_id, lease_id, worker_id, nonce, score, payload_hash,
            status, updated_at
         ) SELECT 'c_aco', l.id, l.worker_id, 1, 4_000, 'payload', 'accepted',
                  now() - interval '1 minute'
             FROM leases l WHERE l.lease_id = 'l_aco'",
    )
    .execute(&pool)
    .await
    .unwrap();

    let app = app(pool.clone());
    let (status, _) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);

    let (pheromone, visits, accepted, best): (f64, i64, i64, i64) = sqlx::query_as(
        "SELECT pheromone, visits, accepted_children, best_improvement
           FROM scheduler_pheromone
          WHERE epoch = 242 AND identity = $1
            AND parent_tick = 500 AND parent_index = 1",
    )
    .bind(&a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(pheromone > 1.5, "pheromone was {pheromone}");
    assert_eq!(visits, 1);
    assert_eq!(accepted, 1);
    assert_eq!(best, 1_000);

    let (pulls, accepted_arms, reward): (i64, i64, f64) = sqlx::query_as(
        "SELECT pulls, accepted, reward_sum
           FROM scheduler_arm_stats
          WHERE epoch = 242 AND arm_kind = 'lk' AND arm = '5:128'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pulls, 1);
    assert_eq!(accepted_arms, 1);
    assert!((reward - 2.0).abs() < 1e-6, "reward was {reward}");
}

#[tokio::test]
async fn an_exhausted_parent_cap_triggers_a_root_reroot() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    seed_parent(&pool, &a, 500, 1, 5, 5_000, 0, "aa").await;
    for index in 0..6 {
        seed_expired_lease(&pool, &format!("l_cap_{index}"), &a, 500, 1).await;
    }

    let app = app_with_ant_colony(pool, 0, 6, Vec::new(), AntColonyConfig::default());
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 0);
    assert_eq!(body["lease"]["parent_reason"], "reroot");
    assert_eq!(body["lease"]["task"]["search_plan"]["phase"], "root");
    assert_eq!(body["lease"]["task"]["search_plan"]["reroot"], false);
}

#[tokio::test]
async fn live_shape_stale_parent_grants_a_virtual_root() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // Mirror the live 4067 plateau: the best node was accepted 20k ticks ago on
    // an anchor far outside the parent-anchor freshness bound. A worse sibling
    // in the same shift is excluded by the zero score band. Re-anchoring either
    // one onto the newest task only kept scanners on a dead local optimum, so
    // the grant must fall back to a virtual-root lease instead.
    let parent_anchor = 92_884_979; // 92_900_000 - 15_021, far past 1,688
    seed_tree_node(
        &pool,
        &a,
        92_880_000,
        32,
        92_000_000,
        7,
        parent_anchor,
        8,
        4067,
        0,
        "3b03",
    )
    .await;
    seed_tree_node(
        &pool,
        &a,
        92_881_000,
        8,
        92_000_000,
        7,
        parent_anchor + 500,
        8,
        4090,
        0,
        "3b04",
    )
    .await;
    seed_attempt_leases(&pool, &a, 92_880_000, 32, 175, "released").await;

    let app = app_with_focus_policy(pool.clone(), 1000, 1_000_000, 0);
    let (status, body) = grant(&app, Some(TOKEN), "w_live").await;
    assert_eq!(status, StatusCode::OK);
    let lease = &body["lease"];
    assert_eq!(lease["parent_tick"], 0);
    assert_eq!(lease["parent_reason"], "stale_root");
    assert_eq!(lease["task"]["parent_ann"], Value::Null);
    let plan = &lease["task"]["search_plan"];
    assert_eq!(plan["phase"], "root");
    assert_eq!(plan["attempts"], 0);
    assert_eq!(plan["reroot"], false);
    // A virtual root scans the newest indexed task; the stale parent anchor is
    // never reused.
    assert_eq!(lease["anchor_tick"], 1000);
    let candidates: i64 = sqlx::query_scalar("SELECT count(*) FROM candidates")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(candidates, 0);

    let (status, body) = get(&app, "/v1/scheduler/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["parent_attempts"], 1000);
    assert_eq!(body["parent_score_band"], 0);
    assert_eq!(body["parent_anchor_fresh_ticks"], 500);
    assert_eq!(body["parent_anchor_max_ticks"], 1_688);
    assert_eq!(body["focus_size"], 1);
    assert_eq!(body["allowlist_size"], 1);
    assert_eq!(body["last_selection"]["parent_reason"], "stale_root");
    assert_eq!(body["last_selection"]["attempts"], 0);
    assert_eq!(body["last_selection"]["anchor_tick"], 1000);
}

#[tokio::test]
async fn a_never_improved_parent_ages_out_and_reroots() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // Two attempts and no improving child ever. The parent has not improved for
    // far longer than one plateau tick, so it must not be immortal.
    seed_tree_node(&pool, &a, 500, 1, 400, 2, 1000, 1, 5000, 0, "aa").await;
    seed_attempt_leases(&pool, &a, 500, 1, 2, "released").await;

    let app = app_with_focus_policy(pool, 0, 1, 64);
    let (status, body) = grant(&app, Some(TOKEN), "w_stale").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 0);
    assert_eq!(body["lease"]["parent_reason"], "reroot");
}

#[tokio::test]
async fn an_aged_parent_keeps_its_unused_attempt_budget() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // Three attempts, no improving child, and an age far past the plateau tick
    // window. The attempt budget is eight, so the best lineage must survive
    // until the budget, not the tick age, retires it.
    seed_task_anchor(&pool, 242, 92_899_000).await;
    seed_tree_node(&pool, &a, 500, 1, 400, 2, 92_899_000, 1, 5000, 0, "aa").await;
    seed_attempt_leases(&pool, &a, 500, 1, 3, "released").await;

    let app = app_with_focus_policy(pool, 8, 1, 64);
    let (status, body) = grant(&app, Some(TOKEN), "w_budget").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 500);
    assert_eq!(body["lease"]["parent_index"], 1);
    assert_eq!(body["lease"]["parent_reason"], "best");
    assert_eq!(body["lease"]["task"]["search_plan"]["attempts"], 3);
}

#[tokio::test]
async fn a_higher_shift_child_counts_as_a_recent_improvement() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // The parent is old, but a child advanced one shift (a protocol improvement
    // even though its error is higher). That recent improvement must keep the
    // parent out of the no-improvement age bucket.
    seed_task_anchor(&pool, 242, 92_899_000).await;
    seed_tree_node(&pool, &a, 500, 1, 400, 2, 92_899_000, 1, 5000, 0, "aa").await;
    seed_tree_node(&pool, &a, 92_900_000, 2, 500, 1, 1000, 2, 6000, 69, "bb").await;
    seed_attempt_leases(&pool, &a, 500, 1, 2, "released").await;

    let app = app_with_focus_policy(pool, 10, 1, 64);
    let (status, body) = grant(&app, Some(TOKEN), "w_shift").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 500);
    assert_eq!(body["lease"]["parent_index"], 1);
    assert_eq!(body["lease"]["task"]["search_plan"]["attempts"], 2);
}

#[tokio::test]
async fn a_fresh_parent_anchor_is_reused_for_the_child() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // 300 ticks behind the context tick: inside the strong freshness window.
    let anchor_tick = 92_899_700;
    sqlx::query(
        "INSERT INTO anchors (epoch, tick, status, digest, raw, raw_bytes, raw_sha256)
         VALUES (242, $1, 'ok', $2, '{}'::jsonb, '{}'::bytea, $3)",
    )
    .bind(anchor_tick)
    .bind(hex32("44"))
    .bind(hex32("cc"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO task_data (
            epoch, anchor_tick, valid, tick, base_hour, shift_limit, targets,
            data_hash, payload_hash, raw, raw_bytes
         ) VALUES (242, $1, true, 92900000, 92800000, 68, $2, $3, $4,
                   '{}'::jsonb, '{}'::bytea)",
    )
    .bind(anchor_tick)
    .bind(targets_bits(68))
    .bind(hex32("44"))
    .bind(hex32("dd"))
    .execute(&pool)
    .await
    .unwrap();
    seed_tree_node(
        &pool,
        &a,
        92_880_000,
        1,
        92_000_000,
        7,
        anchor_tick,
        3,
        5000,
        0,
        "aa",
    )
    .await;

    let app = app_with_parent_freshness(pool, 500, 1_688);
    let (status, body) = grant(&app, Some(TOKEN), "w_reuse").await;
    assert_eq!(status, StatusCode::OK);
    // Same task data as the parent: the child is graded on the parent's frame.
    assert_eq!(body["lease"]["parent_tick"], 92_880_000);
    assert_eq!(body["lease"]["anchor_tick"], anchor_tick);
    assert_eq!(body["lease"]["task"]["anchor"], hex32("44"));
    assert_eq!(body["lease"]["task"]["parent_ann"], "aa");
    assert_eq!(body["lease"]["task"]["shift_limit"], 68);
}

#[tokio::test]
async fn a_stale_parent_anchor_falls_back_to_the_newest_task() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // ~40,000 ticks behind the context tick, far outside both the parent
    // freshness bound and the epoch child-anchor window. With the freshness
    // preference disabled the parent is still selectable, but its anchor must
    // not be reused: the lease falls back to the newest snapshot as a root.
    seed_tree_node(&pool, &a, 500, 1, 400, 2, 92_860_000, 1, 5_000, 0, "aa").await;

    let app = app_with_parent_freshness(pool, 0, 0);
    let (status, body) = grant(&app, Some(TOKEN), "w_stale_anchor").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 0);
    assert_eq!(body["lease"]["parent_reason"], "stale_root");
    assert_eq!(body["lease"]["anchor_tick"], 1000);
    assert_eq!(body["lease"]["task"]["parent_ann"], Value::Null);
}

#[tokio::test]
async fn a_fresh_parent_without_its_task_snapshot_grants_a_root() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    // The parent anchor is fresh, but the indexer never stored task_data (or
    // an anchor digest) for it. Re-anchoring onto the newest snapshot would
    // change the graded targets, so the lease becomes a virtual root.
    seed_tree_node(&pool, &a, 500, 1, 400, 2, 92_899_000, 1, 5_000, 0, "aa").await;

    let app = app_with_parent_freshness(pool, 500, 1_688);
    let (status, body) = grant(&app, Some(TOKEN), "w_no_snapshot").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["parent_tick"], 0);
    assert_eq!(body["lease"]["parent_reason"], "stale_root");
    assert_eq!(body["lease"]["anchor_tick"], 1000);
    assert_eq!(body["lease"]["task"]["parent_ann"], Value::Null);
}

#[tokio::test]
async fn the_allowlist_binds_over_the_focus_shortlist() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    let b = "B".repeat(60);
    seed_identity(&pool, 242, &b, true).await;
    seed_root(&pool, 242, &b).await;

    // Focus ranks A first (identity tie break), but the operator allowlist must
    // restrict the seat lane to B.
    let app = router(
        SchedulerState::new(
            pool,
            TOKEN,
            Duration::from_secs(180),
            &Metrics::new("scheduler"),
        )
        .with_identity_allowlist(vec![b.clone()])
        .with_focus(None, 196, 1, 32, 0, 64, Vec::new(), 0.0, false, false)
        .with_seat_policy(SeatMode::Incumbent, 0, 4),
    );
    let (status, body) = grant(&app, Some(TOKEN), "w_allow").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["identity"], b);
    assert_ne!(body["lease"]["identity"], a);
}

#[tokio::test]
async fn focus_excludes_an_identity_already_below_the_safe_line() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    let b = "B".repeat(60);
    seed_identity(&pool, 242, &b, true).await;
    seed_root(&pool, 242, &b).await;
    // B has the best tree score but it is already below the safe line
    // (advance_threshold 3504 + margin 196), so focus must not start a new
    // root there. A has no scored node and remains the only focus candidate.
    seed_tree_node(&pool, &b, 500, 1, 400, 2, 1000, 1, 1000, 0, "aa").await;

    let app = router(
        SchedulerState::new(
            pool,
            TOKEN,
            Duration::from_secs(180),
            &Metrics::new("scheduler"),
        )
        .with_focus(None, 196, 1, 32, 0, 64, Vec::new(), 0.0, false, false)
        .with_seat_policy(SeatMode::Incumbent, 0, 4),
    );
    let (status, body) = grant(&app, Some(TOKEN), "w_safe").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["identity"], a);
    assert_ne!(body["lease"]["identity"], b);
}

#[tokio::test]
async fn a_busy_focus_identity_does_not_starve_the_next_worker() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    let a = "A".repeat(60);
    for identity in ["B".repeat(60), "C".repeat(60)] {
        seed_identity(&pool, 242, &identity, true).await;
        seed_root(&pool, 242, &identity).await;
    }

    // Live focus-experiment shape: a one-identity shortlist and no operator
    // allowlist. Focus ranks A first, but once A is leased the remaining live
    // identities must stay eligible so a queued worker gets a lease instead of
    // a 404.
    let app = router(
        SchedulerState::new(
            pool,
            TOKEN,
            Duration::from_secs(180),
            &Metrics::new("scheduler"),
        )
        .with_focus(None, 196, 1, 32, 0, 64, Vec::new(), 0.0, false, false)
        .with_seat_policy(SeatMode::Incumbent, 0, 4),
    );
    let (first, second) = tokio::join!(
        grant(&app, Some(TOKEN), "w_one"),
        grant(&app, Some(TOKEN), "w_two"),
    );
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(second.0, StatusCode::OK);
    let first_identity = first.1["lease"]["identity"].as_str().unwrap();
    let second_identity = second.1["lease"]["identity"].as_str().unwrap();
    assert_ne!(first_identity, second_identity);
    // One concurrent grant takes the focus identity; the other lands on the
    // next live lane instead of the 404 a one-identity filter would return.
    assert!(first_identity == a.as_str() || second_identity == a.as_str());

    let (status, third) = grant(&app, Some(TOKEN), "w_three").await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(third["lease"]["identity"], first.1["lease"]["identity"]);
    assert_ne!(third["lease"]["identity"], second.1["lease"]["identity"]);

    // Every live identity now holds an in-flight lease: that is real capacity
    // exhaustion, not a focus filter miss.
    let (status, body) = grant(&app, Some(TOKEN), "w_four").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "no_eligible_identity");
}

#[tokio::test]
async fn sequential_grants_rotate_across_five_identities() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    for suffix in ["B", "C", "D", "E"] {
        let identity = suffix.repeat(60);
        seed_identity(&pool, 242, &identity, true).await;
        seed_root(&pool, 242, &identity).await;
    }

    let app = app(pool.clone());
    let mut granted = Vec::new();
    for round in 0..10_i64 {
        let (status, body) = grant(&app, Some(TOKEN), &format!("w_fair_{round}")).await;
        assert_eq!(status, StatusCode::OK, "grant {round} failed: {body}");
        let identity = body["lease"]["identity"].as_str().unwrap().to_owned();
        // Finish the scan and free the identity, as the gateway does after the
        // lease is persisted and the worker releases it.
        seed_released_lease(&pool, &format!("l_fair_{round}"), &identity, round).await;
        sqlx::query("DELETE FROM lease_reservations WHERE epoch = 242 AND identity = $1")
            .bind(&identity)
            .execute(&pool)
            .await
            .unwrap();
        granted.push(identity);
    }

    let first_cycle: std::collections::HashSet<&str> =
        granted[..5].iter().map(String::as_str).collect();
    assert_eq!(
        first_cycle.len(),
        5,
        "first five grants repeated a seat: {granted:?}"
    );
    assert_eq!(
        &granted[..5],
        &granted[5..],
        "rotation should repeat in least-recently-leased order: {granted:?}"
    );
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

#[tokio::test]
async fn expired_reservation_does_not_block_a_new_grant() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed_index(&pool, 242, "now()").await;
    sqlx::query(
        "INSERT INTO lease_reservations (
            lease_id, worker_id, epoch, identity, parent_tick, parent_index,
            expires_at_tick
         ) VALUES ('l_expired', 'w_old', 242, $1, NULL, NULL, 0)",
    )
    .bind("A".repeat(60))
    .execute(&pool)
    .await
    .unwrap();

    let app = app(pool.clone());
    let (status, body) = grant(&app, Some(TOKEN), "w_test").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["lease"]["identity"], "A".repeat(60));
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM lease_reservations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(remaining, 1);
}
