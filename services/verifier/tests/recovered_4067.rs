//! DB-backed tests for the recovered production `4067` parent.
//!
//! The parent ANN is not stored as a fixture: it is rebuilt from its trusted
//! root lineage, which the verifier must rate as `shift 0 / error 4067` on the
//! recovered task data. The tests pin production acceptance of the recovered
//! `4067` child, the exact-improvement gate, the re-rated parent computed on
//! the child's task data, the floor, a stale child anchor and the replay-cache
//! fingerprint.

use std::env;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use glyph_pool_scorer::{ann_bytes, build_pool, decode_hex32, k12, Engine, GpConfig, Scorer};
use glyph_pool_verifier::live::{self, LiveRequest};
use glyph_pool_verifier::verify::Service;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

static SCHEMA_COUNTER: AtomicU64 = AtomicU64::new(0);
static POOL: OnceLock<Arc<Vec<u8>>> = OnceLock::new();
static LINEAGE: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const IDENTITY: &str = "CVSWRRXBYCECBCZWWGQLJNMKHHLDAAIPYRQVZZFLVERGUCWNCVPNRJWDPTJM";

struct Fixture {
    epoch: i64,
    seed: [u8; 32],
    pubkey: [u8; 32],
    context_tick: i64,
    threshold: u32,
    advance: u32,
    population: u32,
    freshness: i64,
    shift_limit: u32,
    lease_anchor_tick: i64,
    lease_anchor: [u8; 32],
    lease_nonce: [u8; 32],
    nonce_count: i64,
    parent_tick: i64,
    parent_index: i64,
    parent_anchor_tick: i64,
    parent_shift: u32,
    parent_score: u32,
    lineage: Vec<([u8; 32], [u8; 32], u32)>,
    targets: Vec<u8>,
    tie_offset: u64,
    tie_hash: String,
    /// SHA-256 of the exact 4067 ANN recovered from the provider, so an
    /// acceptance cannot be satisfied by a merely similar network.
    recovered_ann_sha256: String,
    node_shift_limit: u32,
    node_parent_tick: i64,
    node_parent_index: i64,
    node_parent_score: u32,
}

fn parse32(field: &str) -> [u8; 32] {
    decode_hex32(field).expect("32-byte hex fixture field")
}

fn parse_u32(field: &str) -> u32 {
    field.parse().expect("u32 fixture field")
}

fn fixture() -> Fixture {
    let text = include_str!("data/recovered_4067.txt");
    let mut fx = Fixture {
        epoch: 0,
        seed: [0; 32],
        pubkey: [0; 32],
        context_tick: 0,
        threshold: 0,
        advance: 0,
        population: 0,
        freshness: 0,
        shift_limit: 0,
        lease_anchor_tick: 0,
        lease_anchor: [0; 32],
        lease_nonce: [0; 32],
        nonce_count: 0,
        parent_tick: 0,
        parent_index: 0,
        parent_anchor_tick: 0,
        parent_shift: 0,
        parent_score: 0,
        lineage: Vec::new(),
        targets: Vec::new(),
        tie_offset: 0,
        tie_hash: String::new(),
        recovered_ann_sha256: String::new(),
        node_shift_limit: 0,
        node_parent_tick: 0,
        node_parent_index: 0,
        node_parent_score: 0,
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once(' ').expect("key value fixture line");
        match key {
            "epoch" => fx.epoch = value.parse().unwrap(),
            "seed" => fx.seed = parse32(value),
            "pubkey" => fx.pubkey = parse32(value),
            "context_tick" => fx.context_tick = value.parse().unwrap(),
            "threshold" => fx.threshold = parse_u32(value),
            "advance" => fx.advance = parse_u32(value),
            "population" => fx.population = parse_u32(value),
            "freshness" => fx.freshness = value.parse().unwrap(),
            "shift_limit" => fx.shift_limit = parse_u32(value),
            "lease_anchor_tick" => fx.lease_anchor_tick = value.parse().unwrap(),
            "lease_anchor" => fx.lease_anchor = parse32(value),
            "lease_nonce" => fx.lease_nonce = parse32(value),
            "nonce_count" => fx.nonce_count = value.parse().unwrap(),
            "parent_tick" => fx.parent_tick = value.parse().unwrap(),
            "parent_index" => fx.parent_index = value.parse().unwrap(),
            "parent_anchor_tick" => fx.parent_anchor_tick = value.parse().unwrap(),
            "parent_shift" => fx.parent_shift = parse_u32(value),
            "parent_score" => fx.parent_score = parse_u32(value),
            "tie_offset" => fx.tie_offset = value.parse().unwrap(),
            "tie_hash" => fx.tie_hash = value.to_owned(),
            "recovered_ann_sha256" => fx.recovered_ann_sha256 = value.to_owned(),
            "node_shift_limit" => fx.node_shift_limit = parse_u32(value),
            "node_parent_tick" => fx.node_parent_tick = value.parse().unwrap(),
            "node_parent_index" => fx.node_parent_index = value.parse().unwrap(),
            "node_parent_score" => fx.node_parent_score = parse_u32(value),
            "lineage" => {
                let parts: Vec<&str> = value.split(' ').collect();
                fx.lineage
                    .push((parse32(parts[0]), parse32(parts[1]), parse_u32(parts[2])));
            }
            "targets" => {
                fx.targets = value.bytes().map(|byte| byte - b'0').collect();
            }
            other => panic!("unknown fixture key {other}"),
        }
    }
    assert_eq!(fx.targets.len(), 8760 + fx.shift_limit as usize);
    fx
}

/// Rebuild every recovered level from the root lineage. Every level is pinned
/// to the recorded `shift 0 / error` so a fixture drift cannot silently change
/// what the rest of the tests believe about the tree.
fn recovered_lineage(fx: &Fixture) -> &'static [Vec<u8>] {
    LINEAGE.get_or_init(|| {
        // The lineage levels stop at shift 0, so the bytes past the scored
        // window are never read; use the maximum shift cap for the walk.
        let mut targets = vec![0u8; 8760 + 168];
        targets[..8760].copy_from_slice(&fx.targets[..8760]);
        let config = GpConfig {
            advance_threshold: fx.advance,
            population: fx.population,
            solution_threshold: fx.threshold,
            shift_limit: 168,
        };
        let pool = POOL.get_or_init(|| Arc::new(build_pool(&fx.seed)));
        let mut scorer =
            Scorer::new_targets_with_pool(&fx.seed, &targets, config, Engine::Scalar, pool.clone())
                .expect("scorer");
        let (mut ann, _) = scorer.derive_root(&fx.pubkey, true);
        let mut levels = Vec::with_capacity(fx.lineage.len());
        for (nonce, anchor, score) in &fx.lineage {
            let outcome = scorer
                .compute_from_parent(&ann, 0, 168, &fx.pubkey, nonce, anchor, true)
                .expect("lineage walk");
            assert_eq!(
                (outcome.shift, outcome.error),
                (0, *score),
                "lineage fixture drift"
            );
            ann = outcome.ann.expect("lineage ANN");
            levels.push(ann.clone());
        }
        levels
    })
}

/// The recovered `4067` node itself: the last lineage level.
fn recovered_parent(fx: &Fixture) -> &'static [u8] {
    recovered_lineage(fx).last().expect("lineage is non-empty")
}

/// The recovered `4101` node: the indexed parent of the `4067` node.
fn recovered_grandparent(fx: &Fixture) -> &'static [u8] {
    let lineage = recovered_lineage(fx);
    lineage
        .get(lineage.len().saturating_sub(2))
        .expect("lineage has a parent")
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
        "verifier_4067_{}_{}",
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
        include_str!("../../../migrations/0004_control_plane.sql"),
    ] {
        sqlx::raw_sql(migration).execute(&pool).await.ok()?;
    }
    admin.close().await;
    Some(pool)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

struct SeedSpec<'a> {
    context_tick: i64,
    lease_anchor_tick: i64,
    lease_anchor: [u8; 32],
    lease_nonce: [u8; 32],
    nonce_count: i64,
    targets: &'a [u8],
    shift_limit: u32,
    parent_ann: &'a [u8],
    parent_tick: i64,
    parent_index: i64,
    parent_shift: u32,
    parent_score: u32,
    node_self_tick: i64,
    node_self_index: i64,
    node_parent_tick: i64,
    node_parent_index: i64,
    node_anchor_tick: i64,
    node_depth: i64,
    node_nonce: [u8; 32],
}

/// Seed the recovered epoch, task, parent ANN/node and a lease shaped exactly
/// like the scheduler's canonical task serialization.
async fn seed_task(pool: &PgPool, fx: &Fixture, spec: &SeedSpec<'_>) -> String {
    let data_hash = hex(&k12(&spec.targets[..8760]));
    let target_bits: String = spec
        .targets
        .iter()
        .map(|value| if *value == 0 { '0' } else { '1' })
        .collect();
    let raw = json!({
        "mode": "live",
        "epoch": fx.epoch,
        "anchorTick": spec.lease_anchor_tick,
        "valid": true,
        "shiftLimit": spec.shift_limit,
        "targets": target_bits,
    });
    let raw_bytes = serde_json::to_vec(&raw).unwrap();
    let payload_hash = sha256_hex(&raw_bytes);
    let parent_hex = hex(spec.parent_ann);
    let parent_sha256 = sha256_hex(spec.parent_ann);
    let task = json!({
        "mining_seed": hex(&fx.seed),
        "public_key": hex(&fx.pubkey),
        "nonce": hex(&spec.lease_nonce),
        "anchor": hex(&spec.lease_anchor),
        "targets": hex(spec.targets),
        "advance_threshold": fx.advance,
        "population_threshold": fx.population,
        "solution_threshold": fx.threshold,
        "shift_limit": spec.shift_limit,
        "parent_ann": parent_hex,
        "parent_shift": spec.parent_shift,
        "parent_score": spec.parent_score,
    });
    let task_hash = sha256_hex(spec.targets);

    sqlx::query(
        "INSERT INTO epoch_contexts (
            epoch, network_epoch, tick, initial_tick, threshold, advance_threshold,
            population_threshold, freshness_window, spectrum_digest, topology_hash,
            data_hash, nonce_rules, raw, raw_bytes, raw_sha256
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
    )
    .bind(fx.epoch)
    .bind(fx.epoch)
    .bind(spec.context_tick)
    .bind(spec.context_tick)
    .bind(fx.threshold as i64)
    .bind(fx.advance as i64)
    .bind(fx.population as i64)
    .bind(fx.freshness)
    .bind(hex(&fx.seed))
    .bind("22".repeat(32))
    .bind(&data_hash)
    .bind(json!({
        "modeMin": 2, "modeMax": 2, "lMask": 15, "algoByte": 1,
        "lMin": 1, "lMax": 10, "kMin": 0, "kMax": 255
    }))
    .bind(json!({}))
    .bind(b"{}".to_vec())
    .bind(sha256_hex(b"{}"))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO pool_assignments (
            epoch, identity, provider_id, public_key, alias, tenant, live,
            should_mine_for, priority, qualified, qualified_indexed,
            effective_bc_score, next_epoch_position, node, raw
         ) VALUES ($1,$2,$3,$4,$5,$6,true,true,1,true,true,0,NULL,NULL,$7)",
    )
    .bind(fx.epoch)
    .bind(IDENTITY)
    .bind("provider-1")
    .bind(base64::engine::general_purpose::STANDARD.encode(fx.pubkey))
    .bind("rig")
    .bind("tenant")
    .bind(json!({}))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO anchors (epoch, tick, status, digest, raw, raw_bytes, raw_sha256)
         VALUES ($1,$2,'ok',$3,$4,$5,$6)",
    )
    .bind(fx.epoch)
    .bind(spec.lease_anchor_tick)
    .bind(hex(&spec.lease_anchor))
    .bind(json!({}))
    .bind(b"{}".to_vec())
    .bind(sha256_hex(b"{}"))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO task_data (
            epoch, anchor_tick, valid, tick, base_hour, shift_limit, targets,
            data_hash, payload_hash, raw, raw_bytes
         ) VALUES ($1,$2,true,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(fx.epoch)
    .bind(spec.lease_anchor_tick)
    .bind(spec.context_tick)
    .bind(0i64)
    .bind(spec.shift_limit as i64)
    .bind(&target_bits)
    .bind(&data_hash)
    .bind(&payload_hash)
    .bind(&raw)
    .bind(raw_bytes)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO parent_anns (
            epoch, tick, index, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES ($1,$2,$3,'ok',$4,$5,$6,$7,$8,$9)",
    )
    .bind(fx.epoch)
    .bind(spec.parent_tick)
    .bind(spec.parent_index)
    .bind(spec.parent_ann.len() as i64)
    .bind(&parent_sha256)
    .bind(&parent_hex)
    .bind(sha256_hex(b"{}"))
    .bind(b"{}".to_vec())
    .bind(json!({}))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO tree_nodes (
            epoch, identity, self_tick, self_index, parent_tick, parent_index,
            anchor_tick, depth, score, shift, child_count, nonce,
            raw, raw_bytes, raw_sha256
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,0,$11,$12,$13,$14)",
    )
    .bind(fx.epoch)
    .bind(IDENTITY)
    .bind(spec.node_self_tick)
    .bind(spec.node_self_index)
    .bind(spec.node_parent_tick)
    .bind(spec.node_parent_index)
    .bind(spec.node_anchor_tick)
    .bind(spec.node_depth)
    .bind(spec.parent_score as i64)
    .bind(spec.parent_shift as i64)
    .bind(hex(&spec.node_nonce))
    .bind(json!({}))
    .bind(b"{}".to_vec())
    .bind(sha256_hex(b"{}"))
    .execute(pool)
    .await
    .unwrap();

    let lease_id = format!("l_{}", SCHEMA_COUNTER.load(Ordering::Relaxed));
    let token_hash = sha256_hex(lease_id.as_bytes());
    sqlx::query(
        "INSERT INTO workers (worker_id, name, version, token_hash)
         VALUES ('w_4067', 'rig', '0.1.0', $1)",
    )
    .bind(&token_hash)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO leases (
            lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
            nonce_count, task_hash, expires_at_tick, parent_tick, parent_index,
            status, task
         ) VALUES ($1,(SELECT id FROM workers WHERE worker_id = 'w_4067'),
                   $2,$3,$4,0,$5,$6,$7,$8,$9,'issued',$10)",
    )
    .bind(&lease_id)
    .bind(IDENTITY)
    .bind(fx.epoch)
    .bind(spec.lease_anchor_tick)
    .bind(spec.nonce_count)
    .bind(&task_hash)
    .bind(spec.context_tick + 100)
    .bind(spec.parent_tick)
    .bind(spec.parent_index)
    .bind(&task)
    .execute(pool)
    .await
    .unwrap();
    lease_id
}

/// The live lease: parent `4067`, multi-nonce base, current task data.
async fn seed(pool: &PgPool, fx: &Fixture, parent_ann: &[u8]) -> String {
    let spec = SeedSpec {
        context_tick: fx.context_tick,
        lease_anchor_tick: fx.lease_anchor_tick,
        lease_anchor: fx.lease_anchor,
        lease_nonce: fx.lease_nonce,
        nonce_count: fx.nonce_count,
        targets: &fx.targets,
        shift_limit: fx.shift_limit,
        parent_ann,
        parent_tick: fx.parent_tick,
        parent_index: fx.parent_index,
        parent_shift: fx.parent_shift,
        parent_score: fx.parent_score,
        node_self_tick: fx.parent_tick,
        node_self_index: fx.parent_index,
        node_parent_tick: fx.node_parent_tick,
        node_parent_index: fx.node_parent_index,
        node_anchor_tick: fx.parent_anchor_tick,
        node_depth: fx.lineage.len() as i64,
        node_nonce: fx.lineage.last().unwrap().0,
    };
    seed_task(pool, fx, &spec).await
}

/// The recovered `4067` node's own lease: parent `4101`, single nonce, and the
/// historical task data recorded by the provider.
async fn seed_acceptance(pool: &PgPool, fx: &Fixture, parent_ann: &[u8]) -> String {
    let spec = SeedSpec {
        context_tick: fx.parent_tick,
        lease_anchor_tick: fx.parent_anchor_tick,
        lease_anchor: fx.lineage.last().unwrap().1,
        lease_nonce: fx.lineage.last().unwrap().0,
        nonce_count: 1,
        targets: &fx.targets[..8760 + fx.node_shift_limit as usize],
        shift_limit: fx.node_shift_limit,
        parent_ann,
        parent_tick: fx.node_parent_tick,
        parent_index: fx.node_parent_index,
        parent_shift: 0,
        parent_score: fx.node_parent_score,
        node_self_tick: fx.node_parent_tick,
        node_self_index: fx.node_parent_index,
        node_parent_tick: fx.node_parent_tick - 1_000,
        node_parent_index: 0,
        node_anchor_tick: fx.node_parent_tick,
        node_depth: fx.lineage.len() as i64 - 1,
        node_nonce: fx.lineage[fx.lineage.len() - 2].0,
    };
    seed_task(pool, fx, &spec).await
}

fn request(fx: &Fixture, lease_id: &str, claimed_score: u32, claimed_hash: &str) -> LiveRequest {
    let mut nonce = fx.lease_nonce;
    nonce[24..].copy_from_slice(&fx.tie_offset.to_be_bytes());
    request_nonce(lease_id, nonce, claimed_score, claimed_hash)
}

fn request_nonce(
    lease_id: &str,
    nonce: [u8; 32],
    claimed_score: u32,
    claimed_hash: &str,
) -> LiveRequest {
    LiveRequest {
        lease_id: lease_id.to_owned(),
        nonce_hex: hex(&nonce),
        claimed_score: Some(claimed_score),
        claimed_shift: None,
        claimed_ann_hash: Some(claimed_hash.to_owned()),
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex(value: &str) -> Vec<u8> {
    let value: Vec<u8> = value
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    value
        .chunks(2)
        .map(|pair| (hex_digit(pair[0]) << 4) | hex_digit(pair[1]))
        .collect()
}

fn hex_digit(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

async fn setup() -> Option<(PgPool, Fixture, String)> {
    let pool = test_pool().await?;
    let fx = fixture();
    let parent = recovered_parent(&fx).to_vec();
    let lease = seed(&pool, &fx, &parent).await;
    Some((pool, fx, lease))
}

async fn setup_acceptance() -> Option<(PgPool, Fixture, String)> {
    let pool = test_pool().await?;
    let fx = fixture();
    let parent = recovered_grandparent(&fx).to_vec();
    let lease = seed_acceptance(&pool, &fx, &parent).await;
    Some((pool, fx, lease))
}

/// The recovered `4067` ANN is a real accepted child of `4101`. Replaying its
/// production lease must accept it and return the exact recovered bytes, so
/// the submitter can publish them as an extendable parent.
#[tokio::test]
async fn recovered_4067_child_is_accepted_with_the_exact_ann() {
    let _serial = SERIAL.lock().await;
    let Some((pool, fx, lease)) = setup_acceptance().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let service = Service::new(fixtures(), Some(pool));
    let nonce = fx.lineage.last().unwrap().0;
    let verdict = live::verify(
        &service,
        &request_nonce(&lease, nonce, fx.parent_score, "302bb5c9"),
    )
    .await
    .expect("live verdict");
    assert_eq!(verdict.status, "accepted", "{verdict:?}");
    assert_eq!(verdict.reason, "S_OK");
    let recomputed = verdict.recomputed.expect("recomputed rating");
    assert_eq!((recomputed.shift, recomputed.error), (0, 4067));
    assert_eq!(recomputed.child_ann_hash, "302bb5c9");
    let child = unhex(
        recomputed
            .child_ann_hex
            .as_deref()
            .expect("accepted live verdict carries child_ann_hex"),
    );
    assert_eq!(child.len(), ann_bytes());
    assert_eq!(child, recovered_parent(&fx));
    assert_eq!(sha256_hex(&child), fx.recovered_ann_sha256);
    assert_eq!(recomputed.ann_digest, hex(&k12(&child)));
}

/// A valid `4067` child is not an improvement: the recorded parent and the
/// re-rated parent both rate `shift 0 / error 4067`. The replay still returns
/// the exact child ANN bytes for the submitter.
#[tokio::test]
async fn recovered_4067_tie_is_rejected_with_the_exact_child_ann() {
    let _serial = SERIAL.lock().await;
    let Some((pool, fx, lease)) = setup().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let service = Service::new(fixtures(), Some(pool));
    let verdict = live::verify(&service, &request(&fx, &lease, 4067, &fx.tie_hash))
        .await
        .expect("live verdict");
    assert_eq!(verdict.status, "rejected", "{verdict:?}");
    assert_eq!(verdict.reason, "S_PARENT_NOT_BETTER");
    assert!(
        verdict.detail.contains("recorded parent"),
        "{}",
        verdict.detail
    );
    let recomputed = verdict.recomputed.expect("recomputed rating");
    assert_eq!((recomputed.shift, recomputed.error), (0, 4067));
    assert_eq!(recomputed.child_ann_hash, fx.tie_hash);
    let ann = unhex(
        recomputed
            .child_ann_hex
            .as_deref()
            .expect("live replay retains the child ANN"),
    );
    assert_eq!(ann.len(), ann_bytes());
    assert_eq!(hex(&k12(&ann)), recomputed.ann_digest);
}

/// The re-rated parent is computed on the child's own task data. With a stale
/// recorded score the `4067` child passes the recorded gate and is stopped
/// only by the re-rated parent, which still rates `4067` there.
#[tokio::test]
async fn recovered_4067_uses_the_re_rated_parent_on_child_task_data() {
    let _serial = SERIAL.lock().await;
    let Some((pool, fx, lease)) = setup().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    // Pretend the indexed node recorded a worse score than the parent ANN
    // actually rates on this task data; the recorded gate alone would accept
    // the tie.
    sqlx::query("UPDATE tree_nodes SET score = 8760 WHERE epoch = $1 AND self_tick = $2 AND self_index = $3")
        .bind(fx.epoch)
        .bind(fx.parent_tick)
        .bind(fx.parent_index)
        .execute(&pool)
        .await
        .unwrap();
    let service = Service::new(fixtures(), Some(pool));
    let verdict = live::verify(&service, &request(&fx, &lease, 4067, &fx.tie_hash))
        .await
        .expect("live verdict");
    assert_eq!(verdict.status, "rejected", "{verdict:?}");
    assert_eq!(verdict.reason, "S_PARENT_NOT_BETTER");
    assert!(
        verdict.detail.contains("on this task data"),
        "{}",
        verdict.detail
    );
}

/// Frame-0 floor and child-anchor freshness both reject before acceptance.
#[tokio::test]
async fn recovered_4067_floor_and_stale_child_anchor() {
    let _serial = SERIAL.lock().await;
    let Some((pool, fx, lease)) = setup().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    sqlx::query("UPDATE tree_nodes SET score = 8760 WHERE epoch = $1 AND self_tick = $2 AND self_index = $3")
        .bind(fx.epoch)
        .bind(fx.parent_tick)
        .bind(fx.parent_index)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE epoch_contexts SET threshold = 4000 WHERE epoch = $1")
        .bind(fx.epoch)
        .execute(&pool)
        .await
        .unwrap();
    let service = Service::new(fixtures(), Some(pool.clone()));
    let floor = live::verify(&service, &request(&fx, &lease, 4067, &fx.tie_hash))
        .await
        .expect("live verdict");
    assert_eq!(floor.status, "rejected", "{floor:?}");
    assert_eq!(floor.reason, "S_BELOW_FLOOR");

    // Move the context tick past the lease anchor while keeping the lease
    // open; only freshness can fail then.
    let stale_tick = fx.lease_anchor_tick + 101;
    sqlx::query(
        "UPDATE epoch_contexts
            SET threshold = $2, freshness_window = 100, tick = $3
          WHERE epoch = $1",
    )
    .bind(fx.epoch)
    .bind(fx.threshold as i64)
    .bind(stale_tick)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE leases SET expires_at_tick = $2 WHERE lease_id = $1")
        .bind(&lease)
        .bind(stale_tick + 100)
        .execute(&pool)
        .await
        .unwrap();
    let stale = live::verify(&service, &request(&fx, &lease, 4067, &fx.tie_hash))
        .await
        .expect("live verdict");
    assert_eq!(stale.status, "rejected", "{stale:?}");
    assert_eq!(stale.reason, "S_PARENT_STALE");
}

/// Duplicate candidates reuse the exact replay; changing the parent rating or
/// the parent ANN changes the fingerprint and forces a fresh replay.
#[tokio::test]
async fn recovered_4067_cache_fingerprint_tracks_parent_and_ann() {
    let _serial = SERIAL.lock().await;
    let Some((pool, fx, lease)) = setup().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let service = Service::new(fixtures(), Some(pool.clone()));
    let first = live::verify(&service, &request(&fx, &lease, 4067, &fx.tie_hash))
        .await
        .expect("live verdict");
    assert_eq!(first.status, "rejected");
    let second = live::verify(&service, &request(&fx, &lease, 4067, &fx.tie_hash))
        .await
        .expect("live verdict");
    assert_eq!(second.status, "rejected");
    let metrics = service.metrics.registry().render();
    assert!(
        metrics.contains("glyph_pool_verifier_replays_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("glyph_pool_verifier_cache_hits_total 1"),
        "{metrics}"
    );

    // Parent rating is part of the fingerprint.
    sqlx::query("UPDATE tree_nodes SET score = 8760 WHERE epoch = $1 AND self_tick = $2 AND self_index = $3")
        .bind(fx.epoch)
        .bind(fx.parent_tick)
        .bind(fx.parent_index)
        .execute(&pool)
        .await
        .unwrap();
    let re_rated = live::verify(&service, &request(&fx, &lease, 4067, &fx.tie_hash))
        .await
        .expect("live verdict");
    assert_eq!(re_rated.status, "rejected");
    let metrics = service.metrics.registry().render();
    assert!(
        metrics.contains("glyph_pool_verifier_replays_total 2"),
        "{metrics}"
    );

    // Parent ANN identity is part of the fingerprint: replace it with the
    // root network (still a valid parent shape) and update the lease task so
    // the index/lease cross-check still passes.
    let root = {
        let mut targets = vec![0u8; 8760 + 168];
        targets[..8760].copy_from_slice(&fx.targets[..8760]);
        let config = GpConfig {
            advance_threshold: fx.advance,
            population: fx.population,
            solution_threshold: fx.threshold,
            shift_limit: 168,
        };
        let pool = POOL.get().expect("pool").clone();
        let scorer =
            Scorer::new_targets_with_pool(&fx.seed, &targets, config, Engine::Scalar, pool)
                .expect("scorer");
        scorer.derive_root(&fx.pubkey, true).0
    };
    let root_hex = hex(&root);
    sqlx::query(
        "UPDATE parent_anns
            SET ann_bytes = $2, ann_sha256 = $3, ann_hex = $4
          WHERE epoch = $1 AND tick = $5 AND index = $6",
    )
    .bind(fx.epoch)
    .bind(root.len() as i64)
    .bind(sha256_hex(&root))
    .bind(&root_hex)
    .bind(fx.parent_tick)
    .bind(fx.parent_index)
    .execute(&pool)
    .await
    .unwrap();
    let task: Value = sqlx::query_scalar("SELECT task FROM leases WHERE lease_id = $1")
        .bind(&lease)
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut task = task;
    task["parent_ann"] = json!(root_hex);
    sqlx::query("UPDATE leases SET task = $2 WHERE lease_id = $1")
        .bind(&lease)
        .bind(&task)
        .execute(&pool)
        .await
        .unwrap();
    let _ = live::verify(&service, &request(&fx, &lease, 4067, &fx.tie_hash))
        .await
        .expect("live verdict");
    let metrics = service.metrics.registry().render();
    assert!(
        metrics.contains("glyph_pool_verifier_replays_total 3"),
        "{metrics}"
    );
}

fn fixtures() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/scorer/tests/data")
}
