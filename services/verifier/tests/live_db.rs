//! DB-backed live verifier tests. Each test gets an isolated schema; the
//! `dry_run_leases` table is a test-only fixture because the scheduler
//! migration owns it in production.

use std::env;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use base64::Engine as _;
use glyph_pool_scorer::{k12, Engine, GpConfig, Scorer};
use glyph_pool_verifier::app;
use glyph_pool_verifier::live::{self, LiveRequest};
use glyph_pool_verifier::verify::Service;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tower::ServiceExt;

static SCHEMA_COUNTER: AtomicU64 = AtomicU64::new(0);

const EPOCH: i64 = 242;
const ANCHOR_TICK: i64 = 100;
const TICK: i64 = 120;
const SHIFT_LIMIT: u8 = 68;
const IDENTITY: &str = "ID-live-verifier";

struct Seeded {
    lease_id: String,
    nonce_hex: String,
    score: u32,
    ann_hash: String,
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
        "verifier_live_{}_{}",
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
    // Test-only stand-in for the scheduler-owned migration 0003.
    sqlx::raw_sql(
        "CREATE TABLE dry_run_leases (
            lease_id text PRIMARY KEY,
            worker_id text NOT NULL,
            identity text NOT NULL,
            epoch bigint NOT NULL,
            anchor_tick bigint NOT NULL,
            nonce_start bigint NOT NULL,
            nonce_count bigint NOT NULL CHECK (nonce_count > 0),
            task_hash text NOT NULL,
            expires_at_tick bigint NOT NULL,
            task jsonb NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        )",
    )
    .execute(&pool)
    .await
    .ok()?;
    admin.close().await;
    Some(pool)
}

async fn seed(pool: &PgPool) -> Seeded {
    let required = 8760 + SHIFT_LIMIT as usize;
    let targets: Vec<u8> = (0..required)
        .map(|index| ((index * 7 + 3) % 2) as u8)
        .collect();
    let target_bits: String = targets
        .iter()
        .map(|value| if *value == 0 { '0' } else { '1' })
        .collect();
    assert_eq!(
        target_bits.len(),
        8828,
        "provider target column is one char per target"
    );
    let target_hex = hex(&targets);
    let data_hash = hex(&k12(&targets[..8760]));

    let seed_bytes = [7u8; 32];
    let pubkey = [9u8; 32];
    let anchor = [3u8; 32];
    let mut nonce = [0u8; 32];
    nonce[0] = 1;
    nonce[1] = 0x21;
    nonce[2] = 1;
    let nonce_hex = hex(&nonce);

    let config = GpConfig {
        advance_threshold: 3504,
        population: 1024,
        solution_threshold: 4350,
        shift_limit: SHIFT_LIMIT as u32,
    };
    let mut scorer = Scorer::new_targets(&seed_bytes, &targets, config, Engine::Scalar).unwrap();
    let (root, _) = scorer.derive_root(&pubkey, true);
    let outcome = scorer
        .compute_from_parent(
            &root,
            0,
            SHIFT_LIMIT as u32,
            &pubkey,
            &nonce,
            &anchor,
            false,
        )
        .expect("root-child walk");
    assert!(outcome.valid);
    let score = outcome.error;
    let ann_hash = format!("{:08x}", outcome.child_ann_hash());
    let root_hex = hex(&root);
    let root_sha256 = hex(&Sha256::digest(&root));

    let raw_bytes = serde_json::to_vec(&json!({
        "mode": "live",
        "epoch": EPOCH,
        "anchorTick": ANCHOR_TICK,
        "valid": true,
        "shiftLimit": SHIFT_LIMIT,
        "targets": target_bits,
    }))
    .unwrap();
    let payload_hash = hex(&Sha256::digest(&raw_bytes));
    let spectrum = hex(&seed_bytes);
    let anchor_hex = hex(&anchor);
    let pubkey_hex = hex(&pubkey);
    let task_hash = hex(&Sha256::digest(&targets));

    sqlx::query(
        "INSERT INTO epoch_contexts (
            epoch, network_epoch, tick, initial_tick, threshold, advance_threshold,
            population_threshold, freshness_window, spectrum_digest, topology_hash,
            data_hash, nonce_rules, raw, raw_bytes, raw_sha256
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
    )
    .bind(EPOCH)
    .bind(EPOCH)
    .bind(TICK)
    .bind(60i64)
    .bind(4350i64)
    .bind(3504i64)
    .bind(1024i64)
    .bind(15_000i64)
    .bind(&spectrum)
    .bind("22".repeat(32))
    .bind(&data_hash)
    .bind(json!({
        "modeMin": 2, "modeMax": 2, "lMask": 15, "algoByte": 1,
        "lMin": 1, "lMax": 10, "kMin": 1, "kMax": 1000
    }))
    .bind(json!({}))
    .bind(b"{}".to_vec())
    .bind(hex(&Sha256::digest(b"{}")))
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
    .bind(EPOCH)
    .bind(IDENTITY)
    .bind("provider-1")
    .bind(base64::engine::general_purpose::STANDARD.encode(pubkey))
    .bind("rig")
    .bind("tenant")
    .bind(json!({}))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO anchors (epoch, tick, status, digest, raw, raw_bytes, raw_sha256)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(EPOCH)
    .bind(ANCHOR_TICK)
    .bind("ok")
    .bind(&anchor_hex)
    .bind(json!({}))
    .bind(b"{}".to_vec())
    .bind(hex(&Sha256::digest(b"{}")))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO task_data (
            epoch, anchor_tick, valid, tick, base_hour, shift_limit, targets,
            data_hash, payload_hash, raw, raw_bytes
         ) VALUES ($1,$2,true,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(EPOCH)
    .bind(ANCHOR_TICK)
    .bind(TICK)
    .bind(1000i64)
    .bind(SHIFT_LIMIT as i64)
    .bind(&target_bits)
    .bind(&data_hash)
    .bind(&payload_hash)
    .bind(json!({
        "mode": "live",
        "epoch": EPOCH,
        "anchorTick": ANCHOR_TICK,
        "valid": true,
        "shiftLimit": SHIFT_LIMIT,
        "targets": target_bits,
    }))
    .bind(raw_bytes)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO provider_roots (
            epoch, identity, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(EPOCH)
    .bind(IDENTITY)
    .bind("ok")
    .bind(root.len() as i64)
    .bind(&root_sha256)
    .bind(&root_hex)
    .bind(hex(&Sha256::digest(b"{}")))
    .bind(b"{}".to_vec())
    .bind(json!({}))
    .execute(pool)
    .await
    .unwrap();

    let lease_id = format!("l_{}", SCHEMA_COUNTER.load(Ordering::Relaxed));
    sqlx::query(
        "INSERT INTO dry_run_leases (
            lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
            nonce_count, task_hash, expires_at_tick, task
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(&lease_id)
    .bind("w_1")
    .bind(IDENTITY)
    .bind(EPOCH)
    .bind(ANCHOR_TICK)
    .bind(0i64)
    .bind(1i64)
    .bind(&task_hash)
    .bind(TICK + 100)
    .bind(json!({
        "mining_seed": spectrum,
        "public_key": pubkey_hex,
        "nonce": nonce_hex,
        "anchor": anchor_hex,
        "targets": target_hex,
        "advance_threshold": 3504,
        "population_threshold": 1024,
        "solution_threshold": 4350,
        "shift_limit": SHIFT_LIMIT,
    }))
    .execute(pool)
    .await
    .unwrap();

    Seeded {
        lease_id,
        nonce_hex,
        score,
        ann_hash,
    }
}

fn request(seed: &Seeded, score: Option<u32>, ann_hash: Option<String>) -> LiveRequest {
    LiveRequest {
        lease_id: seed.lease_id.clone(),
        nonce_hex: seed.nonce_hex.clone(),
        claimed_score: score,
        claimed_shift: None,
        claimed_ann_hash: ann_hash,
    }
}

fn fixtures() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/scorer/tests/data")
}

#[tokio::test]
async fn live_accepts_exact_claim_and_rejects_mutated_claim() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    let service = Service::new(fixtures(), Some(pool));

    let ok = live::verify(
        &service,
        &request(&seeded, Some(seeded.score), Some(seeded.ann_hash.clone())),
    )
    .await
    .expect("live verdict");
    assert_eq!(ok.status, "accepted", "{ok:?}");
    assert_eq!(ok.reason, "S_OK");
    assert_eq!(ok.recomputed.as_ref().unwrap().error, seeded.score);
    assert_eq!(
        ok.recomputed.as_ref().unwrap().child_ann_hash,
        seeded.ann_hash
    );

    let wrong_score = live::verify(
        &service,
        &request(
            &seeded,
            Some(seeded.score.wrapping_add(1)),
            Some(seeded.ann_hash.clone()),
        ),
    )
    .await
    .expect("live verdict");
    assert_eq!(wrong_score.status, "rejected");
    assert_eq!(wrong_score.reason, "S_CLAIM");

    let wrong_ann = live::verify(
        &service,
        &request(&seeded, Some(seeded.score), Some("00000000".to_owned())),
    )
    .await
    .expect("live verdict");
    assert_eq!(wrong_ann.status, "rejected");
    assert_eq!(wrong_ann.reason, "S_CLAIM");
}

#[tokio::test]
async fn wrong_task_hash_is_rejected() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    let bogus = "33".repeat(32);
    sqlx::query("UPDATE epoch_contexts SET data_hash = $1 WHERE epoch = $2")
        .bind(&bogus)
        .bind(EPOCH)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE task_data SET data_hash = $1 WHERE epoch = $2 AND anchor_tick = $3")
        .bind(&bogus)
        .bind(EPOCH)
        .bind(ANCHOR_TICK)
        .execute(&pool)
        .await
        .unwrap();
    let service = Service::new(fixtures(), Some(pool));
    let verdict = live::verify(
        &service,
        &request(&seeded, Some(seeded.score), Some(seeded.ann_hash.clone())),
    )
    .await
    .expect("live verdict");
    assert_eq!(verdict.status, "rejected");
    assert_eq!(verdict.reason, "S_TASKDATA");
}

#[tokio::test]
async fn missing_root_or_lease_is_503() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    sqlx::query("DELETE FROM provider_roots WHERE epoch = $1 AND identity = $2")
        .bind(EPOCH)
        .bind(IDENTITY)
        .execute(&pool)
        .await
        .unwrap();
    let service = Service::new(fixtures(), Some(pool));
    let missing_root = post_json(
        &service,
        &json!({
            "lease_id": &seeded.lease_id,
            "nonce_hex": &seeded.nonce_hex,
            "claimed_score": seeded.score,
            "claimed_ann_hash": &seeded.ann_hash,
        }),
    )
    .await;
    assert_eq!(missing_root.0, 503);
    assert_eq!(missing_root.1["status"], "not_configured");

    let missing_lease = post_json(
        &service,
        &json!({
            "lease_id": "l_absent",
            "nonce_hex": &seeded.nonce_hex,
            "claimed_score": seeded.score,
            "claimed_ann_hash": &seeded.ann_hash,
        }),
    )
    .await;
    assert_eq!(missing_lease.0, 503);
}

#[tokio::test]
async fn malformed_body_is_422_and_fixture_still_works() {
    let service = Service::new(fixtures(), None);
    let malformed = post_raw(&service, "{").await;
    assert_eq!(malformed.0, 422);
    let empty = post_json(&service, &json!({})).await;
    assert_eq!(empty.0, 422);

    let fixture = post_json(
        &service,
        &json!({
            "fixture": "production:0",
            "claimed_score": 5258,
            "claimed_shift": 0,
        }),
    )
    .await;
    assert_eq!(fixture.0, 200, "{fixture:?}");
    assert_eq!(fixture.1["status"], "accepted");
    assert_eq!(fixture.1["recomputed"]["error"], 5258);
}

#[tokio::test]
async fn live_replay_performs_no_writes() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    sqlx::raw_sql(
        "CREATE FUNCTION reject_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'live verifier attempted a write'; END $$;
         CREATE TRIGGER no_write_leases BEFORE INSERT OR UPDATE OR DELETE ON dry_run_leases
            FOR EACH ROW EXECUTE FUNCTION reject_mutation();
         CREATE TRIGGER no_write_task BEFORE INSERT OR UPDATE OR DELETE ON task_data
            FOR EACH ROW EXECUTE FUNCTION reject_mutation();
         CREATE TRIGGER no_write_context BEFORE INSERT OR UPDATE OR DELETE ON epoch_contexts
            FOR EACH ROW EXECUTE FUNCTION reject_mutation();
         CREATE TRIGGER no_write_roots BEFORE INSERT OR UPDATE OR DELETE ON provider_roots
            FOR EACH ROW EXECUTE FUNCTION reject_mutation();
         CREATE TRIGGER no_write_assignments BEFORE INSERT OR UPDATE OR DELETE ON pool_assignments
            FOR EACH ROW EXECUTE FUNCTION reject_mutation();
         CREATE TRIGGER no_write_anchors BEFORE INSERT OR UPDATE OR DELETE ON anchors
            FOR EACH ROW EXECUTE FUNCTION reject_mutation();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let service = Service::new(fixtures(), Some(pool));
    let verdict = live::verify(
        &service,
        &request(&seeded, Some(seeded.score), Some(seeded.ann_hash.clone())),
    )
    .await
    .expect("live verdict");
    assert_eq!(verdict.status, "accepted", "{verdict:?}");
}

async fn post_json(service: &Service, body: &Value) -> (u16, Value) {
    post_raw(service, &body.to_string()).await
}

async fn post_raw(service: &Service, body: &str) -> (u16, Value) {
    let response = app(Arc::new(service.clone()))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/verify")
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
