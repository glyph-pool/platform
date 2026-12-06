//! DB-backed live verifier tests. Each test gets an isolated schema and seeds
//! the canonical `workers`/`leases` control-plane tables.

use std::env;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use base64::Engine as _;
use glyph_pool_scorer::{ann_bytes, k12, Engine, GpConfig, Scorer};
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
    sqlx::raw_sql(include_str!("../../../migrations/0004_control_plane.sql"))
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
    let token_hash = hex(&Sha256::digest(lease_id.as_bytes()));
    sqlx::query(
        "INSERT INTO workers (worker_id, name, version, token_hash)
         VALUES ('w_1', 'rig', '0.1.0', $1)",
    )
    .bind(&token_hash)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO leases (
            lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
            nonce_count, task_hash, expires_at_tick, task
         ) VALUES ($1,(SELECT id FROM workers WHERE worker_id = 'w_1'),$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(&lease_id)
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

struct ParentChild {
    nonce_hex: String,
    score: u32,
    ann_hash: String,
    parent_tick: i64,
    parent_index: i64,
    parent_ann_hex: String,
    parent_shift: u32,
    parent_score: u32,
}

/// Build a real parent node and a strictly better child from the same
/// deterministic task used by [`seed`].
fn compute_parent_child() -> ParentChild {
    const PARENT_TICK: i64 = 101;
    const PARENT_INDEX: i64 = 0;
    let required = 8760 + SHIFT_LIMIT as usize;
    let targets: Vec<u8> = (0..required)
        .map(|index| ((index * 7 + 3) % 2) as u8)
        .collect();
    let seed_bytes = [7u8; 32];
    let pubkey = [9u8; 32];
    let anchor = [3u8; 32];
    let config = GpConfig {
        advance_threshold: 3504,
        population: 1024,
        solution_threshold: 4350,
        shift_limit: SHIFT_LIMIT as u32,
    };
    let mut scorer = Scorer::new_targets(&seed_bytes, &targets, config, Engine::Scalar).unwrap();
    let (root, _) = scorer.derive_root(&pubkey, true);
    let mut parent_nonce = [0u8; 32];
    parent_nonce[0] = 1;
    parent_nonce[1] = 0x21;
    parent_nonce[2] = 1;
    let parent = scorer
        .compute_from_parent(
            &root,
            0,
            SHIFT_LIMIT as u32,
            &pubkey,
            &parent_nonce,
            &anchor,
            true,
        )
        .expect("parent walk");
    assert!(parent.valid);
    let parent_ann = parent.ann.clone().expect("parent ANN");
    let parent_ann_hex = hex(&parent_ann);

    let mut child = None;
    for offset in 1..=8u64 {
        let mut nonce = parent_nonce;
        nonce[24..].copy_from_slice(&offset.to_be_bytes());
        let outcome = scorer
            .compute_from_parent(
                &parent_ann,
                parent.shift,
                SHIFT_LIMIT as u32,
                &pubkey,
                &nonce,
                &anchor,
                false,
            )
            .expect("child walk");
        let better = outcome.shift > parent.shift
            || (outcome.shift == parent.shift && outcome.error < parent.error);
        if outcome.valid && better {
            child = Some((nonce, outcome));
            break;
        }
    }
    let (nonce, outcome) = child.expect("a strictly better child exists");

    ParentChild {
        nonce_hex: hex(&nonce),
        score: outcome.error,
        ann_hash: format!("{:08x}", outcome.child_ann_hash()),
        parent_tick: PARENT_TICK,
        parent_index: PARENT_INDEX,
        parent_ann_hex,
        parent_shift: parent.shift,
        parent_score: parent.error,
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
    // The accepted live replay retains the exact child ANN so the submitter
    // can publish it as an extendable parent before the next indexer poll.
    let recomputed = ok.recomputed.as_ref().unwrap();
    let child_hex = recomputed
        .child_ann_hex
        .as_deref()
        .expect("accepted live verdict carries child_ann_hex");
    let child_ann = unhex(child_hex);
    assert_eq!(child_ann.len(), ann_bytes());
    let digest = k12(&child_ann);
    assert_eq!(hex(&digest), recomputed.ann_digest);
    assert_eq!(
        recomputed.child_ann_hash,
        format!(
            "{:08x}",
            u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
        )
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
         CREATE TRIGGER no_write_leases BEFORE INSERT OR UPDATE OR DELETE ON leases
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

#[tokio::test]
async fn parent_child_is_accepted_and_bad_parent_evidence_is_rejected() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    let pc = compute_parent_child();

    // The deterministic walk sits above the default 4350 floor; raise the
    // seeded epoch floor so the real parent/child pair can be admissible.
    sqlx::query("UPDATE epoch_contexts SET threshold = 6000 WHERE epoch = $1")
        .bind(EPOCH)
        .execute(&pool)
        .await
        .unwrap();

    let parent_sha = hex(&Sha256::digest(
        (0..pc.parent_ann_hex.len() / 2)
            .map(|index| {
                u8::from_str_radix(&pc.parent_ann_hex[index * 2..index * 2 + 2], 16).unwrap()
            })
            .collect::<Vec<_>>(),
    ));
    sqlx::query(
        "INSERT INTO parent_anns (
            epoch, tick, index, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES ($1,$2,$3,'ok',$4,$5,$6,$5,$7,$8)",
    )
    .bind(EPOCH)
    .bind(pc.parent_tick)
    .bind(pc.parent_index)
    .bind((pc.parent_ann_hex.len() / 2) as i64)
    .bind(&parent_sha)
    .bind(&pc.parent_ann_hex)
    .bind(b"{}".to_vec())
    .bind(json!({}))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tree_nodes (
            epoch, identity, self_tick, self_index, parent_tick, parent_index,
            anchor_tick, depth, score, shift, child_count, nonce,
            raw, raw_bytes, raw_sha256
         ) VALUES ($1,$2,$3,$4,0,4294967295,$5,1,$6,$7,0,'aa',$8,$9,$10)",
    )
    .bind(EPOCH)
    .bind(IDENTITY)
    .bind(pc.parent_tick)
    .bind(pc.parent_index)
    .bind(ANCHOR_TICK)
    .bind(pc.parent_score as i64)
    .bind(pc.parent_shift as i64)
    .bind(json!({}))
    .bind(b"{}".to_vec())
    .bind(hex(&Sha256::digest(b"{}")))
    .execute(&pool)
    .await
    .unwrap();

    let original_task: Value = sqlx::query_scalar("SELECT task FROM leases WHERE lease_id = $1")
        .bind(&seeded.lease_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut task = original_task.clone();
    task["nonce"] = json!(pc.nonce_hex);
    task["parent_ann"] = json!(pc.parent_ann_hex);
    task["parent_shift"] = json!(pc.parent_shift);
    sqlx::query(
        "UPDATE leases SET parent_tick = $2, parent_index = $3, task = $4
          WHERE lease_id = $1",
    )
    .bind(&seeded.lease_id)
    .bind(pc.parent_tick)
    .bind(pc.parent_index)
    .bind(&task)
    .execute(&pool)
    .await
    .unwrap();

    let service = Service::new(fixtures(), Some(pool.clone()));
    let accepted = live::verify(
        &service,
        &LiveRequest {
            lease_id: seeded.lease_id.clone(),
            nonce_hex: pc.nonce_hex.clone(),
            claimed_score: Some(pc.score),
            claimed_shift: None,
            claimed_ann_hash: Some(pc.ann_hash.clone()),
        },
    )
    .await
    .expect("live verdict");
    assert_eq!(accepted.status, "accepted", "{accepted:?}");
    assert!(accepted.admissible);

    // A mutated lease parent ANN never falls back to the trusted row.
    let mut mutated = task.clone();
    mutated["parent_ann"] = json!("aa".repeat(64));
    sqlx::query("UPDATE leases SET task = $2 WHERE lease_id = $1")
        .bind(&seeded.lease_id)
        .bind(&mutated)
        .execute(&pool)
        .await
        .unwrap();
    let verdict = live::verify(
        &service,
        &LiveRequest {
            lease_id: seeded.lease_id.clone(),
            nonce_hex: pc.nonce_hex.clone(),
            claimed_score: Some(pc.score),
            claimed_shift: None,
            claimed_ann_hash: Some(pc.ann_hash.clone()),
        },
    )
    .await
    .expect("live verdict");
    assert_eq!(verdict.status, "rejected");
    assert_eq!(verdict.reason, "S_PARENT_UNKNOWN");
    sqlx::query("UPDATE leases SET task = $2 WHERE lease_id = $1")
        .bind(&seeded.lease_id)
        .bind(&task)
        .execute(&pool)
        .await
        .unwrap();

    // Unknown parent ANN.
    sqlx::query("DELETE FROM parent_anns WHERE epoch = $1 AND tick = $2 AND index = $3")
        .bind(EPOCH)
        .bind(pc.parent_tick)
        .bind(pc.parent_index)
        .execute(&pool)
        .await
        .unwrap();
    let verdict = live::verify(
        &service,
        &LiveRequest {
            lease_id: seeded.lease_id.clone(),
            nonce_hex: pc.nonce_hex.clone(),
            claimed_score: Some(pc.score),
            claimed_shift: None,
            claimed_ann_hash: Some(pc.ann_hash.clone()),
        },
    )
    .await
    .expect("live verdict");
    assert_eq!(verdict.status, "rejected");
    assert_eq!(verdict.reason, "S_PARENT_UNKNOWN");
    sqlx::query(
        "INSERT INTO parent_anns (
            epoch, tick, index, status, ann_bytes, ann_sha256, ann_hex,
            raw_sha256, raw_bytes, raw
         ) VALUES ($1,$2,$3,'ok',$4,$5,$6,$5,$7,$8)",
    )
    .bind(EPOCH)
    .bind(pc.parent_tick)
    .bind(pc.parent_index)
    .bind((pc.parent_ann_hex.len() / 2) as i64)
    .bind(&parent_sha)
    .bind(&pc.parent_ann_hex)
    .bind(b"{}".to_vec())
    .bind(json!({}))
    .execute(&pool)
    .await
    .unwrap();

    // Parent already at the provider's child cap.
    sqlx::query("UPDATE epoch_contexts SET raw = $2 WHERE epoch = $1")
        .bind(EPOCH)
        .bind(json!({"maxChildrenPerParent": 1}))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE tree_nodes SET child_count = 1
          WHERE epoch = $1 AND identity = $2 AND self_tick = $3 AND self_index = $4",
    )
    .bind(EPOCH)
    .bind(IDENTITY)
    .bind(pc.parent_tick)
    .bind(pc.parent_index)
    .execute(&pool)
    .await
    .unwrap();
    let verdict = live::verify(
        &service,
        &LiveRequest {
            lease_id: seeded.lease_id.clone(),
            nonce_hex: pc.nonce_hex.clone(),
            claimed_score: Some(pc.score),
            claimed_shift: None,
            claimed_ann_hash: Some(pc.ann_hash.clone()),
        },
    )
    .await
    .expect("live verdict");
    assert_eq!(verdict.status, "rejected");
    assert_eq!(verdict.reason, "S_PARENT_AT_CAP");
    sqlx::query("UPDATE epoch_contexts SET raw = $2 WHERE epoch = $1")
        .bind(EPOCH)
        .bind(json!({}))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE tree_nodes SET child_count = 0
          WHERE epoch = $1 AND identity = $2 AND self_tick = $3 AND self_index = $4",
    )
    .bind(EPOCH)
    .bind(IDENTITY)
    .bind(pc.parent_tick)
    .bind(pc.parent_index)
    .execute(&pool)
    .await
    .unwrap();

    // Stale parent anchor.
    sqlx::query(
        "UPDATE tree_nodes SET anchor_tick = -20000
          WHERE epoch = $1 AND identity = $2 AND self_tick = $3 AND self_index = $4",
    )
    .bind(EPOCH)
    .bind(IDENTITY)
    .bind(pc.parent_tick)
    .bind(pc.parent_index)
    .execute(&pool)
    .await
    .unwrap();
    let verdict = live::verify(
        &service,
        &LiveRequest {
            lease_id: seeded.lease_id.clone(),
            nonce_hex: pc.nonce_hex.clone(),
            claimed_score: Some(pc.score),
            claimed_shift: None,
            claimed_ann_hash: Some(pc.ann_hash.clone()),
        },
    )
    .await
    .expect("live verdict");
    // Parent anchors are not freshness-constrained; the child anchor is.
    assert_eq!(verdict.status, "accepted", "{verdict:?}");
    assert_eq!(verdict.reason, "S_OK");
    sqlx::query(
        "UPDATE tree_nodes SET anchor_tick = $5
          WHERE epoch = $1 AND identity = $2 AND self_tick = $3 AND self_index = $4",
    )
    .bind(EPOCH)
    .bind(IDENTITY)
    .bind(pc.parent_tick)
    .bind(pc.parent_index)
    .bind(ANCHOR_TICK)
    .execute(&pool)
    .await
    .unwrap();

    // The child is valid but does not beat the recorded parent score.
    sqlx::query(
        "UPDATE tree_nodes SET score = 0
          WHERE epoch = $1 AND identity = $2 AND self_tick = $3 AND self_index = $4",
    )
    .bind(EPOCH)
    .bind(IDENTITY)
    .bind(pc.parent_tick)
    .bind(pc.parent_index)
    .execute(&pool)
    .await
    .unwrap();
    let verdict = live::verify(
        &service,
        &LiveRequest {
            lease_id: seeded.lease_id.clone(),
            nonce_hex: pc.nonce_hex.clone(),
            claimed_score: Some(pc.score),
            claimed_shift: None,
            claimed_ann_hash: Some(pc.ann_hash.clone()),
        },
    )
    .await
    .expect("live verdict");
    assert_eq!(verdict.status, "rejected");
    assert_eq!(verdict.reason, "S_PARENT_NOT_BETTER");
}

/// A repeated candidate with identical trusted state is answered from the
/// verified-replay cache: same verdict, one scorer replay.
#[tokio::test]
async fn duplicate_candidate_reuses_the_verified_replay() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    let service = Service::new(fixtures(), Some(pool));
    let exact = request(&seeded, Some(seeded.score), Some(seeded.ann_hash.clone()));

    let first = live::verify(&service, &exact).await.expect("live verdict");
    assert_eq!(first.status, "accepted", "{first:?}");
    let second = live::verify(&service, &exact).await.expect("live verdict");
    assert_eq!(second.status, "accepted", "{second:?}");
    assert_eq!(
        first.recomputed.as_ref().map(|value| value.error),
        second.recomputed.as_ref().map(|value| value.error)
    );
    assert_eq!(
        first
            .recomputed
            .as_ref()
            .map(|value| value.child_ann_hash.clone()),
        second
            .recomputed
            .as_ref()
            .map(|value| value.child_ann_hash.clone())
    );

    let metrics = service.metrics.registry().render();
    assert!(
        metrics.contains("glyph_pool_verifier_replays_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("glyph_pool_verifier_cache_hits_total 1"),
        "{metrics}"
    );

    // A different claim on the same candidate reuses the exact replay and is
    // judged against it instead of walking again.
    let wrong = live::verify(
        &service,
        &request(
            &seeded,
            Some(seeded.score.wrapping_add(1)),
            Some(seeded.ann_hash.clone()),
        ),
    )
    .await
    .expect("live verdict");
    assert_eq!(wrong.status, "rejected");
    assert_eq!(wrong.reason, "S_CLAIM");
    let metrics = service.metrics.registry().render();
    assert!(
        metrics.contains("glyph_pool_verifier_replays_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("glyph_pool_verifier_cache_hits_total 2"),
        "{metrics}"
    );
}

/// Claims no walk can produce are rejected before the scorer runs.
#[tokio::test]
async fn impossible_claim_is_rejected_before_replay() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let seeded = seed(&pool).await;
    let service = Service::new(fixtures(), Some(pool));

    let impossible = LiveRequest {
        lease_id: seeded.lease_id.clone(),
        nonce_hex: seeded.nonce_hex.clone(),
        // At shift 0 below the shift limit, an error at or under the advance
        // threshold would have advanced the walk.
        claimed_score: Some(0),
        claimed_shift: Some(0),
        claimed_ann_hash: Some(seeded.ann_hash.clone()),
    };
    let verdict = live::verify(&service, &impossible)
        .await
        .expect("live verdict");
    assert_eq!(verdict.status, "rejected");
    assert_eq!(verdict.reason, "S_CLAIM");
    assert!(verdict.recomputed.is_none());

    let metrics = service.metrics.registry().render();
    assert!(
        metrics.contains("glyph_pool_verifier_replays_total 0"),
        "{metrics}"
    );
    assert!(
        metrics.contains("glyph_pool_verifier_pre_replay_rejects_total 1"),
        "{metrics}"
    );

    // A stale lease never reaches a replay either.
    sqlx::query("UPDATE leases SET expires_at_tick = 0 WHERE lease_id = $1")
        .bind(&seeded.lease_id)
        .execute(service.database.as_ref().unwrap())
        .await
        .unwrap();
    let stale = live::verify(
        &service,
        &request(&seeded, Some(seeded.score), Some(seeded.ann_hash.clone())),
    )
    .await;
    assert!(matches!(
        stale,
        Err(glyph_pool_verifier::verify::Failure::NotConfigured)
    ));
    let metrics = service.metrics.registry().render();
    assert!(
        metrics.contains("glyph_pool_verifier_replays_total 0"),
        "{metrics}"
    );
}

/// The HTTP surface records per-reason request latency and counts.
#[tokio::test]
async fn http_records_reason_and_latency_metrics() {
    let service = Service::new(fixtures(), None);
    let malformed = post_raw(&service, "{").await;
    assert_eq!(malformed.0, 422);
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

    let metrics = service.metrics.registry().render();
    assert!(
        metrics.contains("glyph_pool_verifier_reason_schema_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("glyph_pool_verifier_reason_ok_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("glyph_pool_verifier_reason_ok_micros_total"),
        "{metrics}"
    );
    assert!(
        metrics.contains("glyph_pool_verifier_requests_total 2"),
        "{metrics}"
    );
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
