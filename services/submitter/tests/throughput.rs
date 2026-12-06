//! End-to-end throughput measurement against a mocked provider with delayed
//! receipts. Set `DATABASE_URL`/`TEST_DATABASE_URL` to run it.
//!
//! The backlog includes retracted/expired rows that must never consume the
//! receipt-poll budget, and distinct eligible identities whose submissions must
//! drain without a fixed oldest-first window starving them.

use std::{
    env,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use glyph_pool_common::Metrics;
use glyph_pool_provider::{ProviderClient, ProviderConfig};
use glyph_pool_provider_write::{ProviderWriter, WriteConfig};
use glyph_pool_submitter::{
    config::{CanaryPolicy, SubmitterConfig, SubmitterMode},
    run, SubmitterState,
};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use wiremock::{matchers::method, Mock, MockServer, Request, Respond, ResponseTemplate};

const TERMINAL_ROWS: usize = 60;
const CANDIDATES: usize = 100;
const RECEIPT_DELAY_MS: u64 = 20;
const PASS_INTERVAL_SECS: u64 = 30;

static SCHEMA_COUNTER: AtomicU64 = AtomicU64::new(0);

fn identity(index: usize) -> String {
    format!("ID{index:058}")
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
        "submitter_throughput_{}_{}",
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
    ] {
        sqlx::raw_sql(migration).execute(&pool).await.ok()?;
    }
    admin.close().await;
    Some(pool)
}

async fn seed(pool: &PgPool) {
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
         VALUES ('w-thr', 'rig', '0.1.0', 'hash-thr')
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
    .get("id");

    // Drained attempts the provider already finalized. They must not be
    // selected for receipt polling again.
    for index in 0..TERMINAL_ROWS {
        let lease_id: uuid::Uuid = sqlx::query(
            "INSERT INTO leases
                (lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
                 nonce_count, task_hash, status, expires_at_tick)
             VALUES ($1, $2, $3, $4, $5, 0, 1000, 'task', 'issued', $6)
             RETURNING id",
        )
        .bind(format!("l-term-{index}"))
        .bind(worker_id)
        .bind(identity(index))
        .bind(epoch)
        .bind(anchor_tick)
        .bind(anchor_tick + 100)
        .fetch_one(pool)
        .await
        .unwrap()
        .get("id");
        let candidate_id: uuid::Uuid = sqlx::query(
            "INSERT INTO candidates
                (candidate_id, lease_id, worker_id, nonce, score, payload_hash,
                 status, nonce_hex, admissible, verifier)
             VALUES ($1, $2, $3, 1, 5000, 'hash', 'rejected', $4, false, '{}'::jsonb)
             RETURNING id",
        )
        .bind(format!("c-term-{index}"))
        .bind(lease_id)
        .bind(worker_id)
        .bind(format!("{index:064x}"))
        .fetch_one(pool)
        .await
        .unwrap()
        .get("id");
        sqlx::query(
            "INSERT INTO submissions
                (dedup_id, candidate_id, epoch, identity, parent_tick, parent_index,
                 anchor_tick, nonce, claimed_score, mode, status, attempts)
             VALUES ($1, $2, $3, $4, 0, 4294967295, $5, $6, 5000, 'live', $7, 3)",
        )
        .bind(format!("ant-term-{index}"))
        .bind(candidate_id)
        .bind(epoch)
        .bind(identity(index))
        .bind(anchor_tick)
        .bind(format!("{index:064x}"))
        .bind(if index % 2 == 0 {
            "expired"
        } else {
            "retracted"
        })
        .execute(pool)
        .await
        .unwrap();
    }

    // Eligible backlog: one accepted candidate per identity.
    for index in 0..CANDIDATES {
        let lease_id: uuid::Uuid = sqlx::query(
            "INSERT INTO leases
                (lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
                 nonce_count, task_hash, status, expires_at_tick)
             VALUES ($1, $2, $3, $4, $5, 0, 1000, 'task', 'issued', $6)
             RETURNING id",
        )
        .bind(format!("l-work-{index}"))
        .bind(worker_id)
        .bind(identity(TERMINAL_ROWS + index))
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
             VALUES ($1, $2, $3, 1, 5258, 'hash', 'accepted', $4, true, $5)",
        )
        .bind(format!("c-work-{index}"))
        .bind(lease_id)
        .bind(worker_id)
        .bind(format!("{:064x}", 0x1000 + index))
        .bind(json!({"status": "accepted", "admissible": true, "verdict": "accepted"}))
        .execute(pool)
        .await
        .unwrap();
    }
}

struct Pending {
    counter: Arc<AtomicU64>,
}

impl Respond for Pending {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let id = self.counter.fetch_add(1, Ordering::Relaxed);
        ResponseTemplate::new(200).set_body_json(json!({
            "mode": "live",
            "dedupId": format!("ant-live-{id}"),
            "status": "pending",
            "verdict": "pending",
            "verdictCode": -1,
            "epoch": 242,
            "receivedTick": 92_900_012,
            "hosted": true
        }))
    }
}

fn solution(dedup_id: &str) -> Value {
    json!({
        "dedupId": dedup_id,
        "epoch": 242,
        "identity": identity(0),
        "source": "ant-bus",
        "seed": "0".repeat(64),
        "nonce": "0".repeat(64),
        "status": "scored",
        "stagedAt": "2026-12-05T00:00:00Z",
        "onchain": {"tick": 92900020, "index": 4, "depth": 5},
        "computedScore": 5258,
        "computedShift": 0
    })
}

#[tokio::test]
async fn backlog_drains_with_delayed_receipts() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    seed(&pool).await;

    let server = MockServer::start().await;
    let counter = Arc::new(AtomicU64::new(0));
    Mock::given(method("POST"))
        .respond_with(Pending {
            counter: counter.clone(),
        })
        .mount(&server)
        .await;
    struct Receipt {
        terminal_gets: Arc<AtomicU64>,
    }
    impl Respond for Receipt {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let dedup_id = request
                .url
                .path_segments()
                .and_then(|mut segments| segments.next_back())
                .unwrap_or("ant-live")
                .to_owned();
            let body = if dedup_id.starts_with("ant-term-") {
                self.terminal_gets.fetch_add(1, Ordering::Relaxed);
                json!({
                    "dedupId": dedup_id,
                    "epoch": 242,
                    "identity": identity(0),
                    "source": "ant-bus",
                    "seed": "0".repeat(64),
                    "nonce": "0".repeat(64),
                    "status": "expired",
                    "stagedAt": "2026-12-05T00:00:00Z",
                    "onchain": Value::Null,
                    "computedScore": Value::Null,
                    "computedShift": Value::Null
                })
            } else {
                solution(&dedup_id)
            };
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(RECEIPT_DELAY_MS))
                .set_body_json(body)
        }
    }
    let terminal_gets = Arc::new(AtomicU64::new(0));
    Mock::given(method("GET"))
        .respond_with(Receipt {
            terminal_gets: terminal_gets.clone(),
        })
        .mount(&server)
        .await;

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
    let state = SubmitterState::new(
        SubmitterConfig::new(
            SubmitterMode::Live,
            Some(glyph_pool_provider_write::SecretToken::new("internal")),
            CanaryPolicy::from_csv("", 1).unwrap(),
            3,
        ),
        Metrics::new("submitter-throughput"),
    )
    .with_database(pool.clone())
    .with_providers(writer, reader);
    state.initialize().await.unwrap();

    let started = Instant::now();
    let mut passes = 0usize;
    let accepted = loop {
        let outcome = run(&state).await.unwrap();
        assert!(
            !outcome.breaker_open,
            "breaker tripped: {:?}",
            outcome.breaker_reason
        );
        passes += 1;
        if outcome.counts.accepted as usize >= CANDIDATES || passes >= 40 {
            break outcome.counts.accepted;
        }
    };
    let elapsed = started.elapsed();
    let per_hour = (CANDIDATES as f64) * 3600.0 / elapsed.as_secs_f64();
    let passes_per_interval = (CANDIDATES as f64) / (passes as f64);
    let at_interval_hour = passes_per_interval * 3600.0 / PASS_INTERVAL_SECS as f64;
    eprintln!(
        "throughput: accepted={accepted} passes={passes} elapsed={elapsed:?} \
         measured={per_hour:.0}/h pass_interval30s={at_interval_hour:.0}/h"
    );
    assert_eq!(accepted as usize, CANDIDATES, "candidates starved");
    assert_eq!(
        counter.load(Ordering::Relaxed) as usize,
        CANDIDATES,
        "duplicate POSTs"
    );
    assert_eq!(
        terminal_gets.load(Ordering::Relaxed),
        0,
        "terminal rows consumed the receipt budget"
    );
}
