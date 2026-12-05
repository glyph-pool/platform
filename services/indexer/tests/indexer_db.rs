use std::{
    env,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use glyph_pool_common::Metrics;
use glyph_pool_indexer::{IndexerConfig, IndexerState};
use glyph_pool_provider::{ProviderClient, ProviderConfig};
use serde_json::json;
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use wiremock::{
    matchers::{header, method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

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
        "indexer_test_{}_{}",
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

fn hex64(byte: &str) -> String {
    byte.repeat(32)
}

fn context_body(advance_threshold: i64) -> serde_json::Value {
    json!({
        "mode": "live",
        "networkEpoch": 242,
        "activatesAtEpoch": 228,
        "epoch": 242,
        "tick": 120,
        "initialTick": 60,
        "threshold": 4350,
        "advanceThreshold": advance_threshold,
        "populationThreshold": 1024,
        "freshnessWindowTicks": 15000,
        "spectrumDigest": hex64("11"),
        "topologyHash": hex64("22"),
        "dataHash": hex64("33"),
        "solutionCount": 4,
        "freeAnnSlots": 0,
        "maxChildrenPerParent": 0,
        "nonceRules": {
            "modeMin": 2, "modeMax": 2, "lMask": 15, "algoByte": 1,
            "lMin": 1, "lMax": 10, "kMin": 0, "kMax": 255
        }
    })
}

fn assignments_body() -> serde_json::Value {
    json!({
        "epoch": 242,
        "qualifiedIndexed": true,
        "miningLimit": 1,
        "tenant": "tenant-a",
        "wallets": ["W".repeat(60)],
        "seeds": [
            {
                "id": "provider-1",
                "alias": "rig-a",
                "tenant": "tenant-a",
                "identity": "A".repeat(60),
                "publicKey": "pk-a",
                "shouldMineFor": true,
                "live": true,
                "priority": 1,
                "qualified": true,
                "effectiveBcScore": 0,
                "node": "leaf-a"
            },
            {
                "id": "provider-2",
                "alias": "rig-b",
                "tenant": "tenant-a",
                "identity": "B".repeat(60),
                "publicKey": "pk-b",
                "shouldMineFor": false,
                "live": false,
                "priority": 0,
                "qualified": false,
                "effectiveBcScore": 12
            }
        ]
    })
}

fn task_data_body() -> serde_json::Value {
    json!({
        "mode": "live",
        "epoch": 242,
        "tick": 120,
        "anchorTick": 100,
        "valid": true,
        "baseHour": 1000,
        "shiftLimit": 5,
        "targets": "0101"
    })
}

async fn mount_provider(server: &MockServer, advance_threshold: i64) {
    Mock::given(method("GET"))
        .and(path("/v1/ant/context"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("ETag", "ctx-1")
                .set_body_json(context_body(advance_threshold)),
        )
        .up_to_n_times(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/context"))
        .and(header("if-none-match", "ctx-1"))
        .respond_with(
            ResponseTemplate::new(304)
                .insert_header("ETag", "ctx-1")
                .insert_header("X-Ant-Tick", "120"),
        )
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/pool/assignments"))
        .and(header("authorization", "Bearer provider-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(assignments_body()))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/tenant"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tenant": "tenant-a",
            "float": 3_000_000,
            "source": "tenant"
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/prediction/identities"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner": "tenant-a",
            "epoch": 242,
            "networkTick": 120,
            "nextEpoch": null,
            "count": 2,
            "identities": [
                {"identity": "A".repeat(60), "qualified": true,
                 "nextEpochPosition": 5, "observedTick": 120},
                {"identity": "B".repeat(60), "qualified": false,
                 "nextEpochPosition": null, "observedTick": 120}
            ]
        })))
        .mount(server)
        .await;
    for (character, position) in [('A', 5), ('B', 100)] {
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/ant/roots/{}/ann",
                character.to_string().repeat(60)
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "mode": "live",
                "identity": character.to_string().repeat(60),
                "epoch": 242,
                "status": "ok",
                "annBytes": 68,
                "annHex": "0a".repeat(68),
                "rootRecordScore": 4_294_967_295_i64,
                "rootRecordShift": 0
            })))
            .mount(server)
            .await;
        let _ = position;
    }
    Mock::given(method("GET"))
        .and(path("/v1/ant/anchor"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "mode": "live",
            "epoch": 242,
            "status": "ok",
            "tick": 100,
            "digest": hex64("44")
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/task-data"))
        .and(query_param("anchorTick", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(task_data_body()))
        .mount(server)
        .await;
    for (character, balance) in [('A', 3_000_000), ('B', 2_000_000)] {
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/ant/balance/{}",
                character.to_string().repeat(60)
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "identity": character.to_string().repeat(60),
                "epoch": 242,
                "tick": 120,
                "balance": balance,
                "found": true
            })))
            .mount(server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/computors/mine"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner": "tenant-a",
            "pools": ["tenant-a"],
            "epoch": 242,
            "qualifiedIndexed": true,
            "count": 2,
            "identities": [
                {
                    "identity": "A".repeat(60), "pool": "tenant-a",
                    "stage": "hosted", "node": "leaf-a", "live": true,
                    "qualified": true, "inscribedThisEpoch": 1,
                    "issuedAt": "2026-12-01T00:00:00Z"
                },
                {
                    "identity": "B".repeat(60), "pool": "tenant-a",
                    "stage": "archived", "node": null, "live": false,
                    "qualified": false, "inscribedThisEpoch": 0,
                    "issuedAt": "2026-11-01T00:00:00Z"
                }
            ],
            "note": "fixture"
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/ids/batches"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "partner": "tenant-a",
            "epoch": 242,
            "batches": [{
                "label": "seed-a", "addedAt": "2026-12-01T00:00:00Z",
                "ids": 180, "issued": 0, "entered": 180, "archived": 0
            }]
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/ant/tree/{}", "A".repeat(60))))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "mode": "live",
            "identity": "A".repeat(60),
            "epoch": 242,
            "tick": 120,
            "count": 2,
            "nextCursor": null,
            "nodes": [
                {
                    "selfTick": 100, "selfIndex": 0, "parentTick": 0,
                    "parentIndex": 4294967295_i64, "score": 1,
                    "shift": 5, "childCount": 1, "anchorTick": 90,
                    "depth": 0, "nonce": "a".repeat(64)
                },
                {
                    "selfTick": 110, "selfIndex": 1, "parentTick": 100,
                    "parentIndex": 0, "score": 2, "shift": 6,
                    "childCount": 0, "anchorTick": 90, "depth": 1,
                    "nonce": "b".repeat(64)
                }
            ]
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/parents/100/0/ann"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "mode": "live",
            "parentTick": 100,
            "parentIndex": 0,
            "epoch": 242,
            "status": "ok",
            "annBytes": 4,
            "annHex": "0a0b0c0d"
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/parents/110/1/ann"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "mode": "live",
            "parentTick": 110,
            "parentIndex": 1,
            "epoch": 242,
            "status": "ok",
            "annBytes": 4,
            "annHex": "0e0f1011"
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/solutions/ant-existing"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "dedupId": "ant-existing",
            "epoch": 242,
            "identity": "A".repeat(60),
            "source": "ant-bus",
            "seed": "seed",
            "nonce": "c".repeat(64),
            "status": "scored",
            "stagedAt": "2026-12-01T00:00:00Z",
            "computedScore": 2,
            "computedShift": 6,
            "onchain": {"tick": 110, "index": 1, "depth": 1}
        })))
        .mount(server)
        .await;
}

fn state(pool: PgPool, server: &MockServer) -> IndexerState {
    let provider_config = ProviderConfig::new(server.uri(), Some("provider-token")).unwrap();
    let provider = ProviderClient::new(provider_config.clone()).unwrap();
    let config = Arc::new(IndexerConfig::new(
        "unused",
        provider_config,
        Duration::from_secs(30),
        Duration::from_secs(180),
    ));
    IndexerState::new(pool, provider, config, Metrics::new("indexer"))
}

#[tokio::test]
async fn poll_persists_context_assignments_tenant_anchor_and_task_data() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let server = MockServer::start().await;
    mount_provider(&server, 3504).await;
    let state = state(pool.clone(), &server);
    sqlx::query(
        "INSERT INTO workers (worker_id, name, version, token_hash)
         VALUES ('w-1', 'worker', '0.1', 'hash-1')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO leases (
            lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
            nonce_count, task_hash, expires_at_tick
         ) SELECT 'lease-1', id, $1, 242, 100, 0, 8, 'task', 200 FROM workers",
    )
    .bind("A".repeat(60))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO candidates (
            candidate_id, lease_id, worker_id, nonce, score, payload_hash, status
         ) SELECT 'candidate-1', l.id, l.worker_id, 1, 2, 'payload', 'verified'
           FROM leases l",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO submissions (
            dedup_id, candidate_id, epoch, identity, parent_tick, parent_index,
            anchor_tick, nonce, claimed_score, status
         ) SELECT 'ant-existing', id, 242, $1, 100, 0, 90, $2, 2, 'queued'
           FROM candidates",
    )
    .bind("A".repeat(60))
    .bind("c".repeat(64))
    .execute(&pool)
    .await
    .unwrap();

    let outcome = state.poll_once().await.unwrap();
    assert!(outcome.ready, "poll should be ready: {outcome:?}");
    assert_eq!(outcome.assignments, 2);
    assert!(!outcome.not_modified);

    let status = state.status();
    assert!(status.ready);
    assert!(!status.stale);
    assert_eq!(status.epoch, 242);
    assert_eq!(status.tick, 120);
    assert_eq!(status.initial_tick, 60);
    assert_eq!(status.anchor_tick, Some(100));
    assert_eq!(status.threshold, 4350);
    assert_eq!(status.advance_threshold, 3504);
    assert_eq!(status.population_threshold, 1024);
    assert_eq!(status.freshness_window, 15000);
    assert_eq!(status.assignments, 2);
    assert_eq!(status.live, 1);
    assert_eq!(status.should_mine_for, 1);
    assert_eq!(status.qualified, 1);
    assert!(status.qualified_indexed);
    assert!(status.seats_known);
    assert_eq!(status.tenant_float, Some(3_000_000));
    assert_eq!(status.source, "provider");
    assert!(status.last_success_at.is_some());
    assert_eq!(status.last_error, None);

    let context = sqlx::query(
        "SELECT initial_tick, threshold, advance_threshold, population_threshold,
                freshness_window, fetched_at IS NOT NULL AS fetched
           FROM epoch_contexts WHERE epoch = 242",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(context.get::<i64, _>("initial_tick"), 60);
    assert_eq!(context.get::<i64, _>("threshold"), 4350);
    assert_eq!(context.get::<i64, _>("advance_threshold"), 3504);
    assert_eq!(context.get::<i64, _>("population_threshold"), 1024);
    assert_eq!(context.get::<i64, _>("freshness_window"), 15000);
    assert!(context.get::<bool, _>("fetched"));

    let assignments = sqlx::query(
        "SELECT count(*) AS total,
                count(*) FILTER (WHERE qualified) AS qualified,
                count(*) FILTER (WHERE live) AS live
           FROM pool_assignments WHERE epoch = 242",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(assignments.get::<i64, _>("total"), 2);
    assert_eq!(assignments.get::<i64, _>("qualified"), 1);
    assert_eq!(assignments.get::<i64, _>("live"), 1);

    let next_position: Option<i64> = sqlx::query(
        "SELECT next_epoch_position FROM pool_assignments WHERE epoch = 242 AND identity = $1",
    )
    .bind("A".repeat(60))
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("next_epoch_position");
    assert_eq!(next_position, Some(5));

    let predictions: i64 = sqlx::query("SELECT count(*) AS total FROM prediction_identities")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("total");
    assert_eq!(predictions, 2);

    let root = sqlx::query(
        "SELECT status, ann_bytes, ann_sha256, raw_sha256, length(raw_bytes) AS raw_len
           FROM provider_roots WHERE epoch = 242 AND identity = $1",
    )
    .bind("A".repeat(60))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(root.get::<String, _>("status"), "ok");
    assert_eq!(root.get::<i64, _>("ann_bytes"), 68);
    assert_eq!(root.get::<String, _>("ann_sha256").len(), 64);
    assert_eq!(root.get::<String, _>("raw_sha256").len(), 64);
    assert!(root.get::<i32, _>("raw_len") > 0);

    let identities: i64 = sqlx::query("SELECT count(*) AS total FROM identities")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("total");
    assert_eq!(identities, 2);

    let tenant = sqlx::query("SELECT float FROM tenants WHERE tenant = 'tenant-a'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(tenant.get::<i64, _>("float"), 3_000_000);

    let anchor = sqlx::query("SELECT status, digest FROM anchors WHERE epoch = 242 AND tick = 100")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(anchor.get::<String, _>("status"), "ok");
    assert_eq!(anchor.get::<String, _>("digest"), hex64("44"));

    let task = sqlx::query(
        "SELECT valid, tick, base_hour, shift_limit, targets, data_hash, payload_hash
           FROM task_data WHERE epoch = 242 AND anchor_tick = 100",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(task.get::<bool, _>("valid"));
    assert_eq!(task.get::<i64, _>("tick"), 120);
    assert_eq!(task.get::<i64, _>("base_hour"), 1000);
    assert_eq!(task.get::<i64, _>("shift_limit"), 5);
    assert_eq!(task.get::<String, _>("targets"), "0101");
    assert_eq!(task.get::<String, _>("data_hash"), hex64("33"));
    assert_eq!(task.get::<String, _>("payload_hash").len(), 64);

    let cursor = sqlx::query(
        "SELECT epoch, tick, last_success_at, last_error, source
           FROM indexer_state WHERE singleton",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cursor.get::<i64, _>("epoch"), 242);
    assert_eq!(cursor.get::<i64, _>("tick"), 120);
    assert!(cursor
        .get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_success_at")
        .is_some());
    assert_eq!(cursor.get::<Option<String>, _>("last_error"), None);
    assert_eq!(cursor.get::<String, _>("source"), "provider");

    let balances = sqlx::query(
        "SELECT count(*) AS total,
                count(*) FILTER (WHERE balance_qu IS NOT NULL) AS reported,
                COALESCE(sum(balance_qu), 0)::bigint AS balance,
                count(*) FILTER (WHERE length(raw_sha256) = 64) AS hashed
           FROM identity_balances WHERE epoch = 242",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(balances.get::<i64, _>("total"), 2);
    assert_eq!(balances.get::<i64, _>("reported"), 2);
    assert_eq!(balances.get::<i64, _>("balance"), 5_000_000);
    assert_eq!(balances.get::<i64, _>("hashed"), 2);

    let computors: i64 = sqlx::query("SELECT count(*) AS total FROM computors WHERE epoch = 242")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("total");
    assert_eq!(computors, 2);

    let tree = sqlx::query(
        "SELECT count(*) AS total,
                count(*) FILTER (WHERE length(raw_sha256) = 64) AS hashed
           FROM tree_nodes WHERE epoch = 242 AND identity = $1",
    )
    .bind("A".repeat(60))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(tree.get::<i64, _>("total"), 2);
    assert_eq!(tree.get::<i64, _>("hashed"), 2);

    let parent = sqlx::query(
        "SELECT status, length(raw_sha256) AS hash_len, length(raw_bytes) AS raw_len
           FROM parent_anns WHERE epoch = 242 AND tick = 100 AND index = 0",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(parent.get::<String, _>("status"), "ok");
    assert_eq!(parent.get::<i32, _>("hash_len"), 64);
    assert!(parent.get::<i32, _>("raw_len") > 0);

    let sync = sqlx::query(
        "SELECT next_cursor, last_success_at, last_error
           FROM tree_sync WHERE epoch = 242 AND identity = $1",
    )
    .bind("A".repeat(60))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sync.get::<Option<i64>, _>("next_cursor"), None);
    assert!(sync
        .get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_success_at")
        .is_some());
    assert_eq!(sync.get::<Option<String>, _>("last_error"), None);

    let receipt = sqlx::query(
        "SELECT status, computed_score, length(raw_sha256) AS hash_len,
                length(raw_bytes) AS raw_len
           FROM solution_receipts WHERE dedup_id = 'ant-existing'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(receipt.get::<String, _>("status"), "scored");
    assert_eq!(receipt.get::<i64, _>("computed_score"), 2);
    assert_eq!(receipt.get::<i32, _>("hash_len"), 64);
    assert!(receipt.get::<i32, _>("raw_len") > 0);

    let inventory = state.inventory().await.unwrap();
    assert_eq!(inventory.epoch, 242);
    assert_eq!(inventory.assignments, 2);
    assert_eq!(inventory.live, 1);
    assert_eq!(inventory.should_mine_for, 1);
    assert_eq!(inventory.qualified, 1);
    assert_eq!(inventory.balances_reported, 2);
    assert_eq!(inventory.balances_missing, 0);
    assert_eq!(inventory.total_balance_qu, 5_000_000);
    assert_eq!(inventory.roots_indexed, 1);
    assert_eq!(inventory.tree_nodes, 2);
    assert_eq!(inventory.parent_anns, 2);
    assert_eq!(inventory.computor_count, 2);
    assert_eq!(inventory.batch_count, 1);
    assert!(
        inventory.last_errors.is_empty(),
        "{:?}",
        inventory.last_errors
    );

    let requests = server.received_requests().await.unwrap();
    assert!(
        requests.iter().all(|request| request.method == "GET"),
        "the indexer must issue reads only"
    );

    let before: (chrono::DateTime<chrono::Utc>, String) = {
        let row =
            sqlx::query("SELECT fetched_at, raw_sha256 FROM epoch_contexts WHERE epoch = 242")
                .fetch_one(&pool)
                .await
                .unwrap();
        (row.get("fetched_at"), row.get("raw_sha256"))
    };

    // A second poll with a 304 context must count as success, keep the raw
    // snapshot untouched and stay idempotent.
    let second = state.poll_once().await.unwrap();
    assert!(second.ready);
    assert!(second.not_modified);
    assert_eq!(second.assignments, 2);
    let total: i64 = sqlx::query("SELECT count(*) AS total FROM pool_assignments")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("total");
    assert_eq!(total, 2);
    let context_rows: i64 = sqlx::query("SELECT count(*) AS total FROM epoch_contexts")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("total");
    assert_eq!(context_rows, 1);
    let after: (chrono::DateTime<chrono::Utc>, String) = {
        let row =
            sqlx::query("SELECT fetched_at, raw_sha256 FROM epoch_contexts WHERE epoch = 242")
                .fetch_one(&pool)
                .await
                .unwrap();
        (row.get("fetched_at"), row.get("raw_sha256"))
    };
    assert_eq!(before, after, "304 must not rewrite the context snapshot");
    let task_hash_after: String =
        sqlx::query("SELECT data_hash FROM task_data WHERE epoch = 242 AND anchor_tick = 100")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("data_hash");
    assert_eq!(
        task_hash_after,
        hex64("33"),
        "a 304 context must not null the task data hash"
    );
    let tree_after: i64 = sqlx::query("SELECT count(*) AS total FROM tree_nodes")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("total");
    assert_eq!(tree_after, 2, "tree upserts are idempotent");
    let receipts_after: i64 = sqlx::query("SELECT count(*) AS total FROM solution_receipts")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("total");
    assert_eq!(receipts_after, 1, "receipt upserts are idempotent");
    let success_cursor: chrono::DateTime<chrono::Utc> =
        sqlx::query("SELECT last_success_at FROM indexer_state WHERE singleton")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("last_success_at");
    assert!(success_cursor >= before.0, "304 is still a successful poll");
}

#[tokio::test]
async fn incomplete_context_is_not_ready_and_skips_anchor() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let server = MockServer::start().await;
    mount_provider(&server, 0).await;
    let state = state(pool.clone(), &server);

    let outcome = state.poll_once().await.unwrap();
    assert!(!outcome.ready);
    assert!(outcome
        .reason
        .as_deref()
        .unwrap()
        .contains("advanceThreshold"));

    let status = state.status();
    assert!(!status.ready);
    assert_eq!(status.assignments, 2);
    assert_eq!(status.last_error.as_deref(), Some("context_incomplete"));

    let requests = server.received_requests().await.unwrap();
    assert!(
        !requests
            .iter()
            .any(|request| request.url.path() == "/v1/ant/anchor"),
        "must not invent work while the context is incomplete"
    );

    // The context is still persisted verbatim for audit.
    let rows: i64 = sqlx::query("SELECT count(*) AS total FROM epoch_contexts")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("total");
    assert_eq!(rows, 1);
    let cursor = sqlx::query("SELECT epoch, last_success_at FROM indexer_state WHERE singleton")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(cursor.get::<Option<i64>, _>("epoch"), None);
    assert!(cursor
        .get::<Option<chrono::DateTime<chrono::Utc>>, _>("last_success_at")
        .is_none());
}

#[tokio::test]
async fn unauthorized_poll_records_sanitized_error() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/context"))
        .respond_with(ResponseTemplate::new(200).set_body_json(context_body(3504)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/pool/assignments"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let state = state(pool.clone(), &server);

    let error = state.poll_once().await.unwrap_err();
    assert!(error.is_auth());
    let status = state.status();
    assert!(!status.ready);
    let last_error = status.last_error.unwrap();
    assert_eq!(last_error, "provider_unauthorized");
    assert!(!last_error.contains("provider-token"), "{last_error}");
}

#[tokio::test]
async fn missing_optional_feeds_stay_ready_and_surface_in_inventory() {
    let Some(pool) = test_pool().await else {
        eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
        return;
    };
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/ant/context"))
        .respond_with(ResponseTemplate::new(200).set_body_json(context_body(3504)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/pool/assignments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(assignments_body()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/tenant"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tenant": "tenant-a",
            "float": 3_000_000,
            "source": "tenant"
        })))
        .mount(&server)
        .await;
    let state = state(pool.clone(), &server);

    let outcome = state.poll_once().await.unwrap();
    assert!(outcome.ready, "optional feeds must not gate readiness");
    assert!(state.status().ready);

    let inventory = state.inventory().await.unwrap();
    assert_eq!(inventory.assignments, 2);
    assert_eq!(inventory.balances_reported, 0);
    assert_eq!(inventory.balances_missing, 2);
    assert_eq!(inventory.total_balance_qu, 0);
    assert_eq!(inventory.roots_indexed, 0);
    assert_eq!(inventory.batch_count, 0);
    assert!(
        inventory
            .last_errors
            .contains(&"provider_rejected".to_owned()),
        "missing optional feeds are reported: {:?}",
        inventory.last_errors
    );
    assert!(inventory
        .last_errors
        .iter()
        .all(|code| !code.contains("tenant-a") && !code.contains("provider-token")));
}
