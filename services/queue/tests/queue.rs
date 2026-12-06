use std::{
    collections::HashSet,
    env,
    future::Future,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use chrono::{Duration as ChronoDuration, Utc};
use glyph_pool_queue::{
    app,
    model::{Claim, DeliveryStart, EnqueueOutcome, EnqueueRequest, JobState, Queue},
    run_once, HandleOutcome, Handler, QueueError, QueueMode, ReconcileOutcome, Service, Store,
    WorkerConfig,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool,
};
use tower::ServiceExt;
use uuid::Uuid;

const MIGRATIONS: &[&str] = &[
    include_str!("../../../migrations/0001_init.sql"),
    include_str!("../../../migrations/0002_live_index.sql"),
    include_str!("../../../migrations/0003_dry_run.sql"),
    include_str!("../../../migrations/0004_control_plane.sql"),
    include_str!("../../../migrations/0005_accounting.sql"),
    include_str!("../../../migrations/0006_auth.sql"),
    include_str!("../../../migrations/0007_governance.sql"),
    include_str!("../../../migrations/0008_payout.sql"),
    include_str!("../../../migrations/0009_governance_ballots.sql"),
    include_str!("../../../migrations/0010_lease_singleton.sql"),
    include_str!("../../../migrations/0011_root_lease_uniqueness.sql"),
    include_str!("../../../migrations/0012_accounting_metrics.sql"),
    include_str!("../../../migrations/0013_payout_batches.sql"),
    include_str!("../../../migrations/0014_scheduler_ant_colony.sql"),
    include_str!("../../../migrations/0015_pps_shadow.sql"),
    include_str!("../../../migrations/0016_settlement_reports.sql"),
    include_str!("../../../migrations/0017_hot_query_indexes.sql"),
    include_str!("../../../migrations/0018_worker_capabilities.sql"),
    include_str!("../../../migrations/0019_queue.sql"),
];

const SKIP: &str = "skipping: TEST_DATABASE_URL/DATABASE_URL not set";

static SCHEMA_COUNTER: AtomicU64 = AtomicU64::new(0);

fn database_url() -> Option<String> {
    env::var("TEST_DATABASE_URL")
        .or_else(|_| env::var("DATABASE_URL"))
        .ok()
        .map(|url| url.trim().to_owned())
        .filter(|url| !url.is_empty())
}

async fn test_pool() -> Option<PgPool> {
    let url = database_url()?;
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .ok()?;
    let schema = format!(
        "queue_test_{}_{}",
        std::process::id(),
        SCHEMA_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&admin)
        .await
        .ok()?;
    let options = url
        .parse::<PgConnectOptions>()
        .ok()?
        .options([("search_path", schema)]);
    let pool = PgPoolOptions::new()
        .max_connections(64)
        .connect_with(options)
        .await
        .ok()?;
    apply_migrations(&pool).await.ok()?;
    admin.close().await;
    Some(pool)
}

async fn apply_migrations(pool: &PgPool) -> Result<(), sqlx::Error> {
    for migration in MIGRATIONS {
        sqlx::raw_sql(migration).execute(pool).await?;
    }
    Ok(())
}

fn verify_request(subject: &str) -> EnqueueRequest {
    EnqueueRequest {
        queue: Queue::Verify,
        subject_id: subject.to_owned(),
        identity: None,
        tick: None,
        epoch: None,
        priority: None,
        max_attempts: None,
        expires_at: None,
        payload: None,
        max_live: None,
    }
}

fn submit_request(subject: &str, identity: &str, tick: i64) -> EnqueueRequest {
    EnqueueRequest {
        queue: Queue::Submit,
        subject_id: subject.to_owned(),
        identity: Some(identity.to_owned()),
        tick: Some(tick),
        epoch: Some(242),
        priority: None,
        max_attempts: None,
        expires_at: None,
        payload: None,
        max_live: None,
    }
}

async fn enqueue_created(store: &Store, request: EnqueueRequest) -> Uuid {
    match store.enqueue(&request).await.unwrap() {
        EnqueueOutcome::Created(id) => id,
        other => panic!("expected Created, got {other:?}"),
    }
}

async fn claim_limited(
    store: &Store,
    queue: Queue,
    owner: &str,
    lease_secs: f64,
    limit: i64,
) -> Vec<Claim> {
    store
        .claim(
            queue,
            owner,
            Duration::from_secs_f64(lease_secs),
            limit,
            Duration::from_secs(60),
        )
        .await
        .unwrap()
}

async fn claim_one(store: &Store, queue: Queue, owner: &str, lease_secs: f64) -> Claim {
    let mut claims = claim_limited(store, queue, owner, lease_secs, 1).await;
    assert_eq!(claims.len(), 1, "expected one claim, got {}", claims.len());
    claims.remove(0)
}

async fn deliver_and_ack(store: &Store, claim: &Claim, receipt_key: &str) {
    assert_eq!(
        store
            .begin_delivery(claim.job_id, claim.token, None)
            .await
            .unwrap(),
        DeliveryStart::Started
    );
    store
        .resolve_delivery(claim.job_id, claim.token, true, None)
        .await
        .unwrap();
    store
        .ack(claim.job_id, claim.token, Some(receipt_key.to_owned()))
        .await
        .unwrap();
}

async fn http_call(
    app: Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Option<Value>) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("x-internal-token", token);
    }
    let body = body
        .map(|value| Body::from(serde_json::to_vec(&value).unwrap()))
        .unwrap_or_else(Body::empty);
    let response = app.oneshot(request.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).ok();
    (status, body)
}

#[derive(Default)]
struct CountingHandler {
    posts: AtomicUsize,
    reconciles: AtomicUsize,
}

impl Handler for CountingHandler {
    fn handle(&self, _claim: &Claim) -> impl Future<Output = HandleOutcome> + Send {
        self.posts.fetch_add(1, Ordering::SeqCst);
        async {
            HandleOutcome::Done {
                receipt_key: Some("dedup-1".to_owned()),
            }
        }
    }

    fn reconcile(&self, _claim: &Claim) -> impl Future<Output = ReconcileOutcome> + Send {
        self.reconciles.fetch_add(1, Ordering::SeqCst);
        async {
            ReconcileOutcome::Posted {
                receipt_key: Some("dedup-1".to_owned()),
            }
        }
    }
}

fn worker_config(queue: Queue) -> WorkerConfig {
    WorkerConfig {
        queue,
        owner: "worker-1".to_owned(),
        batch: 1,
        lease: Duration::from_secs(5),
        heartbeat: Duration::from_secs(1),
        aging: Duration::from_secs(60),
        idle: Duration::from_millis(10),
    }
}

#[tokio::test]
async fn migrations_apply_and_are_idempotent() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };

    for _ in 0..2 {
        sqlx::raw_sql(include_str!("../../../migrations/0019_queue.sql"))
            .execute(&pool)
            .await
            .unwrap();
    }

    let tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables
          WHERE table_schema = current_schema()
            AND table_name IN ('queue_jobs', 'queue_claims', 'queue_deliveries')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(tables, 3);

    let indexes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_indexes
          WHERE schemaname = current_schema()
            AND indexname = 'queue_jobs_submit_identity_tick_uidx'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(indexes, 1);
}

#[tokio::test]
async fn concurrent_claims_never_double_claim() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);
    for index in 0..64 {
        enqueue_created(&store, verify_request(&format!("job-{index}"))).await;
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let store = store.clone();
        let barrier = Arc::clone(&barrier);
        workers.spawn(async move {
            barrier.wait().await;
            let mut claimed = Vec::new();
            loop {
                let claims = store
                    .claim(
                        Queue::Verify,
                        "worker",
                        Duration::from_secs(30),
                        8,
                        Duration::from_secs(60),
                    )
                    .await
                    .unwrap();
                if claims.is_empty() {
                    break;
                }
                claimed.extend(claims);
                tokio::task::yield_now().await;
            }
            claimed
        });
    }

    let mut ids = HashSet::new();
    let mut tokens = HashSet::new();
    let mut total = 0usize;
    while let Some(result) = workers.join_next().await {
        for claim in result.unwrap() {
            assert!(ids.insert(claim.job_id), "job claimed twice");
            assert!(tokens.insert(claim.token), "token reused");
            total += 1;
        }
    }
    assert_eq!(total, 64);
    assert!(claim_limited(&store, Queue::Verify, "after", 30.0, 8)
        .await
        .is_empty());
}

#[tokio::test]
async fn single_job_single_claim() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);
    enqueue_created(&store, verify_request("only")).await;

    let barrier = Arc::new(tokio::sync::Barrier::new(32));
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..32 {
        let store = store.clone();
        let barrier = Arc::clone(&barrier);
        workers.spawn(async move {
            barrier.wait().await;
            store
                .claim(
                    Queue::Verify,
                    "racer",
                    Duration::from_secs(30),
                    1,
                    Duration::from_secs(60),
                )
                .await
                .unwrap()
        });
    }

    let mut winners = 0usize;
    while let Some(result) = workers.join_next().await {
        winners += result.unwrap().len();
    }
    assert_eq!(winners, 1);
}

#[tokio::test]
async fn stale_fence_cannot_finish() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);
    let id = enqueue_created(&store, verify_request("stale")).await;

    let old = claim_one(&store, Queue::Verify, "first", 0.05).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let fresh = claim_one(&store, Queue::Verify, "second", 5.0).await;
    assert_eq!(fresh.job_id, id);
    assert_eq!(fresh.fence, 2);
    assert_ne!(old.token, fresh.token);

    assert!(matches!(
        store.ack(old.job_id, old.token, None).await,
        Err(QueueError::StaleLease)
    ));
    assert!(matches!(
        store.fail(old.job_id, old.token, "late", true).await,
        Err(QueueError::StaleLease)
    ));
    assert!(matches!(
        store
            .heartbeat(old.job_id, old.token, Duration::from_secs(5))
            .await,
        Err(QueueError::StaleLease)
    ));

    store.ack(fresh.job_id, fresh.token, None).await.unwrap();
}

#[tokio::test]
async fn enqueue_is_idempotent_and_backpressure_bounds_live_rows() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);

    let first = enqueue_created(&store, verify_request("same")).await;
    match store.enqueue(&verify_request("same")).await.unwrap() {
        EnqueueOutcome::Duplicate { id, state } => {
            assert_eq!(id, first);
            assert_eq!(state, JobState::Pending);
        }
        other => panic!("expected duplicate, got {other:?}"),
    }

    let mut capped = verify_request("capped");
    capped.max_live = Some(1);
    assert!(matches!(
        store.enqueue(&capped).await.unwrap(),
        EnqueueOutcome::Backpressure
    ));
    // Duplicate enqueue is idempotent even while the queue is at its cap.
    assert!(matches!(
        store.enqueue(&verify_request("same")).await.unwrap(),
        EnqueueOutcome::Duplicate { .. }
    ));

    let claim = claim_one(&store, Queue::Verify, "worker", 30.0).await;
    store.ack(claim.job_id, claim.token, None).await.unwrap();
    assert!(matches!(
        store.enqueue(&capped).await.unwrap(),
        EnqueueOutcome::Created(_)
    ));
}

#[tokio::test]
async fn heartbeat_extends_live_lease() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);
    enqueue_created(&store, verify_request("heartbeat")).await;
    let claim = claim_one(&store, Queue::Verify, "worker", 0.2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    store
        .heartbeat(claim.job_id, claim.token, Duration::from_secs(5))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    store.ack(claim.job_id, claim.token, None).await.unwrap();
}

#[tokio::test]
async fn submit_requires_posted_delivery() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);
    enqueue_created(&store, submit_request("candidate-1", "identity-1", 10)).await;
    let claim = claim_one(&store, Queue::Submit, "submitter", 30.0).await;

    assert!(matches!(
        store.ack(claim.job_id, claim.token, None).await,
        Err(QueueError::DeliveryNotStarted)
    ));
    assert_eq!(
        store
            .begin_delivery(claim.job_id, claim.token, None)
            .await
            .unwrap(),
        DeliveryStart::Started
    );
    assert!(matches!(
        store.ack(claim.job_id, claim.token, None).await,
        Err(QueueError::UnresolvedDelivery)
    ));
    store
        .resolve_delivery(
            claim.job_id,
            claim.token,
            true,
            Some(json!({"dedup_id": "d-1"})),
        )
        .await
        .unwrap();
    store
        .ack(claim.job_id, claim.token, Some("d-1".to_owned()))
        .await
        .unwrap();
    assert!(matches!(
        store.ack(claim.job_id, claim.token, None).await,
        Err(QueueError::StaleLease)
    ));

    let receipts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM queue_jobs WHERE queue = 'receipt' AND subject_id = 'd-1'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(receipts, 1);

    let receipt = claim_one(&store, Queue::Receipt, "receipt-worker", 30.0).await;
    assert_eq!(receipt.subject_id, "d-1");
    assert_eq!(receipt.identity.as_deref(), Some("identity-1"));
    store
        .ack(receipt.job_id, receipt.token, None)
        .await
        .unwrap();
}

#[tokio::test]
async fn crash_after_begin_does_not_double_post() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);
    enqueue_created(&store, submit_request("candidate-crash", "identity-c", 20)).await;

    let first = claim_one(&store, Queue::Submit, "first", 0.05).await;
    assert_eq!(
        store
            .begin_delivery(first.job_id, first.token, None)
            .await
            .unwrap(),
        DeliveryStart::Started
    );
    tokio::time::sleep(Duration::from_millis(150)).await;

    let handler = CountingHandler::default();
    let report = run_once(&store, &handler, &worker_config(Queue::Submit))
        .await
        .unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.acked, 1);
    assert_eq!(report.reconciled, 1);
    assert_eq!(handler.posts.load(Ordering::SeqCst), 0);
    assert_eq!(handler.reconciles.load(Ordering::SeqCst), 1);

    let receipts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM queue_jobs WHERE queue = 'receipt' AND subject_id = 'dedup-1'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(receipts, 1);
}

#[tokio::test]
async fn identity_tick_order_is_strict() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);
    let tick_two = enqueue_created(&store, submit_request("candidate-2", "identity-a", 2)).await;
    let tick_one = enqueue_created(&store, submit_request("candidate-1", "identity-a", 1)).await;

    let claims = claim_limited(&store, Queue::Submit, "submitter", 30.0, 10).await;
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].job_id, tick_one);
    assert_eq!(claims[0].tick, Some(1));
    assert!(claim_limited(&store, Queue::Submit, "submitter", 30.0, 10)
        .await
        .is_empty());

    deliver_and_ack(&store, &claims[0], "dedup-1").await;

    let second = claim_limited(&store, Queue::Submit, "submitter", 30.0, 10).await;
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].job_id, tick_two);

    match store
        .enqueue(&submit_request("candidate-1b", "identity-a", 1))
        .await
        .unwrap()
    {
        EnqueueOutcome::Duplicate { id, state } => {
            assert_eq!(id, tick_one);
            assert_eq!(state, JobState::Done);
        }
        other => panic!("expected duplicate, got {other:?}"),
    }
}

#[tokio::test]
async fn bounded_retries_become_dead() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);
    let mut request = verify_request("retry");
    request.max_attempts = Some(2);
    enqueue_created(&store, request).await;

    let first = claim_one(&store, Queue::Verify, "worker", 30.0).await;
    assert_eq!(first.attempts, 1);
    assert_eq!(
        store
            .fail(first.job_id, first.token, "transient", true)
            .await
            .unwrap(),
        JobState::Pending
    );
    tokio::time::sleep(Duration::from_millis(400)).await;

    let second = claim_one(&store, Queue::Verify, "worker", 30.0).await;
    assert_eq!(second.attempts, 2);
    assert_eq!(
        store
            .fail(second.job_id, second.token, "again", true)
            .await
            .unwrap(),
        JobState::Dead
    );
    assert!(claim_limited(&store, Queue::Verify, "worker", 30.0, 1)
        .await
        .is_empty());

    let mut fatal = verify_request("fatal");
    fatal.max_attempts = Some(8);
    enqueue_created(&store, fatal).await;
    let claim = claim_one(&store, Queue::Verify, "worker", 30.0).await;
    assert_eq!(
        store
            .fail(claim.job_id, claim.token, "permanent", false)
            .await
            .unwrap(),
        JobState::Dead
    );
}

#[tokio::test]
async fn aging_beats_newer_priority() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);
    enqueue_created(&store, verify_request("old-low")).await;
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let mut newer = verify_request("new-high");
    newer.priority = Some(1);
    enqueue_created(&store, newer).await;

    let mut claims = store
        .claim(
            Queue::Verify,
            "worker",
            Duration::from_secs(30),
            1,
            Duration::from_secs_f64(0.5),
        )
        .await
        .unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims.remove(0).subject_id, "old-low");
}

#[tokio::test]
async fn queue_survives_pool_recreation() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool.clone());
    enqueue_created(&store, verify_request("durable")).await;
    let schema: String = sqlx::query_scalar("SELECT current_schema()")
        .fetch_one(&pool)
        .await
        .unwrap();
    drop(store);
    pool.close().await;

    let url = database_url().unwrap();
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap()
        .options([("search_path", schema)]);
    let reopened = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .unwrap();
    let store = Store::new(reopened);
    let claim = claim_one(&store, Queue::Verify, "worker", 30.0).await;
    assert_eq!(claim.subject_id, "durable");
    assert_eq!(claim.attempts, 1);
}

#[tokio::test]
async fn stats_report_depth_and_age() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let store = Store::new(pool);
    for index in 0..3 {
        enqueue_created(&store, verify_request(&format!("stat-{index}"))).await;
    }
    let first = claim_limited(&store, Queue::Verify, "worker", 0.05, 2).await;
    assert_eq!(first.len(), 2);
    tokio::time::sleep(Duration::from_millis(150)).await;

    let mut expiring = verify_request("expired");
    expiring.expires_at = Some(Utc::now() - ChronoDuration::seconds(1));
    enqueue_created(&store, expiring).await;

    let second = claim_limited(&store, Queue::Verify, "worker", 5.0, 2).await;
    assert_eq!(second.len(), 2);
    assert!(second.iter().all(|claim| claim.attempts == 2));
    assert!(second.iter().all(|claim| claim.fence == 2));

    let stats = store.stats().await.unwrap();
    let verify = stats.iter().find(|row| row.queue == Queue::Verify).unwrap();
    assert_eq!(verify.leased, 2);
    assert_eq!(verify.expired, 1);
    assert_eq!(verify.retries, 2);
    assert_eq!(verify.reclaims, 2);
    assert_eq!(verify.claims.expired, 2);
    assert!(verify.oldest_pending_age_secs > 0.0);
    assert!(verify.oldest_leased_age_secs > 0.0);
}

#[tokio::test]
async fn http_claim_ack_round_trip() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };
    let service = Arc::new(Service::new(
        Some(pool),
        QueueMode::Enabled,
        Some("secret".to_owned()),
    ));
    let router = app(service);

    let (status, body) = http_call(
        router.clone(),
        "POST",
        "/v1/queue/enqueue",
        Some("secret"),
        Some(json!({"queue": "verify", "subject_id": "http-job"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    let job_id = body.unwrap()["id"].as_str().unwrap().to_owned();

    let (status, body) = http_call(
        router.clone(),
        "POST",
        "/v1/queue/claim",
        Some("secret"),
        Some(json!({
            "queue": "verify",
            "owner": "worker",
            "lease_secs": 30,
            "limit": 1,
            "aging_secs": 60
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let claim = &body.unwrap()["claims"][0];
    let token = claim["token"].as_str().unwrap().to_owned();
    let job = claim["job_id"].as_str().unwrap().to_owned();
    assert_eq!(job, job_id);

    let ack_body = json!({"job_id": job_id, "token": token});
    let (status, _) = http_call(
        router.clone(),
        "POST",
        "/v1/queue/ack",
        Some("secret"),
        Some(ack_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = http_call(
        router.clone(),
        "POST",
        "/v1/queue/ack",
        Some("secret"),
        Some(ack_body),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body.unwrap()["error"], "stale_lease");

    let (status, _) = http_call(
        router.clone(),
        "POST",
        "/v1/queue/claim",
        None,
        Some(json!({"queue": "verify", "owner": "worker"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = http_call(router, "GET", "/v1/queue/stats", Some("wrong"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn modes_gate_enqueue_and_claim() {
    let Some(pool) = test_pool().await else {
        eprintln!("{SKIP}");
        return;
    };

    let disabled = app(Arc::new(Service::new(
        Some(pool.clone()),
        QueueMode::Disabled,
        None,
    )));
    let (status, body) = http_call(
        disabled.clone(),
        "POST",
        "/v1/queue/enqueue",
        None,
        Some(json!({"queue": "verify", "subject_id": "disabled"})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body.unwrap()["error"], "queue_disabled");
    let (status, _) = http_call(
        disabled,
        "POST",
        "/v1/queue/claim",
        None,
        Some(json!({"queue": "verify", "owner": "worker"})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let shadow = app(Arc::new(Service::new(Some(pool), QueueMode::Shadow, None)));
    let (status, _) = http_call(
        shadow.clone(),
        "POST",
        "/v1/queue/enqueue",
        None,
        Some(json!({"queue": "verify", "subject_id": "shadow"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = http_call(
        shadow,
        "POST",
        "/v1/queue/claim",
        None,
        Some(json!({"queue": "verify", "owner": "worker"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.unwrap()["claims"].as_array().unwrap().len(), 0);
}
