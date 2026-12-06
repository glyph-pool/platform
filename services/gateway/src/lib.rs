// Deployment marker: binary protobuf /v1/stream transport.
// Deployment marker: parent-score lease field and verified ANN hand-off.
//! Gateway service for the Glyph Pool control plane.
//!
//! With a database the gateway is the canonical control plane: worker tokens
//! are stored as SHA-256 hashes, leases live in `leases`, and candidates in
//! `candidates`. The in-memory demo path remains only for tests and for a
//! gateway started without `DATABASE_URL`.

use std::{
    collections::{HashMap, HashSet},
    env,
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::Duration,
};

use axum::{
    extract::{
        ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade},
        Path, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use glyph_pool_common::{Counter, Metrics};
use glyph_pool_protocol::{
    proto::{self, envelope::Body as ProtoBody, ErrorCode},
    CandidateStatus, CandidateSubmitRequest, CandidateSubmitResponse, ErrorResponse, Fees, Lease,
    LeaseGrantRequest, LeasePullRequest, LeasePullResponse, PoolSummary, Seats,
    WorkerRegisterRequest, WorkerRegisterResponse,
};
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tower_http::cors::CorsLayer;
use uuid::Uuid;

/// Epoch reported by the scaffold gateway.
pub const DEFAULT_EPOCH: u64 = 228;
/// Seats the pool aims to fill.
pub const SEATS_TARGET: u64 = 225;
/// Pool fee percentage.
pub const POOL_FEE_PERCENT: f64 = 1.2;
/// Provider fee percentage.
pub const PROVIDER_FEE_PERCENT: f64 = 6.0;
/// How long an indexed snapshot stays eligible for `mode: "live"`.
pub const DEFAULT_STALENESS_SECS: u64 = 180;

const LEASE_NONCE_COUNT: u64 = 1_000;
const LEASE_TTL_TICKS: u64 = 120;
const NONCE_STRIDE: u64 = 1_000_000;
const MAX_NAME_CHARS: usize = 128;
/// Bound on the descriptive `engine`/`variant` registration labels.
const MAX_CAPABILITY_LABEL_CHARS: usize = 64;
/// A worker cannot report more CPU mining threads or GPUs than this.
const MAX_CPU_THREADS: u32 = 1024;
const MAX_WORKER_GPUS: u32 = 64;
/// A verifier replay is bounded at 60 s and runs in its own task, so a client
/// disconnect no longer abandons it. A candidate still pending after three
/// minutes was abandoned by a crashed gateway or a lost database round trip.
const PENDING_REAP_AFTER_SECS: u64 = 180;
const PENDING_REAP_INTERVAL_SECS: u64 = 60;
/// How long a submit waits for a verifier slot before it is answered with a
/// retryable 503. Replays take 10-25 s, so a longer wait would only queue the
/// request behind work that cannot finish in time.
const DEFAULT_VERIFIER_QUEUE_WAIT_MS: u64 = 1_000;
/// Default in-flight frames per WebSocket session. The binary transport
/// carries correlation ids, so a miner may pipeline this many submits.
const DEFAULT_WS_INFLIGHT: usize = 8;
/// Default Postgres pool share for the gateway. Candidates use four short
/// queries each; the pool is sized for a burst of submits plus the summary
/// queries, not for the verifier's 10-25 s replay.
pub const DEFAULT_DB_MAX_CONNECTIONS: u32 = 16;
/// A brief database stall must not fail a submit. Bursts measured well inside
/// the old 2 s bound, so this is headroom; 5 s still surfaces a real outage.
pub const DEFAULT_DB_ACQUIRE_TIMEOUT_MS: u64 = 5_000;

/// Default in-flight verifier replays admitted per gateway process. The
/// verifier replays one candidate per core on the launch host; matching that
/// keeps its internal queue from growing without leaving cores idle.
fn default_verifier_slots() -> usize {
    std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
        .max(1)
}

fn env_u64(name: &str) -> Option<u64> {
    env::var(name)
        .ok()
        .and_then(|value| value.trim().parse().ok())
}

/// Cloneable in-memory gateway state.
#[derive(Clone)]
pub struct GatewayState {
    inner: Arc<RwLock<Inner>>,
    database: Option<DatabaseView>,
    scheduler: Option<SchedulerView>,
    verifier: Option<VerifierView>,
    http: reqwest::Client,
    /// Test/rig override for the local HTTP contract. Production reads
    /// `GATEWAY_LOOPBACK_URL` at request time.
    loopback_url: Option<String>,
    demo_leases: bool,
    gates: KeyedGate,
    /// Bounds concurrent verifier replays. The verifier's own semaphore is the
    /// hard capacity; this keeps its queue short and lets the gateway answer
    /// overload with a retryable 503 instead of a 60 s timeout.
    verifier_slots: Arc<Semaphore>,
    verifier_queue_wait: Duration,
    /// In-flight frames admitted per WebSocket session.
    ws_inflight: usize,
    workers_registered: Counter,
    leases_pulled: Counter,
    candidates_accepted: Counter,
    candidates_rejected: Counter,
    verifier_calls: Counter,
    verifier_busy: Counter,
}

#[derive(Clone)]
struct SchedulerView {
    url: String,
    token: String,
}

#[derive(Clone)]
struct VerifierView {
    url: String,
}

/// Process-local single-flight gates. The gateway runs one replica and every
/// WebSocket frame is forwarded to the local HTTP contract, so HTTP and WS
/// requests share these gates. A gate with one permit serializes work for a
/// key; duplicate candidate POSTs wait for the in-flight verification and then
/// return its stored verdict, and pulls serialize per worker so a retried pull
/// cannot grant a second identity.
#[derive(Clone, Default)]
struct KeyedGate {
    inner: Arc<std::sync::Mutex<HashMap<String, Arc<Semaphore>>>>,
}

struct GateGuard {
    gate: KeyedGate,
    key: String,
    semaphore: Arc<Semaphore>,
    permit: Option<OwnedSemaphorePermit>,
}

impl KeyedGate {
    async fn acquire(&self, key: String) -> GateGuard {
        let semaphore = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            inner
                .entry(key.clone())
                .or_insert_with(|| Arc::new(Semaphore::new(1)))
                .clone()
        };
        let permit = Arc::clone(&semaphore)
            .acquire_owned()
            .await
            .expect("keyed gate semaphore is never closed");
        GateGuard {
            gate: self.clone(),
            key,
            semaphore,
            permit: Some(permit),
        }
    }
}

impl Drop for GateGuard {
    fn drop(&mut self) {
        drop(self.permit.take());
        let mut inner = self
            .gate
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The map and this guard are the only owners once nobody waits. A
        // waiting request keeps the entry alive and cleans it up itself.
        if Arc::strong_count(&self.semaphore) == 2 {
            inner.remove(&self.key);
        }
    }
}

struct Inner {
    epoch: u64,
    tick: u64,
    next_worker: u64,
    next_lease: u64,
    next_candidate: u64,
    candidates_verified: u64,
    workers: HashSet<String>,
    tokens: HashMap<String, String>,
    leases: HashMap<String, LeaseRecord>,
}

#[derive(Clone)]
struct LeaseRecord {
    worker_id: String,
    lease: Lease,
}

/// A worker authenticated from a bearer token. `worker_key` is the SHA-256
/// token hash in DB mode and binds a lease to the credential that pulled it.
struct AuthenticatedWorker {
    worker_id: String,
    worker_key: String,
    /// Canonical `workers.id`; present only in database mode.
    worker_uuid: Option<Uuid>,
}

/// A canonical lease loaded from Postgres, with the epoch tick used to judge
/// its expiry so a candidate request needs one lease read and no extra query.
struct DbLease {
    /// `leases.id` (uuid) used by candidate foreign keys.
    id: Uuid,
    /// `leases.worker_id` (uuid).
    worker_id: Uuid,
    /// `leases.status`: `issued`, `active`, `submitted`, `accepted`,
    /// `released` or `expired`.
    status: String,
    /// `epoch_contexts.tick` for the lease epoch; `None` when the context is
    /// missing and the lease cannot be judged.
    tick: Option<u64>,
    lease: Lease,
}

#[derive(Clone)]
struct DatabaseView {
    pool: PgPool,
    staleness: Duration,
}

struct LiveSnapshot {
    epoch: u64,
    tick: u64,
    qualified: Option<u64>,
    workers_online: u64,
    leases_active: u64,
    candidates_verified: u64,
    last_success_at: chrono::DateTime<Utc>,
    age_secs: i64,
    stale: bool,
}

impl GatewayState {
    /// Create empty state and register its counters on `metrics`.
    pub fn new(metrics: Metrics) -> Self {
        Self {
            database: None,
            scheduler: None,
            verifier: None,
            // A stalled verifier or scheduler must fail a call quickly rather
            // than hold a slot while a TCP connect trickles.
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(2))
                .pool_max_idle_per_host(32)
                .build()
                .expect("reqwest client configuration is valid"),
            loopback_url: None,
            demo_leases: true,
            gates: KeyedGate::default(),
            verifier_slots: Arc::new(Semaphore::new(default_verifier_slots())),
            verifier_queue_wait: Duration::from_millis(DEFAULT_VERIFIER_QUEUE_WAIT_MS),
            ws_inflight: DEFAULT_WS_INFLIGHT,
            inner: Arc::new(RwLock::new(Inner {
                epoch: DEFAULT_EPOCH,
                tick: 0,
                next_worker: 0,
                next_lease: 0,
                next_candidate: 0,
                candidates_verified: 0,
                workers: HashSet::new(),
                tokens: HashMap::new(),
                leases: HashMap::new(),
            })),
            workers_registered: metrics.counter("workers_registered"),
            leases_pulled: metrics.counter("leases_pulled"),
            candidates_accepted: metrics.counter("candidates_accepted"),
            candidates_rejected: metrics.counter("candidates_rejected"),
            verifier_calls: metrics.counter("verifier_calls"),
            verifier_busy: metrics.counter("verifier_busy"),
        }
    }

    /// Enable or disable the in-memory demo lease path. Production defaults to
    /// disabled until the DB-backed scheduler exists; tests opt in explicitly.
    pub fn with_demo_leases(mut self, enabled: bool) -> Self {
        self.demo_leases = enabled;
        self
    }

    /// Attach the live index. Without a database (or when a query fails) the
    /// summary falls back to demo mode.
    pub fn with_database(mut self, pool: PgPool, staleness: Duration) -> Self {
        self.database = Some(DatabaseView { pool, staleness });
        self
    }

    /// Route lease pulls to the internal scheduler instead of the demo path.
    pub fn with_scheduler(mut self, url: impl Into<String>, token: impl Into<String>) -> Self {
        self.scheduler = Some(SchedulerView {
            url: url.into(),
            token: token.into(),
        });
        self
    }

    /// Point the WebSocket forwarder at a specific HTTP contract instance.
    /// Production leaves this unset and reads `GATEWAY_LOOPBACK_URL`.
    pub fn with_loopback_url(mut self, url: impl Into<String>) -> Self {
        self.loopback_url = Some(url.into());
        self
    }

    /// Route scheduler-issued candidates to the verifier service.
    pub fn with_verifier(mut self, url: impl Into<String>) -> Self {
        self.verifier = Some(VerifierView { url: url.into() });
        self
    }

    /// Bound concurrent verifier replays. A submit that cannot get a slot
    /// within `queue_wait` is answered with a retryable 503.
    pub fn with_verifier_limits(mut self, slots: usize, queue_wait: Duration) -> Self {
        self.verifier_slots = Arc::new(Semaphore::new(slots.max(1)));
        self.verifier_queue_wait = queue_wait;
        self
    }

    /// Bound in-flight frames per WebSocket session.
    pub fn with_ws_inflight(mut self, limit: usize) -> Self {
        self.ws_inflight = limit.max(1);
        self
    }

    /// Read the latest fresh indexed epoch, or `None` when the index is
    /// unavailable, empty or stale.
    async fn live_snapshot(&self) -> Option<LiveSnapshot> {
        let database = self.database.as_ref()?;
        let row = sqlx::query(
            "SELECT c.epoch, c.tick, s.last_success_at,
                    COALESCE(p.qualified_indexed, false) AS qualified_indexed,
                    (p.epoch = c.epoch) AS assignments_match,
                    (SELECT count(*) FROM pool_assignments a
                      WHERE a.epoch = c.epoch AND a.qualified) AS qualified,
                    (SELECT count(*) FROM workers w
                      WHERE w.status = 'active') AS workers_online,
                    (SELECT count(*) FROM leases l
                      WHERE l.epoch = c.epoch AND l.expires_at_tick > c.tick) AS leases_active,
                    (SELECT count(*) FROM candidates cand
                      JOIN leases l ON l.id = cand.lease_id
                      WHERE l.epoch = c.epoch AND cand.status = 'accepted') AS candidates_verified
               FROM epoch_contexts c
               CROSS JOIN indexer_state s
               LEFT JOIN pool_snapshots p ON p.epoch = c.epoch
              WHERE s.epoch = c.epoch
                AND s.last_success_at IS NOT NULL
                AND c.tick > 0
                AND COALESCE(c.initial_tick, 0) > 0
                AND c.threshold > 0
                AND c.advance_threshold > 0
                AND c.population_threshold > 0
              ORDER BY c.epoch DESC
              LIMIT 1",
        )
        .fetch_optional(&database.pool)
        .await;
        let row = match row {
            Ok(row) => row?,
            Err(error) => {
                tracing::warn!(%error, "live index unavailable");
                return None;
            }
        };
        let epoch: i64 = row.try_get("epoch").ok()?;
        let tick: i64 = row.try_get("tick").ok()?;
        let last_success_at: chrono::DateTime<Utc> = row.try_get("last_success_at").ok()?;
        let qualified_indexed: bool = row.try_get("qualified_indexed").unwrap_or(false);
        let assignments_match: Option<bool> = row.try_get("assignments_match").ok().flatten();
        let qualified: i64 = row.try_get("qualified").unwrap_or(0);
        let workers_online: i64 = row.try_get("workers_online").unwrap_or(0);
        let leases_active: i64 = row.try_get("leases_active").unwrap_or(0);
        let candidates_verified: i64 = row.try_get("candidates_verified").unwrap_or(0);
        let age = Utc::now() - last_success_at;
        let age_secs = age.num_seconds().max(0);
        // Seats are only known when the provider indexed this epoch's seat
        // list and the assignment snapshot belongs to the same epoch.
        let assignments_match = assignments_match.unwrap_or(false);
        let seats_known = qualified_indexed && assignments_match;
        // A context/assignment epoch mismatch is not a live summary, even if
        // the poll itself is fresh. The last-good epoch is served as stale.
        let stale = !assignments_match || age_secs > database.staleness.as_secs() as i64;
        Some(LiveSnapshot {
            epoch: epoch.max(0) as u64,
            tick: tick.max(0) as u64,
            qualified: seats_known.then_some(qualified.max(0) as u64),
            workers_online: workers_online.max(0) as u64,
            leases_active: leases_active.max(0) as u64,
            candidates_verified: candidates_verified.max(0) as u64,
            last_success_at,
            age_secs,
            stale,
        })
    }

    pub(crate) fn read(&self) -> RwLockReadGuard<'_, Inner> {
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Build the gateway router. Standard health routes are added by
/// [`glyph_pool_common::serve_with_metrics`].
pub fn router(state: GatewayState) -> Router {
    Router::new()
        .route("/v1/workers/register", post(register_worker))
        .route("/v1/leases:pull", post(pull_lease))
        .route("/v1/leases/{lease_id}/release", post(release_lease))
        .route("/v1/candidates", post(submit_candidate))
        .route("/ws/miner", get(ws_miner))
        .route("/v1/stream", get(ws_stream))
        .route("/v1/pool/summary", get(pool_summary))
        .route("/v1/governance/proposals", get(governance_proposals))
        .with_state(state)
        .layer(CorsLayer::permissive())
}

/// Miner-facing WebSocket. The session authenticates with the same bearer
/// token as HTTP and forwards each frame to the local HTTP contract, so the
/// lease/verifier/accounting semantics stay single-sourced. HTTP remains the
/// fallback for networks that block WebSocket upgrades.
async fn ws_miner(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let token = match headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer_token)
    {
        Some(token) => token.to_owned(),
        None => return api_error(StatusCode::UNAUTHORIZED, "missing_bearer_token"),
    };
    let worker = match authenticate(&state, &headers).await {
        Ok(worker) => worker,
        Err(response) => return response,
    };
    ws.on_upgrade(move |socket| ws_session(state, socket, token, worker.worker_id))
}

/// Miner-facing binary WebSocket on `/v1/stream`. Auth happens at upgrade and
/// every frame is forwarded to the same loopback HTTP contract as `/ws/miner`,
/// so lease/verifier/accounting behavior stays single-sourced.
async fn ws_stream(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let token = match headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer_token)
    {
        Some(token) => token.to_owned(),
        None => return api_error(StatusCode::UNAUTHORIZED, "missing_bearer_token"),
    };
    let worker = match authenticate(&state, &headers).await {
        Ok(worker) => worker,
        Err(response) => return response,
    };
    ws.protocols([proto::SUBPROTOCOL])
        .on_upgrade(move |socket| ws_binary_session(state, socket, token, worker.worker_id))
}

/// Outbound frames queued per session. Replies are small, so a slow client
/// blocks producers instead of growing the queue without bound.
const WS_OUTBOUND_QUEUE: usize = 64;

/// Binary miner session. Frames with correlation ids may be pipelined: each
/// submit or lease pull is handled by its own task and answers through one
/// writer, so a 10-25 s replay cannot stall heartbeats, pulls or the next
/// submit. In-flight work is bounded per session; excess frames are answered
/// with a retryable `rate_limited` error instead of being queued forever.
async fn ws_binary_session(
    state: GatewayState,
    socket: WebSocket,
    token: String,
    worker_id: String,
) {
    let (mut sink, mut stream) = socket.split();
    let (outbound, mut replies) = mpsc::channel::<Message>(WS_OUTBOUND_QUEUE);
    let mut writer = tokio::spawn(async move {
        while let Some(message) = replies.recv().await {
            let closing = matches!(message, Message::Close(_));
            if sink.send(message).await.is_err() || closing {
                break;
            }
        }
        let _ = sink.close().await;
    });

    let inflight = Arc::new(Semaphore::new(state.ws_inflight.max(1)));
    let mut seq = 0u64;
    let welcome = proto::Envelope::new(
        seq,
        ProtoBody::Welcome(proto::Welcome {
            proto: proto::PROTO_VERSION,
            min_supported: proto::MIN_SUPPORTED_PROTO,
        }),
    );
    if !send_proto(&outbound, welcome).await {
        writer.abort();
        return;
    }

    let mut fatal = false;
    loop {
        let Some(Ok(message)) = stream.next().await else {
            break;
        };
        match message {
            Message::Binary(bytes) => {
                if bytes.len() > proto::MAX_FRAME_BYTES {
                    fail_proto_session(
                        &outbound,
                        seq,
                        "",
                        ErrorCode::InvalidFrame,
                        "frame_too_large",
                    )
                    .await;
                    fatal = true;
                    break;
                }
                let envelope = match proto::Envelope::decode_frame(&bytes) {
                    Ok(envelope) => envelope,
                    Err(_) => {
                        fail_proto_session(
                            &outbound,
                            seq,
                            "",
                            ErrorCode::InvalidFrame,
                            "malformed_frame",
                        )
                        .await;
                        fatal = true;
                        break;
                    }
                };
                let correlation = envelope.correlation_id.clone();
                if let Err(proto::CodecError::UnsupportedProtocol(proto)) =
                    envelope.validate_proto()
                {
                    fail_proto_session(
                        &outbound,
                        seq,
                        &correlation,
                        ErrorCode::UnsupportedProtocol,
                        &format!("unsupported protocol {proto}"),
                    )
                    .await;
                    fatal = true;
                    break;
                }
                let Some(body) = envelope.body else {
                    fail_proto_session(
                        &outbound,
                        seq,
                        &correlation,
                        ErrorCode::InvalidFrame,
                        "missing_body",
                    )
                    .await;
                    fatal = true;
                    break;
                };

                let body = match body {
                    ProtoBody::Ping(ping) => {
                        seq = seq.wrapping_add(1);
                        let mut reply = proto::Envelope::new(
                            seq,
                            ProtoBody::Pong(proto::Pong {
                                ts_tick: ping.ts_tick,
                            }),
                        );
                        reply.correlation_id = correlation;
                        let _ = send_proto(&outbound, reply).await;
                        continue;
                    }
                    ProtoBody::Pong(_) => continue,
                    other => other,
                };
                if !matches!(body, ProtoBody::LeaseRequest(_) | ProtoBody::Submit(_)) {
                    fail_proto_session(
                        &outbound,
                        seq,
                        &correlation,
                        ErrorCode::InvalidFrame,
                        "unexpected_body",
                    )
                    .await;
                    fatal = true;
                    break;
                }
                let permit = match Arc::clone(&inflight).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        // Backpressure without stalling the read loop: the
                        // session stays responsive and the client retries.
                        let _ = send_ws_error(
                            &outbound,
                            seq,
                            &correlation,
                            ErrorCode::RateLimited,
                            "too_many_inflight",
                            250,
                            false,
                        )
                        .await;
                        continue;
                    }
                };
                let task_state = state.clone();
                let task_token = token.clone();
                let task_worker = worker_id.clone();
                let task_outbound = outbound.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = run_ws_body(
                        &task_state,
                        &task_token,
                        &task_worker,
                        &task_outbound,
                        seq,
                        correlation,
                        body,
                    )
                    .await;
                });
            }
            Message::Text(_) => {
                fail_proto_session(&outbound, seq, "", ErrorCode::InvalidFrame, "text_frame").await;
                fatal = true;
                break;
            }
            Message::Ping(bytes) => {
                if outbound.send(Message::Pong(bytes)).await.is_err() {
                    break;
                }
            }
            Message::Pong(_) => {}
            Message::Close(_) => break,
        }
    }
    drop(outbound);
    if fatal {
        // Let the writer flush the protocol error and close frame.
        if tokio::time::timeout(Duration::from_secs(1), &mut writer)
            .await
            .is_err()
        {
            writer.abort();
            let _ = writer.await;
        }
    } else {
        writer.abort();
        let _ = writer.await;
    }
}

/// Forward one leased or submitted frame to the loopback HTTP contract and
/// answer through the session writer. Returns whether the session may continue.
async fn run_ws_body(
    state: &GatewayState,
    token: &str,
    worker_id: &str,
    outbound: &mpsc::Sender<Message>,
    mut seq: u64,
    correlation: String,
    body: ProtoBody,
) -> bool {
    match body {
        ProtoBody::LeaseRequest(request) => {
            seq = seq.wrapping_add(1);
            let body = serde_json::json!({
                "worker_id": worker_id,
                "max_leases": request.want.max(1),
            });
            let payload = match serde_json::to_vec(&body) {
                Ok(payload) => payload,
                Err(_) => {
                    let _ = send_ws_error(
                        outbound,
                        seq,
                        &correlation,
                        ErrorCode::Internal,
                        "internal",
                        0,
                        false,
                    )
                    .await;
                    return true;
                }
            };
            match ws_forward_bytes(state, token, "/v1/leases:pull", payload).await {
                Ok(None) => {
                    let mut reply = proto::Envelope::new(
                        seq,
                        ProtoBody::NoLease(proto::NoLease { retry_after_ms: 0 }),
                    );
                    reply.correlation_id = correlation;
                    let _ = send_proto(outbound, reply).await;
                }
                Ok(Some(bytes)) => {
                    let Some(lease_json) = extract_lease_json(&bytes) else {
                        let _ = send_ws_error(
                            outbound,
                            seq,
                            &correlation,
                            ErrorCode::Internal,
                            "backend_malformed",
                            0,
                            false,
                        )
                        .await;
                        return true;
                    };
                    let mut reply = proto::Envelope::new(
                        seq,
                        ProtoBody::LeaseGrant(proto::LeaseGrant { lease_json }),
                    );
                    reply.correlation_id = correlation;
                    let _ = send_proto(outbound, reply).await;
                }
                Err(code) => {
                    let mapped = proto_error_code(&code);
                    let _ =
                        send_ws_error(outbound, seq, &correlation, mapped, &code, 0, false).await;
                }
            }
            true
        }
        ProtoBody::Submit(submit) => {
            seq = seq.wrapping_add(1);
            if serde_json::from_slice::<serde_json::Value>(&submit.candidate_json).is_err() {
                fail_proto_session(
                    outbound,
                    seq,
                    &correlation,
                    ErrorCode::InvalidFrame,
                    "candidate_json_invalid",
                )
                .await;
                return false;
            }
            match ws_forward_bytes(state, token, "/v1/candidates", submit.candidate_json).await {
                Ok(Some(verdict_json)) => {
                    let mut reply = proto::Envelope::new(
                        seq,
                        ProtoBody::Verdict(proto::Verdict { verdict_json }),
                    );
                    reply.correlation_id = correlation;
                    let _ = send_proto(outbound, reply).await;
                }
                Ok(None) => {
                    let _ = send_ws_error(
                        outbound,
                        seq,
                        &correlation,
                        ErrorCode::Internal,
                        "backend_no_verdict",
                        0,
                        false,
                    )
                    .await;
                }
                Err(code) => {
                    let mapped = proto_error_code(&code);
                    let _ =
                        send_ws_error(outbound, seq, &correlation, mapped, &code, 0, false).await;
                }
            }
            true
        }
        _ => false,
    }
}

async fn send_proto(outbound: &mpsc::Sender<Message>, envelope: proto::Envelope) -> bool {
    let Ok(bytes) = envelope.encode_frame() else {
        return false;
    };
    outbound.send(Message::Binary(bytes.into())).await.is_ok()
}

async fn send_ws_error(
    outbound: &mpsc::Sender<Message>,
    seq: u64,
    correlation: &str,
    code: ErrorCode,
    message: &str,
    retry_after_ms: u32,
    fatal: bool,
) -> bool {
    let mut envelope = proto::Envelope::new(
        seq,
        ProtoBody::Error(proto::Error {
            code: code as i32,
            message: message.to_owned(),
            retry_after_ms,
            fatal,
            correlation_id: correlation.to_owned(),
        }),
    );
    envelope.correlation_id = correlation.to_owned();
    send_proto(outbound, envelope).await
}

/// Send a fatal protocol error followed by a protocol-close frame.
async fn fail_proto_session(
    outbound: &mpsc::Sender<Message>,
    seq: u64,
    correlation: &str,
    code: ErrorCode,
    message: &str,
) {
    let _ = send_ws_error(outbound, seq, correlation, code, message, 0, true).await;
    let _ = outbound
        .send(Message::Close(Some(CloseFrame {
            code: close_code::PROTOCOL,
            reason: code.as_str().into(),
        })))
        .await;
}

fn proto_error_code(code: &str) -> ErrorCode {
    match code {
        "invalid_token" | "missing_bearer_token" => ErrorCode::AuthFailed,
        "rate_limited" | "verifier_busy" => ErrorCode::RateLimited,
        "lease_unknown" => ErrorCode::LeaseUnknown,
        "lease_expired" => ErrorCode::LeaseExpired,
        "backend_unavailable"
        | "scheduler_unavailable"
        | "database_unavailable"
        | "leases_not_configured"
        | "verifier_unavailable" => ErrorCode::UpstreamUnavailable,
        _ => ErrorCode::Internal,
    }
}

/// Pull the `lease` value out of a `LeasePullResponse` without re-serializing
/// it. `RawValue` keeps the exact document the HTTP contract produced.
fn extract_lease_json(bytes: &[u8]) -> Option<Vec<u8>> {
    #[derive(serde::Deserialize)]
    struct LeasePull {
        lease: Box<serde_json::value::RawValue>,
    }

    let pull: LeasePull = serde_json::from_slice(bytes).ok()?;
    let lease = pull.lease.get();
    (lease != "null").then(|| lease.as_bytes().to_vec())
}

async fn ws_session(state: GatewayState, mut socket: WebSocket, token: String, worker_id: String) {
    let welcome = serde_json::json!({
        "type": "welcome",
        "proto": 1,
        "worker_id": worker_id,
    });
    if socket
        .send(Message::Text(welcome.to_string().into()))
        .await
        .is_err()
    {
        return;
    }

    loop {
        let Some(Ok(message)) = socket.recv().await else {
            break;
        };
        let text = match message {
            Message::Text(text) => text.to_string(),
            Message::Binary(bytes) => match String::from_utf8(bytes.to_vec()) {
                Ok(text) => text,
                Err(_) => {
                    let _ = send_ws_json(
                        &mut socket,
                        serde_json::json!({"type": "error", "error": "frame_not_utf8"}),
                    )
                    .await;
                    continue;
                }
            },
            Message::Ping(bytes) => {
                let _ = socket.send(Message::Pong(bytes)).await;
                continue;
            }
            Message::Pong(_) => continue,
            Message::Close(_) => break,
        };
        let frame: serde_json::Value = match serde_json::from_str(&text) {
            Ok(frame) => frame,
            Err(_) => {
                let _ = send_ws_json(
                    &mut socket,
                    serde_json::json!({"type": "error", "error": "invalid_json"}),
                )
                .await;
                continue;
            }
        };
        match frame.get("type").and_then(serde_json::Value::as_str) {
            Some("ping") => {
                let _ = send_ws_json(&mut socket, serde_json::json!({"type": "pong"})).await;
            }
            Some("lease_request") => {
                let body = serde_json::json!({
                    "worker_id": worker_id,
                    "max_leases": frame
                        .get("max_leases")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(1),
                });
                match ws_forward(&state, &token, "/v1/leases:pull", body).await {
                    Ok(Some(value)) => {
                        let _ = send_ws_json(
                            &mut socket,
                            serde_json::json!({"type": "lease", "lease": value.get("lease").cloned().unwrap_or(serde_json::Value::Null)}),
                        )
                        .await;
                    }
                    Ok(None) => {
                        let _ = send_ws_json(&mut socket, serde_json::json!({"type": "no_lease"}))
                            .await;
                    }
                    Err(error) => {
                        let _ = send_ws_json(
                            &mut socket,
                            serde_json::json!({"type": "error", "error": error}),
                        )
                        .await;
                    }
                }
            }
            Some("candidate") => {
                let Some(candidate) = frame.get("candidate").cloned() else {
                    let _ = send_ws_json(
                        &mut socket,
                        serde_json::json!({"type": "error", "error": "candidate_required"}),
                    )
                    .await;
                    continue;
                };
                match ws_forward(&state, &token, "/v1/candidates", candidate).await {
                    Ok(Some(value)) => {
                        let _ = send_ws_json(
                            &mut socket,
                            serde_json::json!({"type": "verdict", "verdict": value}),
                        )
                        .await;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        let _ = send_ws_json(
                            &mut socket,
                            serde_json::json!({"type": "error", "error": error}),
                        )
                        .await;
                    }
                }
            }
            Some("drain_ack") | Some("pong") => {}
            _ => {
                let _ = send_ws_json(
                    &mut socket,
                    serde_json::json!({"type": "error", "error": "unknown_frame"}),
                )
                .await;
            }
        }
    }
}

async fn send_ws_json(socket: &mut WebSocket, value: serde_json::Value) -> Result<(), axum::Error> {
    socket.send(Message::Text(value.to_string().into())).await
}

/// Forward one authenticated frame to the local HTTP contract. This keeps the
/// WS and HTTP paths identical while the WS transport is being introduced.
async fn ws_forward(
    state: &GatewayState,
    token: &str,
    path: &str,
    body: serde_json::Value,
) -> Result<Option<serde_json::Value>, String> {
    let body = serde_json::to_vec(&body).map_err(|_| "backend_malformed".to_owned())?;
    let Some(bytes) = ws_post(state, token, path, body).await? else {
        return Ok(None);
    };
    let value = serde_json::from_slice(&bytes).map_err(|_| "backend_malformed".to_owned())?;
    Ok(Some(value))
}

/// Forward an exact JSON body, returning the loopback response bytes untouched.
/// The binary transport uses this so `lease_json`/`verdict_json` stay byte
/// equivalents of the HTTP contract.
async fn ws_forward_bytes(
    state: &GatewayState,
    token: &str,
    path: &str,
    body: Vec<u8>,
) -> Result<Option<Vec<u8>>, String> {
    ws_post(state, token, path, body).await
}

async fn ws_post(
    state: &GatewayState,
    token: &str,
    path: &str,
    body: Vec<u8>,
) -> Result<Option<Vec<u8>>, String> {
    let base = state
        .loopback_url
        .clone()
        .or_else(|| env::var("GATEWAY_LOOPBACK_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
    let response = state
        .http
        .post(format!("{}{path}", base.trim_end_matches('/')))
        .bearer_auth(token)
        .timeout(Duration::from_secs(75))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|_| "backend_unavailable".to_owned())?;
    if response.status() == reqwest::StatusCode::NO_CONTENT {
        return Ok(None);
    }
    if !response.status().is_success() {
        let status = response.status();
        let bytes = response.bytes().await.unwrap_or_default();
        let value = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
        let backend_code = value
            .as_ref()
            .and_then(|value| value.get("error"))
            .and_then(serde_json::Value::as_str);
        // The scheduler has no free identity for this worker right now. That
        // is normal back-pressure, not a transport failure: answer `no lease`
        // so the miner waits for the next poll instead of erroring.
        if path == "/v1/leases:pull"
            && status == reqwest::StatusCode::NOT_FOUND
            && backend_code == Some("no_eligible_identity")
        {
            tracing::debug!("scheduler has no eligible identity; returning no lease");
            return Ok(None);
        }
        let code = if status == reqwest::StatusCode::UNAUTHORIZED {
            "invalid_token"
        } else {
            backend_code.unwrap_or_else(|| default_backend_code(status))
        };
        tracing::warn!(%status, code, "ws backend request failed");
        return Err(code.to_owned());
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| "backend_malformed".to_owned())?;
    Ok(Some(bytes.to_vec()))
}

/// Stable gateway code for a backend status whose body carried no `error`.
fn default_backend_code(status: reqwest::StatusCode) -> &'static str {
    match status {
        reqwest::StatusCode::BAD_REQUEST => "bad_request",
        reqwest::StatusCode::FORBIDDEN => "forbidden",
        reqwest::StatusCode::NOT_FOUND => "not_found",
        reqwest::StatusCode::CONFLICT => "lease_conflict",
        reqwest::StatusCode::TOO_MANY_REQUESTS => "rate_limited",
        _ => "backend_error",
    }
}

/// Validated worker capability. A legacy registration (name/version only) is
/// stored as `gpu` so the scheduler keeps its historical large lease budget.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkerCapability {
    device_mode: &'static str,
    cpu_threads: u32,
    gpu_count: u32,
    engine: Option<String>,
    variant: Option<String>,
}

impl WorkerCapability {
    fn legacy() -> Self {
        Self {
            device_mode: "gpu",
            cpu_threads: 0,
            gpu_count: 0,
            engine: None,
            variant: None,
        }
    }
}

fn capability_label(
    value: Option<&str>,
    error: &'static str,
) -> Result<Option<String>, &'static str> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let label = raw.trim();
    if label.is_empty()
        || label.chars().count() > MAX_CAPABILITY_LABEL_CHARS
        || !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        return Err(error);
    }
    Ok(Some(label.to_owned()))
}

/// Validate the optional capability block. The device mode and both counts are
/// one contract: a CPU worker must not claim GPUs and a GPU-only worker must
/// not claim CPU mining threads. Absent capability fields are a legacy client.
fn parse_worker_capability(
    payload: &WorkerRegisterRequest,
) -> Result<WorkerCapability, &'static str> {
    let has_capability = payload.cpu_threads.is_some()
        || payload.gpu_count.is_some()
        || payload.engine.is_some()
        || payload.variant.is_some();
    let Some(raw_mode) = payload.device_mode.as_deref() else {
        if has_capability {
            return Err("invalid_device_mode");
        }
        return Ok(WorkerCapability::legacy());
    };
    let mode = raw_mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "cpu" | "gpu" | "both") {
        return Err("invalid_device_mode");
    }
    let cpu_threads = match mode.as_str() {
        "gpu" => {
            if payload.cpu_threads.unwrap_or(0) != 0 {
                return Err("invalid_cpu_threads");
            }
            0
        }
        _ => match payload.cpu_threads {
            Some(threads) if (1..=MAX_CPU_THREADS).contains(&threads) => threads,
            _ => return Err("invalid_cpu_threads"),
        },
    };
    let gpu_count = match mode.as_str() {
        "cpu" => {
            if payload.gpu_count.unwrap_or(0) != 0 {
                return Err("invalid_gpu_count");
            }
            0
        }
        _ => match payload.gpu_count {
            Some(count) if (1..=MAX_WORKER_GPUS).contains(&count) => count,
            _ => return Err("invalid_gpu_count"),
        },
    };
    Ok(WorkerCapability {
        device_mode: match mode.as_str() {
            "cpu" => "cpu",
            "both" => "both",
            _ => "gpu",
        },
        cpu_threads,
        gpu_count,
        engine: capability_label(payload.engine.as_deref(), "invalid_engine")?,
        variant: capability_label(payload.variant.as_deref(), "invalid_variant")?,
    })
}

async fn register_worker(
    State(state): State<GatewayState>,
    Json(payload): Json<WorkerRegisterRequest>,
) -> Response {
    let name = payload.name.trim();
    let version = payload.version.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return api_error(StatusCode::BAD_REQUEST, "invalid_name");
    }
    if version.chars().count() > MAX_NAME_CHARS {
        return api_error(StatusCode::BAD_REQUEST, "invalid_version");
    }
    let capability = match parse_worker_capability(&payload) {
        Ok(capability) => capability,
        Err(code) => return api_error(StatusCode::BAD_REQUEST, code),
    };

    if let Some(database) = state.database.as_ref() {
        let token = format!("wk_{}", Uuid::new_v4().simple());
        let token_hash = sha256_hex(&token);
        let worker_id = format!("w_{}", Uuid::new_v4().simple());
        if let Err(error) = sqlx::query(
            "INSERT INTO workers (
                worker_id, name, version, token_hash, device_mode, cpu_threads,
                gpu_count, engine, variant
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&worker_id)
        .bind(name)
        .bind(version)
        .bind(&token_hash)
        .bind(capability.device_mode)
        .bind(capability.cpu_threads as i32)
        .bind(capability.gpu_count as i32)
        .bind(capability.engine.as_deref())
        .bind(capability.variant.as_deref())
        .execute(&database.pool)
        .await
        {
            tracing::warn!(%error, "failed to persist worker registration");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
        state.workers_registered.inc();
        tracing::info!(
            %worker_id,
            %name,
            %version,
            device_mode = capability.device_mode,
            cpu_threads = capability.cpu_threads,
            gpu_count = capability.gpu_count,
            "worker registered in database"
        );
        return (
            StatusCode::OK,
            Json(WorkerRegisterResponse { worker_id, token }),
        )
            .into_response();
    }

    let token = format!("wk_{}", Uuid::new_v4().simple());
    let worker_id = {
        let mut inner = state.write();
        inner.next_worker += 1;
        let worker_id = format!("w_{:06}", inner.next_worker);
        inner.workers.insert(worker_id.clone());
        inner.tokens.insert(token.clone(), worker_id.clone());
        worker_id
    };
    state.workers_registered.inc();
    tracing::info!(
        %worker_id,
        %name,
        %version,
        device_mode = capability.device_mode,
        cpu_threads = capability.cpu_threads,
        gpu_count = capability.gpu_count,
        "worker registered in memory"
    );

    (
        StatusCode::OK,
        Json(WorkerRegisterResponse { worker_id, token }),
    )
        .into_response()
}

async fn pull_lease(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(payload): Json<LeasePullRequest>,
) -> Response {
    let worker = match authenticate(&state, &headers).await {
        Ok(worker) => worker,
        Err(response) => return response,
    };
    if worker.worker_id != payload.worker_id {
        return api_error(StatusCode::FORBIDDEN, "worker_mismatch");
    }
    if payload.max_leases == 0 {
        return api_error(StatusCode::BAD_REQUEST, "max_leases_must_be_positive");
    }

    if let Some(scheduler) = state.scheduler.clone() {
        return pull_from_scheduler(&state, &scheduler, &worker).await;
    }
    // A canonical (database-backed) gateway never issues demo leases.
    if state.database.is_some() || !state.demo_leases {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "leases_not_configured");
    }

    let worker_id = worker.worker_id;
    let lease = {
        let mut inner = state.write();
        inner.next_lease += 1;
        let sequence = inner.next_lease;
        let anchor_tick = inner.tick;
        let epoch = inner.epoch;
        let lease = Lease {
            lease_id: format!("l_{sequence:06}"),
            identity: format!("ID-{sequence:04}"),
            epoch,
            anchor_tick,
            nonce_start: sequence.saturating_mul(NONCE_STRIDE),
            nonce_count: LEASE_NONCE_COUNT,
            task_hash: task_hash(sequence, epoch, anchor_tick),
            expires_at_tick: anchor_tick.saturating_add(LEASE_TTL_TICKS),
            parent_tick: 0,
            parent_index: u32::MAX as u64,
            task: None,
        };
        inner.leases.insert(
            lease.lease_id.clone(),
            LeaseRecord {
                worker_id: worker_id.clone(),
                lease: lease.clone(),
            },
        );
        lease
    };
    state.leases_pulled.inc();
    tracing::info!(%worker_id, lease_id = %lease.lease_id, "lease pulled");

    (StatusCode::OK, Json(LeasePullResponse { lease })).into_response()
}

async fn submit_candidate(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(payload): Json<CandidateSubmitRequest>,
) -> Response {
    let worker = match authenticate(&state, &headers).await {
        Ok(worker) => worker,
        Err(response) => return response,
    };
    if worker.worker_id != payload.worker_id {
        return api_error(StatusCode::FORBIDDEN, "worker_mismatch");
    }

    if state.database.is_some() {
        return submit_db_candidate(&state, &worker, payload).await;
    }

    let worker_id = worker.worker_id;
    submit_demo_candidate(&state, &worker_id, payload)
}

fn submit_demo_candidate(
    state: &GatewayState,
    worker_id: &str,
    payload: CandidateSubmitRequest,
) -> Response {
    let (candidate_id, rejection) = {
        let mut inner = state.write();
        inner.next_candidate += 1;
        let candidate_id = format!("c_{:06}", inner.next_candidate);
        let rejection = validate_candidate(&inner, &payload);
        if rejection.is_none() {
            inner.candidates_verified += 1;
        }
        (candidate_id, rejection)
    };

    let response = match rejection {
        Some(reason) => {
            state.candidates_rejected.inc();
            CandidateSubmitResponse {
                candidate_id,
                status: CandidateStatus::Rejected,
                reason: Some(reason.to_owned()),
            }
        }
        None => {
            state.candidates_accepted.inc();
            tracing::info!(
                %worker_id,
                lease_id = %payload.lease_id,
                nonce = payload.nonce,
                %candidate_id,
                "candidate accepted"
            );
            CandidateSubmitResponse {
                candidate_id,
                status: CandidateStatus::Accepted,
                reason: None,
            }
        }
    };

    (StatusCode::OK, Json(response)).into_response()
}

async fn submit_db_candidate(
    state: &GatewayState,
    worker: &AuthenticatedWorker,
    payload: CandidateSubmitRequest,
) -> Response {
    let candidate_id = Uuid::new_v4().to_string();
    let database = match state.database.as_ref() {
        Some(database) => database,
        None => return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable"),
    };

    // One verifier replay per (lease, nonce). A retry after a client timeout
    // waits here and then returns the stored verdict instead of replaying the
    // same candidate a second time. The gate is taken before the lease read so
    // the tick and lease state are re-read, never stale after a wait. It moves
    // into the verification task below: the replay must outlive the request.
    let gate = state
        .gates
        .acquire(format!("candidate:{}:{}", payload.lease_id, payload.nonce))
        .await;

    let record = match load_db_lease(&database.pool, &payload.lease_id, &worker.worker_key).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            state.candidates_rejected.inc();
            return rejected_candidate(candidate_id, "lease_not_found");
        }
        Err(error) => {
            tracing::warn!(%error, "failed to load the lease");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
    };
    let tick = record.tick;
    let closed = !lease_accepts_candidates(&record.status)
        || tick.is_some_and(|tick| record.lease.expires_at_tick <= tick);
    if closed {
        // Released, expired and revoked leases take no new work. A replay of
        // an already recorded (lease, nonce) still gets its stored verdict:
        // the work was admitted while the lease was open, and a client that
        // timed out must be able to recover that answer after the close.
        match stored_candidate_response(database, &record, &payload).await {
            Ok(Some(response)) => return response,
            Ok(None) => {}
            Err(response) => return response,
        }
        state.candidates_rejected.inc();
        return rejected_candidate(candidate_id, "lease_expired");
    }

    if let Some(reason) = validate_db_candidate(&payload) {
        state.candidates_rejected.inc();
        return rejected_candidate(candidate_id, reason);
    }

    let Some(tick) = tick else {
        // The lease epoch has no indexed context, so expiry cannot be judged.
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };

    let nonce_hex = match validate_nonce_range(&record.lease, &payload) {
        Ok(nonce_hex) => nonce_hex,
        Err(reason) => {
            state.candidates_rejected.inc();
            return rejected_candidate(candidate_id, reason);
        }
    };

    if state.verifier.is_none() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "verifier_not_configured");
    }

    let fresh = VerifierCall {
        lease_id: record.lease.lease_id.clone(),
        nonce_hex: nonce_hex.clone(),
        claimed_score: payload.score,
        claimed_ann_hash: payload.child_ann_hash.clone(),
    };
    let plan = match insert_candidate(
        &database.pool,
        &candidate_id,
        record.id,
        record.worker_id,
        &payload,
        &nonce_hex,
    )
    .await
    {
        Ok(true) => Recovery::Verify {
            lease_uuid: record.id,
            candidate_id,
            call: fresh,
        },
        Ok(false) => {
            recover_existing_candidate(state, database, &record, &payload, tick, &nonce_hex).await
        }
        Err(error) => {
            tracing::warn!(%error, "failed to persist the candidate");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
    };
    let (lease_uuid, candidate_id, call) = match plan {
        Recovery::Verify {
            lease_uuid,
            candidate_id,
            call,
        } => (lease_uuid, candidate_id, call),
        Recovery::Answer(response) => return response,
    };

    // Admission is bounded here rather than inside the verifier: an overloaded
    // gateway answers a retryable 503 immediately instead of parking the
    // request behind tens of replays until the 60 s client timeout fires.
    let permit = match acquire_verifier_slot(state).await {
        Ok(permit) => permit,
        Err(response) => return response,
    };
    let receiver = spawn_verification(
        state,
        database,
        gate,
        permit,
        lease_uuid,
        candidate_id,
        call,
    );
    await_verification(receiver).await
}

/// Owned inputs for one verifier replay, so the replay can outlive the HTTP
/// request (and its cancellation).
struct VerifierCall {
    lease_id: String,
    nonce_hex: String,
    claimed_score: u64,
    claimed_ann_hash: Option<String>,
}

/// What resolving an existing or freshly inserted candidate row requires.
enum Recovery {
    /// No verdict yet: replay the stored evidence in a background task.
    Verify {
        lease_uuid: Uuid,
        candidate_id: String,
        call: VerifierCall,
    },
    /// Answer from the stored row or a validation result without a replay.
    Answer(Response),
}

/// Wait for a free verifier slot. Overload is a fast, retryable 503: the
/// verifier is the scarce resource, so queueing here only hides the backlog
/// until the client times out.
async fn acquire_verifier_slot(state: &GatewayState) -> Result<OwnedSemaphorePermit, Response> {
    let semaphore = Arc::clone(&state.verifier_slots);
    if let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() {
        return Ok(permit);
    }
    if state.verifier_queue_wait.is_zero() {
        state.verifier_busy.inc();
        return Err(api_error_retry(
            StatusCode::SERVICE_UNAVAILABLE,
            "verifier_busy",
            1,
        ));
    }
    match tokio::time::timeout(state.verifier_queue_wait, semaphore.acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "verifier_unavailable",
        )),
        Err(_) => {
            state.verifier_busy.inc();
            Err(api_error_retry(
                StatusCode::SERVICE_UNAVAILABLE,
                "verifier_busy",
                1,
            ))
        }
    }
}

/// Run the replay in its own task so a disconnected client cannot cancel a
/// verdict that a retry would otherwise have to replay from scratch. The
/// single-flight gate moves with it, so a retry waits for this verdict instead
/// of starting a second replay.
fn spawn_verification(
    state: &GatewayState,
    database: &DatabaseView,
    gate: GateGuard,
    permit: OwnedSemaphorePermit,
    lease_uuid: Uuid,
    candidate_id: String,
    call: VerifierCall,
) -> oneshot::Receiver<Response> {
    let (sender, receiver) = oneshot::channel();
    let state = state.clone();
    let database = database.clone();
    state.verifier_calls.inc();
    tokio::spawn(async move {
        let _gate = gate;
        let _permit = permit;
        let response = verify_and_finish(&state, &database, lease_uuid, candidate_id, call).await;
        // A cancelled request dropped the receiver; the verdict is already
        // durable in `candidates` either way.
        let _ = sender.send(response);
    });
    receiver
}

async fn verify_and_finish(
    state: &GatewayState,
    database: &DatabaseView,
    lease_uuid: Uuid,
    candidate_id: String,
    call: VerifierCall,
) -> Response {
    let Some(verifier) = state.verifier.as_ref() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "verifier_not_configured");
    };
    match call_verifier(
        &state.http,
        verifier,
        &call.lease_id,
        &call.nonce_hex,
        call.claimed_score,
        call.claimed_ann_hash.as_deref(),
    )
    .await
    {
        Ok(verdict) => finish_candidate(state, database, lease_uuid, candidate_id, verdict).await,
        Err(code) => {
            // A transient verifier failure must be retryable, so the pending
            // evidence row is dropped instead of poisoning the nonce.
            let _ = delete_candidate(&database.pool, &candidate_id).await;
            api_error(StatusCode::SERVICE_UNAVAILABLE, code)
        }
    }
}

async fn await_verification(receiver: oneshot::Receiver<Response>) -> Response {
    match receiver.await {
        Ok(response) => response,
        // The background task keeps ownership of the row and the gate; the
        // client can retry and read the stored verdict.
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "verifier_unavailable"),
    }
}

/// Record a verifier verdict and, for an admissible candidate, close the lease
/// as accepted. The lease update is conditional, so a concurrent release or
/// expiry always wins and an accepted lease is never reopened.
async fn finish_candidate(
    state: &GatewayState,
    database: &DatabaseView,
    lease_uuid: Uuid,
    candidate_id: String,
    verdict: VerifierVerdict,
) -> Response {
    match update_candidate(&database.pool, &candidate_id, &verdict).await {
        Ok(0) => {
            // The reaper closed this row while the replay was still running.
            // The verdict is still authoritative for the client and the lease
            // transition below; only the stored row is already terminal.
            tracing::warn!(%candidate_id, "verdict arrived after the candidate left pending");
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(%error, "failed to record the verifier verdict");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
    }
    if verdict.submit_safe() {
        state.candidates_accepted.inc();
        if let Err(error) = mark_lease_accepted(&database.pool, lease_uuid).await {
            tracing::warn!(%error, "failed to mark the lease accepted");
        }
        tracing::info!(%candidate_id, "candidate accepted by verifier");
    } else {
        state.candidates_rejected.inc();
    }
    (StatusCode::OK, Json(verdict.into_response(candidate_id))).into_response()
}

/// Resolve a `(lease_id, nonce)` replay while holding the single-flight gate.
///
/// A terminal row returns its stored verdict without another verifier call. A
/// row still `pending` has no live owner: the gate is held by this request, so
/// any detached verification task would still own it; it was abandoned by a
/// crash or a lost database round trip. It is replayed from its stored
/// evidence in a background task, exactly like a fresh candidate. A replay
/// that changes the claimed evidence is rejected instead of overwriting the
/// stored candidate.
async fn recover_existing_candidate(
    state: &GatewayState,
    database: &DatabaseView,
    record: &DbLease,
    payload: &CandidateSubmitRequest,
    tick: u64,
    nonce_hex: &str,
) -> Recovery {
    let existing = match load_existing_candidate(&database.pool, record.id, payload.nonce).await {
        Ok(Some(existing)) => existing,
        Ok(None) => {
            // The row vanished between the conflict and the read; let the
            // client retry rather than inventing a verdict.
            return Recovery::Answer(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "database_unavailable",
            ));
        }
        Err(error) => {
            tracing::warn!(%error, "failed to load the duplicate candidate");
            return Recovery::Answer(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "database_unavailable",
            ));
        }
    };

    if existing.payload_hash != payload.payload_hash
        || existing.score != saturating_i64(payload.score)
    {
        // Same nonce, different claimed evidence: keep the first row intact.
        state.candidates_rejected.inc();
        return Recovery::Answer(rejected_candidate(
            existing.candidate_id,
            "duplicate_candidate",
        ));
    }

    if existing.status != "pending" {
        return Recovery::Answer(stored_verdict_response(&existing));
    }

    if record.lease.expires_at_tick <= tick {
        let _ = reject_candidate(&database.pool, &existing.candidate_id, "lease_expired").await;
        state.candidates_rejected.inc();
        return Recovery::Answer(rejected_candidate(existing.candidate_id, "lease_expired"));
    }

    let call = VerifierCall {
        lease_id: record.lease.lease_id.clone(),
        nonce_hex: existing.nonce_hex.unwrap_or_else(|| nonce_hex.to_owned()),
        claimed_score: u64::try_from(existing.score).unwrap_or(payload.score),
        claimed_ann_hash: existing.child_ann_hash,
    };
    Recovery::Verify {
        lease_uuid: record.id,
        candidate_id: existing.candidate_id,
        call,
    }
}

fn lease_accepts_candidates(status: &str) -> bool {
    matches!(status, "issued" | "active" | "submitted" | "accepted")
}

/// Turn a stored candidate row into the same wire response a fresh
/// verification produced.
fn stored_verdict_response(existing: &ExistingCandidate) -> Response {
    if existing.status == "accepted" {
        return (
            StatusCode::OK,
            Json(CandidateSubmitResponse {
                candidate_id: existing.candidate_id.clone(),
                status: CandidateStatus::Accepted,
                reason: None,
            }),
        )
            .into_response();
    }
    rejected_candidate(
        existing.candidate_id.clone(),
        existing.reason.as_deref().unwrap_or("duplicate_candidate"),
    )
}

/// Look up an already recorded `(lease, nonce)` and answer from it without a
/// verifier call. `Ok(None)` means there is no matching verdict to replay: the
/// nonce is new, the row vanished, or the stored claim differs from this one.
async fn stored_candidate_response(
    database: &DatabaseView,
    record: &DbLease,
    payload: &CandidateSubmitRequest,
) -> Result<Option<Response>, Response> {
    let existing = match load_existing_candidate(&database.pool, record.id, payload.nonce).await {
        Ok(Some(existing)) => existing,
        Ok(None) => return Ok(None),
        Err(error) => {
            tracing::warn!(%error, "failed to load the stored candidate");
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "database_unavailable",
            ));
        }
    };
    if existing.payload_hash != payload.payload_hash
        || existing.score != saturating_i64(payload.score)
    {
        return Ok(None);
    }
    if existing.status == "pending" {
        // The lease closed while the attempt was pending; close the evidence
        // rather than leaving it stranded.
        let _ = reject_candidate(&database.pool, &existing.candidate_id, "lease_expired").await;
        return Ok(Some(rejected_candidate(
            existing.candidate_id,
            "lease_expired",
        )));
    }
    Ok(Some(stored_verdict_response(&existing)))
}

fn validate_db_candidate(payload: &CandidateSubmitRequest) -> Option<&'static str> {
    if payload.score == 0 {
        return Some("score_not_positive");
    }
    if !is_hex(&payload.payload_hash) {
        return Some("invalid_payload_hash");
    }
    None
}

/// The scheduler's nonce is the base for the lease: the top 24 bytes match,
/// its eight-byte tail is zero, and the candidate supplies that tail offset.
fn validate_nonce_range(
    lease: &Lease,
    payload: &CandidateSubmitRequest,
) -> Result<String, &'static str> {
    let task = lease.task.as_deref().ok_or("invalid_lease_task")?;
    let base = hex32(&task.nonce).ok_or("invalid_lease_task")?;
    let nonce_hex = payload.nonce_hex.as_deref().unwrap_or(&task.nonce);
    let nonce = hex32(nonce_hex).ok_or("invalid_nonce")?;
    let base_tail = u64::from_be_bytes(base[24..].try_into().expect("eight-byte tail"));
    let offset = u64::from_be_bytes(nonce[24..].try_into().expect("eight-byte tail"));
    // Older single-nonce leases carry the whole nonce in the task and accept
    // exactly that base at offset 0. Multi-nonce leases carry a zero tail and
    // the candidate supplies the offset.
    let valid = if lease.nonce_count == 1 {
        nonce == base && payload.nonce == 0
    } else {
        base_tail == 0
            && nonce[..24] == base[..24]
            && offset == payload.nonce
            && offset < lease.nonce_count
    };
    if !valid {
        return Err("nonce_out_of_range");
    }
    Ok(nonce_hex.to_owned())
}

fn rejected_candidate(candidate_id: String, reason: &str) -> Response {
    (
        StatusCode::OK,
        Json(CandidateSubmitResponse {
            candidate_id,
            status: CandidateStatus::Rejected,
            reason: Some(reason.to_owned()),
        }),
    )
        .into_response()
}

async fn release_lease(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Path(lease_id): Path<String>,
) -> Response {
    let worker = match authenticate(&state, &headers).await {
        Ok(worker) => worker,
        Err(response) => return response,
    };
    let Some(database) = state.database.as_ref() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    let Some(worker_uuid) = worker.worker_uuid else {
        return api_error(StatusCode::UNAUTHORIZED, "invalid_token");
    };
    // Serialize with pulls for the same worker so a release and a pull cannot
    // interleave their lease reads.
    let _gate = state
        .gates
        .acquire(format!("worker:{}", worker.worker_id))
        .await;
    // One statement: release an open lease owned by this worker and clear only
    // that lease's reservation. A worker that does not own the id changes
    // nothing (including the reservation) and gets 404. Releasing an already
    // released or accepted lease stays idempotent.
    let status: Option<String> = match sqlx::query_scalar::<_, String>(
        "WITH target AS (
             SELECT l.id, l.lease_id, l.status
               FROM leases l
              WHERE l.lease_id = $1 AND l.worker_id = $2
         ), released AS (
             UPDATE leases l
                SET status = 'released'
               FROM target t
              WHERE l.id = t.id
                AND l.status IN ('issued', 'active', 'submitted')
             RETURNING l.id
         ), cleared AS (
             DELETE FROM lease_reservations r
              USING target t
              WHERE r.lease_id = t.lease_id
             RETURNING 1
         )
         SELECT status FROM target",
    )
    .bind(&lease_id)
    .bind(worker_uuid)
    .fetch_optional(&database.pool)
    .await
    {
        Ok(status) => status,
        Err(error) => {
            tracing::warn!(%error, "failed to release lease");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
    };
    if status.is_none() {
        return api_error(StatusCode::NOT_FOUND, "lease_unknown");
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "released": true })),
    )
        .into_response()
}

async fn pull_from_scheduler(
    state: &GatewayState,
    scheduler: &SchedulerView,
    worker: &AuthenticatedWorker,
) -> Response {
    let database = match state.database.as_ref() {
        Some(database) => database,
        None => return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable"),
    };
    let Some(worker_uuid) = worker.worker_uuid else {
        return api_error(StatusCode::UNAUTHORIZED, "invalid_token");
    };
    // One pull in flight per worker. A retried pull (client timeout, lost
    // response) must not ask the scheduler for a second identity while the
    // stored lease is still open; it returns that lease instead.
    let _gate = state
        .gates
        .acquire(format!("worker:{}", worker.worker_id))
        .await;
    match load_open_worker_lease(&database.pool, worker_uuid).await {
        Ok(Some(lease)) => {
            // A retried pull also finishes the previous attempt's cleanup: a
            // crash between the lease insert and the reservation delete would
            // otherwise keep the identity reserved until the tick TTL.
            clear_reservation(&database.pool, &lease.lease_id).await;
            tracing::debug!(
                worker_id = %worker.worker_id,
                lease_id = %lease.lease_id,
                "returning the worker's open lease"
            );
            return (StatusCode::OK, Json(LeasePullResponse { lease })).into_response();
        }
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(%error, "failed to read the worker's open lease");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
    }

    let url = format!("{}/v1/leases:grant", scheduler.url.trim_end_matches('/'));
    let response = state
        .http
        .post(url)
        .bearer_auth(&scheduler.token)
        .timeout(Duration::from_secs(5))
        .json(&LeaseGrantRequest {
            worker_id: worker.worker_id.clone(),
        })
        .send()
        .await;
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(%error, "scheduler unavailable");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "scheduler_unavailable");
        }
    };
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        let code = body
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("scheduler_unavailable");
        // A 409 is the scheduler's reservation race (`lease_conflict`); it is
        // transient, so keep it retryable as a 503, not a terminal client
        // error. Only a typed 404 is forwarded as such.
        let mapped = if status == reqwest::StatusCode::NOT_FOUND {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return api_error(mapped, code);
    }
    let pull: LeasePullResponse = match serde_json::from_value(body) {
        Ok(pull) => pull,
        Err(error) => {
            tracing::warn!(%error, "scheduler returned a malformed lease");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "scheduler_malformed_lease");
        }
    };
    let lease = pull.lease;
    let Some(task) = lease.task.as_deref() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "scheduler_malformed_lease");
    };

    if let Err(error) = persist_lease(
        &database.pool,
        worker_uuid,
        &worker.worker_key,
        &lease,
        task,
    )
    .await
    {
        tracing::warn!(%error, lease_id = %lease.lease_id, "failed to persist lease");
        // The lease was never stored, so its reservation must not keep the
        // identity blocked until the reservation TTL.
        clear_reservation(&database.pool, &lease.lease_id).await;
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    }
    // The scheduler reservation is a short-lived selection lock. The persisted
    // lease is now the authoritative one-in-flight row.
    clear_reservation(&database.pool, &lease.lease_id).await;

    // The stored task is authoritative: return exactly what Postgres holds so
    // a restart cannot lose or mutate the lease payload.
    let lease = match load_stored_lease(&database.pool, &lease.lease_id, &worker.worker_key).await {
        Ok(Some(lease)) => lease,
        Ok(None) => {
            tracing::warn!(lease_id = %lease.lease_id, "lease was not visible after insert");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
        Err(error) => {
            tracing::warn!(%error, "failed to reload the persisted lease");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
    };
    state.leases_pulled.inc();
    tracing::info!(worker_id = %worker.worker_id, lease_id = %lease.lease_id, "lease pulled from scheduler");
    (StatusCode::OK, Json(LeasePullResponse { lease })).into_response()
}

/// Load the worker's open, unexpired lease. This is the one-in-flight guard on
/// the pull path: issued/active/submitted leases are still the worker's work;
/// accepted, released and expired leases are closed.
async fn load_open_worker_lease(
    pool: &PgPool,
    worker_id: Uuid,
) -> Result<Option<Lease>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT l.lease_id, l.identity, l.epoch, l.anchor_tick, l.nonce_start,
                l.nonce_count, l.task_hash, l.expires_at_tick, l.parent_tick,
                l.parent_index, l.task
           FROM leases l
           JOIN epoch_contexts c ON c.epoch = l.epoch
          WHERE l.worker_id = $1
            AND l.status IN ('issued', 'active', 'submitted')
            AND l.expires_at_tick > c.tick
          ORDER BY l.created_at DESC, l.lease_id DESC
          LIMIT 1",
    )
    .bind(worker_id)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(lease_from_row).transpose()
}

/// Clear the scheduler's selection lock for a lease. Best effort: an
/// unreachable database leaves the reservation to expire with its tick TTL.
async fn clear_reservation(pool: &PgPool, lease_id: &str) {
    if let Err(error) = sqlx::query("DELETE FROM lease_reservations WHERE lease_id = $1")
        .bind(lease_id)
        .execute(pool)
        .await
    {
        tracing::warn!(%error, lease_id, "failed to clear lease reservation");
    }
}

struct VerifierVerdict {
    /// The verifier recomputed matching evidence. This is not the same as
    /// node/submit admissibility.
    accepted: bool,
    /// The frame-0 floor and other admission checks passed.
    admissible: bool,
    reason: Option<String>,
    /// The full verifier response, persisted as `candidates.verifier`.
    raw: serde_json::Value,
}

impl VerifierVerdict {
    fn submit_safe(&self) -> bool {
        self.accepted && self.admissible
    }

    fn rejection_reason(&self) -> Option<String> {
        if self.submit_safe() {
            None
        } else if self.accepted {
            Some("not_admissible".to_owned())
        } else {
            Some(
                self.reason
                    .clone()
                    .unwrap_or_else(|| "verifier_rejected".to_owned()),
            )
        }
    }
}

impl VerifierVerdict {
    fn into_response(self, candidate_id: String) -> CandidateSubmitResponse {
        if self.submit_safe() {
            CandidateSubmitResponse {
                candidate_id,
                status: CandidateStatus::Accepted,
                reason: None,
            }
        } else {
            CandidateSubmitResponse {
                candidate_id,
                status: CandidateStatus::Rejected,
                reason: self.rejection_reason(),
            }
        }
    }
}

#[derive(serde::Deserialize)]
struct VerifierBody {
    status: String,
    #[serde(default)]
    admissible: bool,
    #[serde(default)]
    reason: Option<String>,
}

async fn call_verifier(
    client: &reqwest::Client,
    verifier: &VerifierView,
    lease_id: &str,
    nonce_hex: &str,
    claimed_score: u64,
    claimed_ann_hash: Option<&str>,
) -> Result<VerifierVerdict, &'static str> {
    let url = format!("{}/v1/verify", verifier.url.trim_end_matches('/'));
    let response = client
        .post(url)
        // A scalar bpp9000 root-child replay is ~25 s on the launch host; the
        // verifier is internal and bounded, so allow a full 60 s.
        .timeout(Duration::from_secs(60))
        .json(&serde_json::json!({
            "lease_id": lease_id,
            "nonce_hex": nonce_hex,
            "claimed_score": claimed_score,
            "claimed_ann_hash": claimed_ann_hash,
        }))
        .send()
        .await
        .map_err(|_| "verifier_unavailable")?;
    let status = response.status();
    let raw: serde_json::Value = response.json().await.map_err(|_| "verifier_unavailable")?;
    let body: VerifierBody =
        serde_json::from_value(raw.clone()).map_err(|_| "verifier_unavailable")?;
    if status.is_success() {
        Ok(VerifierVerdict {
            accepted: body.status == "accepted",
            admissible: body.admissible,
            reason: body.reason,
            raw,
        })
    } else if status.is_client_error() && body.status == "rejected" {
        Ok(VerifierVerdict {
            accepted: false,
            admissible: false,
            reason: body.reason,
            raw,
        })
    } else {
        Err("verifier_unavailable")
    }
}

fn sha256_hex(value: &str) -> String {
    hex(&Sha256::digest(value.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

async fn persist_lease(
    pool: &PgPool,
    worker_uuid: Uuid,
    worker_key: &str,
    lease: &Lease,
    task: &glyph_pool_protocol::LeaseTask,
) -> Result<(), sqlx::Error> {
    let task_json = serde_json::to_value(task).map_err(|error| {
        sqlx::Error::Protocol(format!("lease task is not serializable: {error}"))
    })?;
    let task_bytes = serde_json::to_vec(task).map_err(|error| {
        sqlx::Error::Protocol(format!("lease task is not serializable: {error}"))
    })?;
    let task_payload_hash = hex(&Sha256::digest(&task_bytes));
    sqlx::query(
        "INSERT INTO leases (
            lease_id, worker_id, worker_key, identity, epoch, anchor_tick,
            nonce_start, nonce_count, task_hash, status, expires_at_tick, task,
            class, parent_tick, parent_index, task_payload_hash
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'issued',$10,$11::jsonb,
                   'start',$12,$13,$14)
         ON CONFLICT (lease_id) DO NOTHING",
    )
    .bind(&lease.lease_id)
    .bind(worker_uuid)
    .bind(worker_key)
    .bind(&lease.identity)
    .bind(saturating_i64(lease.epoch))
    .bind(saturating_i64(lease.anchor_tick))
    .bind(saturating_i64(lease.nonce_start))
    .bind(saturating_i64(lease.nonce_count))
    .bind(&lease.task_hash)
    .bind(saturating_i64(lease.expires_at_tick))
    .bind(task_json)
    .bind(saturating_i64(lease.parent_tick))
    .bind(saturating_i64(lease.parent_index))
    .bind(task_payload_hash)
    .execute(pool)
    .await
    .map(|_| ())
}

fn lease_from_row(row: &sqlx::postgres::PgRow) -> Result<Lease, sqlx::Error> {
    let task: Option<serde_json::Value> = row.try_get("task")?;
    let task = match task {
        Some(value) => Some(Box::new(serde_json::from_value(value).map_err(
            |error| sqlx::Error::Protocol(format!("stored lease task is invalid: {error}")),
        )?)),
        None => None,
    };
    let epoch: i64 = row.try_get("epoch")?;
    let anchor_tick: i64 = row.try_get("anchor_tick")?;
    let nonce_start: i64 = row.try_get("nonce_start")?;
    let nonce_count: i64 = row.try_get("nonce_count")?;
    let expires_at_tick: i64 = row.try_get("expires_at_tick")?;
    let parent_tick: Option<i64> = row.try_get("parent_tick")?;
    let parent_index: Option<i64> = row.try_get("parent_index")?;
    Ok(Lease {
        lease_id: row.try_get("lease_id")?,
        identity: row.try_get("identity")?,
        epoch: epoch.max(0) as u64,
        anchor_tick: anchor_tick.max(0) as u64,
        nonce_start: nonce_start.max(0) as u64,
        nonce_count: nonce_count.max(0) as u64,
        task_hash: row.try_get("task_hash")?,
        expires_at_tick: expires_at_tick.max(0) as u64,
        parent_tick: parent_tick.unwrap_or(0).max(0) as u64,
        parent_index: parent_index.map_or(u32::MAX as u64, |value| value.max(0) as u64),
        task,
    })
}

async fn load_stored_lease(
    pool: &PgPool,
    lease_id: &str,
    worker_key: &str,
) -> Result<Option<Lease>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT lease_id, identity, epoch, anchor_tick, nonce_start, nonce_count,
                task_hash, expires_at_tick, parent_tick, parent_index, task
           FROM leases
          WHERE lease_id = $1 AND worker_key = $2",
    )
    .bind(lease_id)
    .bind(worker_key)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(lease_from_row).transpose()
}

async fn load_db_lease(
    pool: &PgPool,
    lease_id: &str,
    worker_key: &str,
) -> Result<Option<DbLease>, sqlx::Error> {
    // One read for the lease, its state and the epoch tick used to judge
    // expiry. The previous flow issued a second query just for the tick.
    let row = sqlx::query(
        "SELECT l.id, l.worker_id, l.status, l.lease_id, l.identity, l.epoch,
                l.anchor_tick, l.nonce_start, l.nonce_count, l.task_hash,
                l.expires_at_tick, l.parent_tick, l.parent_index, l.task,
                c.tick AS epoch_tick
           FROM leases l
           LEFT JOIN epoch_contexts c ON c.epoch = l.epoch
          WHERE l.lease_id = $1 AND l.worker_key = $2",
    )
    .bind(lease_id)
    .bind(worker_key)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(DbLease {
        id: row.try_get("id")?,
        worker_id: row.try_get("worker_id")?,
        status: row.try_get("status")?,
        tick: row
            .try_get::<Option<i64>, _>("epoch_tick")?
            .map(|tick| tick.max(0) as u64),
        lease: lease_from_row(&row)?,
    }))
}

struct ExistingCandidate {
    candidate_id: String,
    status: String,
    payload_hash: String,
    score: i64,
    nonce_hex: Option<String>,
    child_ann_hash: Option<String>,
    reason: Option<String>,
}

async fn load_existing_candidate(
    pool: &PgPool,
    lease_id: Uuid,
    nonce: u64,
) -> Result<Option<ExistingCandidate>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT candidate_id, status, payload_hash, score, nonce_hex,
                child_ann_hash, reason
           FROM candidates
          WHERE lease_id = $1 AND nonce = $2",
    )
    .bind(lease_id)
    .bind(saturating_i64(nonce))
    .fetch_optional(pool)
    .await?;
    row.map(|row| {
        Ok(ExistingCandidate {
            candidate_id: row.try_get("candidate_id")?,
            status: row.try_get("status")?,
            payload_hash: row.try_get("payload_hash")?,
            score: row.try_get("score")?,
            nonce_hex: row.try_get("nonce_hex")?,
            child_ann_hash: row.try_get("child_ann_hash")?,
            reason: row.try_get("reason")?,
        })
    })
    .transpose()
}

async fn insert_candidate(
    pool: &PgPool,
    candidate_id: &str,
    lease_id: Uuid,
    worker_id: Uuid,
    payload: &CandidateSubmitRequest,
    nonce_hex: &str,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "INSERT INTO candidates (
            candidate_id, lease_id, worker_id, nonce, score, payload_hash,
            status, nonce_hex, child_ann_hash, admissible
         ) VALUES ($1,$2,$3,$4,$5,$6,'pending',$7,$8,NULL)
         ON CONFLICT (lease_id, nonce) DO NOTHING",
    )
    .bind(candidate_id)
    .bind(lease_id)
    .bind(worker_id)
    .bind(saturating_i64(payload.nonce))
    .bind(saturating_i64(payload.score))
    .bind(&payload.payload_hash)
    .bind(nonce_hex)
    .bind(payload.child_ann_hash.as_deref())
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

async fn mark_lease_accepted(pool: &PgPool, lease_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE leases SET status = 'accepted'
          WHERE id = $1 AND status IN ('issued', 'active', 'submitted')",
    )
    .bind(lease_id)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Record the terminal verdict. The transition is conditional on `pending`, so
/// a detached replay can never resurrect a row the reaper already closed; the
/// affected-row count lets the caller see that race.
async fn update_candidate(
    pool: &PgPool,
    candidate_id: &str,
    verdict: &VerifierVerdict,
) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE candidates
            SET status = $2, reason = $3, admissible = $4, verifier = $5,
                updated_at = now()
          WHERE candidate_id = $1 AND status = 'pending'",
    )
    .bind(candidate_id)
    .bind(if verdict.submit_safe() {
        "accepted"
    } else {
        "rejected"
    })
    .bind(verdict.rejection_reason())
    .bind(verdict.admissible)
    .bind(&verdict.raw)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

async fn delete_candidate(pool: &PgPool, candidate_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM candidates WHERE candidate_id = $1")
        .bind(candidate_id)
        .execute(pool)
        .await
        .map(|_| ())
}

/// Close an abandoned pending candidate with a terminal reason.
async fn reject_candidate(
    pool: &PgPool,
    candidate_id: &str,
    reason: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE candidates
            SET status = 'rejected', reason = $2, updated_at = now()
          WHERE candidate_id = $1 AND status = 'pending'",
    )
    .bind(candidate_id)
    .bind(reason)
    .execute(pool)
    .await
    .map(|_| ())
}

/// Mark candidates whose verifier task died with the process or lost its
/// database round trip. Replays are bounded at 60 s and outlive their request,
/// so a row pending for minutes has no live owner; storing the terminal state
/// keeps `candidates` free of stranded rows after a crash.
pub async fn reap_stale_pending(pool: &PgPool, max_age: Duration) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        "UPDATE candidates
            SET status = 'rejected',
                reason = COALESCE(reason, 'verification_abandoned'),
                updated_at = now()
          WHERE status = 'pending'
            AND updated_at < now() - make_interval(secs => $1)",
    )
    .bind(max_age.as_secs_f64())
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Spawn the pending-candidate reaper for a database-backed gateway.
pub fn spawn_pending_reaper(pool: PgPool) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(PENDING_REAP_INTERVAL_SECS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            match reap_stale_pending(&pool, Duration::from_secs(PENDING_REAP_AFTER_SECS)).await {
                Ok(0) => {}
                Ok(count) => tracing::warn!(count, "rejected abandoned pending candidates"),
                Err(error) => tracing::warn!(%error, "failed to reap pending candidates"),
            }
        }
    });
}

fn saturating_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

async fn pool_summary(State(state): State<GatewayState>) -> Json<PoolSummary> {
    if state.database.is_some() {
        if let Some(snapshot) = state.live_snapshot().await {
            return Json(PoolSummary {
                mode: if snapshot.stale { "stale" } else { "live" }.to_owned(),
                epoch: snapshot.epoch,
                tick: snapshot.tick,
                stale: snapshot.stale,
                last_success_at: Some(snapshot.last_success_at.to_rfc3339()),
                age_secs: Some(snapshot.age_secs),
                counters_source: "database".to_owned(),
                workers_online: snapshot.workers_online,
                leases_active: snapshot.leases_active,
                candidates_verified: snapshot.candidates_verified,
                seats: Seats {
                    target: SEATS_TARGET,
                    active: snapshot.qualified,
                    known: snapshot.qualified.is_some(),
                },
                fees: Fees {
                    pool_percent: POOL_FEE_PERCENT,
                    provider_percent: PROVIDER_FEE_PERCENT,
                },
            });
        }
        // The database is configured but no indexed snapshot is available.
        // Never fall back to in-memory demo counters in this mode.
        return Json(PoolSummary {
            mode: "demo".to_owned(),
            epoch: 0,
            tick: 0,
            stale: false,
            last_success_at: None,
            age_secs: None,
            counters_source: "database".to_owned(),
            workers_online: 0,
            leases_active: 0,
            candidates_verified: 0,
            seats: Seats {
                target: SEATS_TARGET,
                active: None,
                known: false,
            },
            fees: Fees {
                pool_percent: POOL_FEE_PERCENT,
                provider_percent: PROVIDER_FEE_PERCENT,
            },
        });
    }

    let (epoch, tick, workers_online, leases_active, candidates_verified) = {
        let inner = state.read();
        let leases_active = inner
            .leases
            .values()
            .filter(|record| record.lease.expires_at_tick > inner.tick)
            .count() as u64;
        (
            inner.epoch,
            inner.tick,
            inner.workers.len() as u64,
            leases_active,
            inner.candidates_verified,
        )
    };
    Json(PoolSummary {
        mode: "demo".to_owned(),
        epoch,
        tick,
        stale: false,
        last_success_at: None,
        age_secs: None,
        counters_source: "in_memory_demo".to_owned(),
        workers_online,
        leases_active,
        candidates_verified,
        seats: Seats {
            target: SEATS_TARGET,
            active: None,
            known: false,
        },
        fees: Fees {
            pool_percent: POOL_FEE_PERCENT,
            provider_percent: PROVIDER_FEE_PERCENT,
        },
    })
}

/// Scheduler URL and bearer token, from `SCHEDULER_URL`/`SCHEDULER_TOKEN`.
/// Both are required; the token never reaches the client.
pub fn scheduler_from_env() -> Option<(String, String)> {
    let url = env::var("SCHEDULER_URL").ok()?;
    let token = env::var("SCHEDULER_TOKEN").ok()?;
    let url = url.trim().to_owned();
    let token = token.trim().to_owned();
    if url.is_empty() || token.is_empty() {
        return None;
    }
    Some((url, token))
}

/// Verifier base URL, from `VERIFIER_URL`.
pub fn verifier_from_env() -> Option<String> {
    env::var("VERIFIER_URL")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Verifier admission limits, from `GATEWAY_VERIFIER_SLOTS` (default: one per
/// core) and `GATEWAY_VERIFIER_QUEUE_WAIT_MS` (default 1 s).
pub fn verifier_limits_from_env() -> (usize, Duration) {
    let slots = env_u64("GATEWAY_VERIFIER_SLOTS")
        .map(|value| value as usize)
        .filter(|value| *value > 0)
        .unwrap_or_else(default_verifier_slots);
    let wait = env_u64("GATEWAY_VERIFIER_QUEUE_WAIT_MS").unwrap_or(DEFAULT_VERIFIER_QUEUE_WAIT_MS);
    (slots, Duration::from_millis(wait))
}

/// In-flight frames per WebSocket session, from `GATEWAY_WS_INFLIGHT`.
pub fn ws_inflight_from_env() -> usize {
    env_u64("GATEWAY_WS_INFLIGHT")
        .map(|value| value as usize)
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_WS_INFLIGHT)
}

/// Build the gateway's Postgres pool. `GATEWAY_DB_MAX_CONNECTIONS` and
/// `GATEWAY_DB_ACQUIRE_TIMEOUT_MS` override the defaults; the connect stays
/// lazy so a database outage does not stop the process from booting.
pub fn database_pool(database_url: &str) -> Result<PgPool, sqlx::Error> {
    let max_connections = env_u64("GATEWAY_DB_MAX_CONNECTIONS")
        .map(|value| value.clamp(1, 100) as u32)
        .unwrap_or(DEFAULT_DB_MAX_CONNECTIONS);
    let acquire_timeout =
        env_u64("GATEWAY_DB_ACQUIRE_TIMEOUT_MS").unwrap_or(DEFAULT_DB_ACQUIRE_TIMEOUT_MS);
    PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_millis(acquire_timeout))
        .connect_lazy(database_url)
}

/// Staleness window for the gateway summary, from `GATEWAY_STALENESS_SECS`.
pub fn staleness_from_env() -> Duration {
    match env::var("GATEWAY_STALENESS_SECS") {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse()
            .map(Duration::from_secs)
            .unwrap_or_else(|_| Duration::from_secs(DEFAULT_STALENESS_SECS)),
        _ => Duration::from_secs(DEFAULT_STALENESS_SECS),
    }
}

async fn governance_proposals() -> Json<glyph_pool_protocol::GovernanceProposals> {
    Json(glyph_pool_protocol::GovernanceProposals {
        proposals: Vec::new(),
    })
}

fn validate_candidate(inner: &Inner, payload: &CandidateSubmitRequest) -> Option<&'static str> {
    let record = match inner.leases.get(&payload.lease_id) {
        Some(record) => record,
        None => return Some("lease_not_found"),
    };
    if record.worker_id != payload.worker_id {
        return Some("lease_worker_mismatch");
    }
    if record.lease.expires_at_tick <= inner.tick {
        return Some("lease_expired");
    }
    let nonce_end = record
        .lease
        .nonce_start
        .saturating_add(record.lease.nonce_count);
    if payload.nonce < record.lease.nonce_start || payload.nonce >= nonce_end {
        return Some("nonce_out_of_range");
    }
    if payload.score == 0 {
        return Some("score_not_positive");
    }
    if !is_hex(&payload.payload_hash) {
        return Some("invalid_payload_hash");
    }
    None
}

async fn authenticate(
    state: &GatewayState,
    headers: &HeaderMap,
) -> Result<AuthenticatedWorker, Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer_token)
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "missing_bearer_token"))?;

    if let Some(database) = state.database.as_ref() {
        let token_hash = sha256_hex(token);
        let row = sqlx::query(
            "UPDATE workers SET last_seen_at = now()
              WHERE token_hash = $1 AND status = 'active'
              RETURNING id, worker_id",
        )
        .bind(&token_hash)
        .fetch_optional(&database.pool)
        .await
        .map_err(|error| {
            tracing::warn!(%error, "worker authentication query failed");
            api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
        })?;
        let Some(row) = row else {
            return Err(api_error(StatusCode::UNAUTHORIZED, "invalid_token"));
        };
        let worker_id: String = row.try_get("worker_id").map_err(|error| {
            tracing::warn!(%error, "worker authentication row is malformed");
            api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
        })?;
        let worker_uuid: Uuid = row.try_get("id").map_err(|error| {
            tracing::warn!(%error, "worker authentication row is malformed");
            api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
        })?;
        return Ok(AuthenticatedWorker {
            worker_id,
            worker_key: token_hash,
            worker_uuid: Some(worker_uuid),
        });
    }

    let worker_id = state
        .read()
        .tokens
        .get(token)
        .cloned()
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "invalid_token"))?;
    Ok(AuthenticatedWorker {
        worker_id,
        worker_key: token.to_owned(),
        worker_uuid: None,
    })
}

fn parse_bearer_token(value: &str) -> Option<&str> {
    let mut parts = value.split_whitespace();
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    parts.next().filter(|token| !token.is_empty())
}

fn hex32(value: &str) -> Option<[u8; 32]> {
    if !is_hex_32(value) {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks(2).enumerate() {
        out[index] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

fn is_hex(value: &str) -> bool {
    !value.is_empty()
        && value.len().is_multiple_of(2)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod verdict_tests {
    use super::{validate_nonce_range, CandidateSubmitRequest, Lease, VerifierVerdict};
    use glyph_pool_protocol::LeaseTask;

    fn lease_with(task_nonce: &str, nonce_count: u64) -> Lease {
        Lease {
            lease_id: "l_1".to_owned(),
            identity: "ID-1".to_owned(),
            epoch: 242,
            anchor_tick: 1000,
            nonce_start: 0,
            nonce_count,
            task_hash: "ab".repeat(32),
            expires_at_tick: 1010,
            parent_tick: 0,
            parent_index: u32::MAX as u64,
            task: Some(Box::new(LeaseTask {
                mining_seed: "11".repeat(32),
                public_key: "22".repeat(32),
                nonce: task_nonce.to_owned(),
                anchor: "33".repeat(32),
                targets: "00".repeat(8828),
                advance_threshold: 3504,
                population_threshold: 1024,
                solution_threshold: 4350,
                shift_limit: 68,
                parent_ann: None,
                parent_shift: None,
                parent_score: None,
                search_plan: None,
            })),
        }
    }

    fn payload(nonce: u64, nonce_hex: &str) -> CandidateSubmitRequest {
        CandidateSubmitRequest {
            lease_id: "l_1".to_owned(),
            worker_id: "w_1".to_owned(),
            nonce,
            score: 4350,
            payload_hash: "ab".repeat(32),
            nonce_hex: Some(nonce_hex.to_owned()),
            child_ann_hash: Some("275faa40".to_owned()),
        }
    }

    #[test]
    fn below_floor_verdict_is_not_submit_safe() {
        let verdict = VerifierVerdict {
            accepted: true,
            admissible: false,
            reason: Some("S_OK".to_owned()),
            raw: serde_json::Value::Null,
        };
        assert!(!verdict.submit_safe());
        assert_eq!(
            verdict.into_response("c_1".to_owned()).reason.as_deref(),
            Some("not_admissible")
        );
    }

    #[test]
    fn single_nonce_lease_accepts_only_the_exact_base_at_offset_zero() {
        // Older leases pack the whole nonce, including a non-zero tail.
        let base = "01".repeat(32);
        let lease = lease_with(&base, 1);
        assert!(validate_nonce_range(&lease, &payload(0, &base)).is_ok());
        let other = "02".repeat(32);
        assert_eq!(
            validate_nonce_range(&lease, &payload(0, &other)),
            Err("nonce_out_of_range")
        );
        assert_eq!(
            validate_nonce_range(&lease, &payload(1, &base)),
            Err("nonce_out_of_range")
        );
    }

    #[test]
    fn multi_nonce_lease_requires_zero_base_tail_and_offset_in_range() {
        let base = format!("0121{}", "00".repeat(30));
        let lease = lease_with(&base, 2);
        let offset_one = format!("0121{}{:016x}", "00".repeat(22), 1);
        assert!(validate_nonce_range(&lease, &payload(1, &offset_one)).is_ok());
        // Offset must match the payload nonce and stay below nonce_count.
        assert_eq!(
            validate_nonce_range(&lease, &payload(2, &offset_one)),
            Err("nonce_out_of_range")
        );
        let offset_two = format!("0121{}{:016x}", "00".repeat(22), 2);
        assert_eq!(
            validate_nonce_range(&lease, &payload(2, &offset_two)),
            Err("nonce_out_of_range")
        );
        // A non-zero base tail is not a multi-nonce base.
        let tailed = format!("0121{}{:016x}", "00".repeat(22), 5);
        let tailed_lease = lease_with(&tailed, 2);
        let tailed_offset = format!("0121{}{:016x}", "00".repeat(22), 6);
        assert_eq!(
            validate_nonce_range(&tailed_lease, &payload(6, &tailed_offset)),
            Err("nonce_out_of_range")
        );
    }
}

fn is_hex_32(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn api_error(status: StatusCode, error: &str) -> Response {
    (
        status,
        Json(ErrorResponse {
            error: error.to_owned(),
        }),
    )
        .into_response()
}

/// A retryable service error. `Retry-After` tells a client that does not back
/// off on its own when the same candidate may be attempted again.
fn api_error_retry(status: StatusCode, error: &str, retry_after_secs: u64) -> Response {
    let mut response = api_error(status, error);
    if let Ok(value) = header::HeaderValue::from_str(&retry_after_secs.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn task_hash(sequence: u64, epoch: u64, anchor_tick: u64) -> String {
    let first = mix(sequence ^ 0x9e37_79b9_7f4a_7c15);
    let second = mix(epoch.rotate_left(17) ^ first);
    let third = mix(anchor_tick.rotate_left(31) ^ second);
    let fourth = mix(sequence.wrapping_add(third));
    format!("{first:016x}{second:016x}{third:016x}{fourth:016x}")
}

fn mix(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests;
