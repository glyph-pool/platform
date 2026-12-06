//! QLI/Jetski-compatible external miner adapter.
//!
//! The service accepts the public clients' JSON-over-WebSocket auth, task and
//! solution messages, then translates them onto the pool's internal worker
//! contract: register a worker, pull one lease, submit one candidate. It is an
//! adapter, not a second scheduler: leases, verification, nonce admission and
//! accounting remain authoritative in the gateway.
//!
//! Limits are process-local and fail closed: bounded message size, per-session
//! message/submit token buckets, connection/token caps, bounded auth attempts,
//! a bounded idempotency cache for replayed submissions, and per-task submit
//! caps. See `config` for the environment overrides.

pub mod config;
pub mod gateway;
pub mod limits;
pub mod protocol;

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Instant,
};

use axum::{
    extract::{
        ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use glyph_pool_common::{Counter, Metrics};
use glyph_pool_protocol::{CandidateStatus, CandidateSubmitRequest, Lease};
use sha2::{Digest, Sha256};

use crate::{
    config::Config,
    gateway::GatewayClient,
    limits::{CachedVerdict, KeyedFlight, ReplayCache, SessionGuard, SessionRegistry, TokenBucket},
    protocol::{AuthRequest, SubmitRequest},
};

type ReplayKey = (String, String);

/// Mutable process state shared by every WebSocket session.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub gateway: GatewayClient,
    pub sessions: SessionRegistry,
    replay: Arc<Mutex<ReplayCache<ReplayKey>>>,
    flights: KeyedFlight,
    workers: WorkerCache,
    pub metrics: Metrics,
    counters: Counters,
}

#[derive(Clone)]
struct Counters {
    sessions_rejected: Counter,
    auth_ok: Counter,
    auth_failed: Counter,
    messages: Counter,
    rate_limited: Counter,
    lease_pulls: Counter,
    tasks_served: Counter,
    tasks_unavailable: Counter,
    submits: Counter,
    submits_accepted: Counter,
    submits_rejected: Counter,
    submits_replayed: Counter,
    unsupported_messages: Counter,
    backend_errors: Counter,
}

impl Counters {
    fn new(metrics: &Metrics) -> Self {
        Self {
            sessions_rejected: metrics.counter("pool_wire_sessions_rejected"),
            auth_ok: metrics.counter("pool_wire_auth_ok"),
            auth_failed: metrics.counter("pool_wire_auth_failed"),
            messages: metrics.counter("pool_wire_messages"),
            rate_limited: metrics.counter("pool_wire_rate_limited"),
            lease_pulls: metrics.counter("pool_wire_lease_pulls"),
            tasks_served: metrics.counter("pool_wire_tasks_served"),
            tasks_unavailable: metrics.counter("pool_wire_tasks_unavailable"),
            submits: metrics.counter("pool_wire_submits"),
            submits_accepted: metrics.counter("pool_wire_submits_accepted"),
            submits_rejected: metrics.counter("pool_wire_submits_rejected"),
            submits_replayed: metrics.counter("pool_wire_submits_replayed"),
            unsupported_messages: metrics.counter("pool_wire_unsupported_messages"),
            backend_errors: metrics.counter("pool_wire_backend_errors"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct WorkerCredential {
    pub worker_id: String,
    pub token: String,
}

#[derive(Clone)]
struct WorkerCache {
    inner: Arc<Mutex<HashMap<String, WorkerCredential>>>,
    capacity: usize,
}

impl WorkerCache {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            capacity: capacity.max(1),
        }
    }

    fn get(&self, key: &str) -> Option<WorkerCredential> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(key)
            .cloned()
    }

    /// Cache an internal worker registration. A full cache keeps serving the
    /// current session but re-registers on the next one instead of evicting a
    /// credential another session may still be using.
    fn insert(&self, key: String, worker: WorkerCredential) -> bool {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.len() >= self.capacity {
            return false;
        }
        inner.insert(key, worker);
        true
    }
}

impl AppState {
    pub fn new(config: Config, metrics: Metrics) -> anyhow::Result<Self> {
        config.validate()?;
        let gateway = GatewayClient::new(
            &config.gateway_url,
            config.http_timeout,
            config.max_backend_bytes,
        )?;
        let sessions = SessionRegistry::new(
            config.max_sessions,
            config.max_sessions_per_ip,
            config.max_sessions_per_token,
        );
        let replay = Arc::new(Mutex::new(ReplayCache::new(
            config.replay_capacity,
            config.replay_ttl,
        )));
        let workers = WorkerCache::new(config.max_cached_workers);
        let counters = Counters::new(&metrics);
        Ok(Self {
            config: Arc::new(config),
            gateway,
            sessions,
            replay,
            flights: KeyedFlight::default(),
            workers,
            metrics,
            counters,
        })
    }
}

/// Build the compatibility router. `/ws` is the documented endpoint; the
/// flavor-prefixed paths are aliases so an operator can point either client
/// at a distinct hostname without changing its wire behavior.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/ws", get(ws_entry))
        .route("/v1/ws", get(ws_entry))
        .route("/qli/ws", get(ws_entry))
        .route("/jetski/ws", get(ws_entry))
        .with_state(state)
}

async fn ws_entry(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let ip = client_ip(&headers, state.config.trust_proxy);
    let guard = match state.sessions.try_open(ip.as_deref()) {
        Some(guard) => guard,
        None => {
            state.counters.sessions_rejected.inc();
            return (StatusCode::SERVICE_UNAVAILABLE, "connection limit reached").into_response();
        }
    };
    ws.max_message_size(state.config.max_message_bytes)
        .max_frame_size(state.config.max_message_bytes)
        .on_upgrade(move |socket| session(state, socket, guard))
}

fn client_ip(headers: &HeaderMap, trust_proxy: bool) -> Option<String> {
    if !trust_proxy {
        return None;
    }
    for name in ["x-forwarded-for", "x-real-ip"] {
        if let Some(value) = headers.get(name).and_then(|value| value.to_str().ok()) {
            let first = value.split(',').next().unwrap_or("").trim();
            if !first.is_empty() && first.len() <= 64 {
                return Some(first.to_owned());
            }
        }
    }
    None
}

struct Session {
    guard: SessionGuard,
    auth: Option<Arc<AuthContext>>,
    auth_attempts: u32,
    rate: TokenBucket,
    submit_rate: TokenBucket,
    tasks: TaskCache,
    last_task_pull: Option<Instant>,
}

struct AuthContext {
    token_key: String,
    worker_id: String,
    worker_token: String,
}

async fn session(state: AppState, mut socket: WebSocket, guard: SessionGuard) {
    let now = Instant::now();
    let mut session = Session {
        guard,
        auth: None,
        auth_attempts: 0,
        rate: TokenBucket::new(
            state.config.message_burst,
            state.config.messages_per_sec,
            now,
        ),
        submit_rate: TokenBucket::new(state.config.submit_burst, state.config.submits_per_sec, now),
        tasks: TaskCache::new(4),
        last_task_pull: None,
    };
    let auth_deadline = tokio::time::Instant::now() + state.config.auth_timeout;

    loop {
        let received = if session.auth.is_none() {
            match tokio::time::timeout_at(auth_deadline, socket.recv()).await {
                Ok(value) => value,
                Err(_) => {
                    close(&mut socket, close_code::POLICY, "auth timeout").await;
                    break;
                }
            }
        } else {
            socket.recv().await
        };
        let Some(Ok(message)) = received else {
            break;
        };
        match message {
            Message::Text(text) => {
                let now = Instant::now();
                if !session.rate.take(now) {
                    state.counters.rate_limited.inc();
                    close(&mut socket, close_code::AGAIN, "message rate limit").await;
                    break;
                }
                state.counters.messages.inc();
                if !session.on_text(&state, &text, &mut socket).await {
                    break;
                }
            }
            Message::Binary(_) => {
                close(&mut socket, close_code::UNSUPPORTED, "text frames only").await;
                break;
            }
            Message::Close(_) => break,
            // axum answers client pings automatically.
            Message::Ping(_) | Message::Pong(_) => {}
        }
    }
}

impl Session {
    async fn on_text(&mut self, state: &AppState, text: &str, socket: &mut WebSocket) -> bool {
        if text.len() > state.config.max_message_bytes {
            close(socket, close_code::SIZE, "message too large").await;
            return false;
        }
        let value: serde_json::Value = match serde_json::from_str(text) {
            Ok(value) => value,
            Err(_) => {
                close(socket, close_code::INVALID, "invalid JSON").await;
                return false;
            }
        };
        let Some(message_type) = protocol::message_type(&value) else {
            state.counters.unsupported_messages.inc();
            return true;
        };

        if self.auth.is_none() {
            if message_type != protocol::MSG_AUTH {
                self.auth_attempts += 1;
                state.counters.auth_failed.inc();
                if !send_text(socket, protocol::auth_failure("authenticate first")).await {
                    return false;
                }
                if self.auth_attempts >= state.config.auth_attempts {
                    close(socket, close_code::POLICY, "authentication failed").await;
                    return false;
                }
                return true;
            }
            return self.authenticate(state, &value, socket).await;
        }

        match message_type {
            protocol::MSG_AUTH => {
                let _ = send_text(socket, protocol::auth_failure("already authenticated")).await;
                true
            }
            protocol::MSG_TASK_REQUEST => {
                self.handle_task(state, socket).await;
                true
            }
            protocol::MSG_SUBMIT => {
                self.handle_submit(state, &value, socket).await;
                true
            }
            // Reports are accepted but not translated: the internal worker
            // contract has no share/hashrate report.
            protocol::MSG_KEEP_ALIVE | protocol::MSG_REPORT => true,
            protocol::MSG_WORKER_REQUEST
            | protocol::MSG_ANT_TUNNEL
            | protocol::MSG_WORKER_RESPONSE
            | protocol::MSG_ANT_TUNNEL_RESPONSE => {
                state.counters.unsupported_messages.inc();
                tracing::debug!(message_type, "unsupported external message ignored");
                true
            }
            _ => {
                state.counters.unsupported_messages.inc();
                true
            }
        }
    }

    async fn authenticate(
        &mut self,
        state: &AppState,
        value: &serde_json::Value,
        socket: &mut WebSocket,
    ) -> bool {
        match self.try_authenticate(state, value).await {
            Ok(auth) => {
                let worker_id = auth.worker_id.clone();
                let token_prefix: String = auth.token_key.chars().take(12).collect();
                self.auth = Some(Arc::new(auth));
                state.counters.auth_ok.inc();
                tracing::info!(
                    %worker_id,
                    token_prefix,
                    "external miner authenticated through pool-wire"
                );
                send_text(socket, protocol::auth_success(&worker_id, 0)).await
            }
            Err(reason) => {
                self.auth_attempts += 1;
                state.counters.auth_failed.inc();
                tracing::debug!(
                    reason,
                    attempts = self.auth_attempts,
                    "external authentication rejected"
                );
                if !send_text(socket, protocol::auth_failure(reason)).await {
                    return false;
                }
                if self.auth_attempts >= state.config.auth_attempts {
                    close(socket, close_code::POLICY, "authentication failed").await;
                    return false;
                }
                true
            }
        }
    }

    async fn try_authenticate(
        &mut self,
        state: &AppState,
        value: &serde_json::Value,
    ) -> Result<AuthContext, &'static str> {
        let auth: AuthRequest =
            serde_json::from_value(value.clone()).map_err(|_| "invalid_auth")?;
        if !auth_fields_within_limits(&auth) {
            return Err("invalid_auth_fields");
        }
        let token = auth
            .token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .ok_or("missing_token")?;
        let token_key = state
            .config
            .tokens
            .authorize(token)
            .ok_or("invalid_token")?;
        let device = auth
            .device_id
            .as_deref()
            .or(auth.alias.as_deref())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("default");
        if device.chars().count() > 128 {
            return Err("invalid_device");
        }
        let worker = self.worker_for(state, &token_key, device, &auth).await?;
        if !state
            .sessions
            .bind_token(&mut self.guard, token_key.clone())
        {
            return Err("too_many_sessions");
        }
        Ok(AuthContext {
            token_key,
            worker_id: worker.worker_id,
            worker_token: worker.token,
        })
    }

    async fn worker_for(
        &self,
        state: &AppState,
        token_key: &str,
        device: &str,
        auth: &AuthRequest,
    ) -> Result<WorkerCredential, &'static str> {
        let key = format!("{token_key}:{device}");
        if let Some(worker) = state.workers.get(&key) {
            return Ok(worker);
        }
        let label = sanitize_label(device);
        let name = format!("pool-wire:{}", truncate_chars(&label, 116));
        let version = auth
            .version
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("external");
        let version = truncate_chars(version, 64);
        let response = match state.gateway.register(&name, &version).await {
            Ok(response) => response,
            Err(error) => {
                state.counters.backend_errors.inc();
                tracing::warn!(%error, "internal worker registration failed");
                return Err("backend_unavailable");
            }
        };
        let worker = WorkerCredential {
            worker_id: response.worker_id,
            token: response.token,
        };
        if !state.workers.insert(key, worker.clone()) {
            tracing::warn!("worker cache is full; registration will repeat next session");
        }
        Ok(worker)
    }

    async fn handle_task(&mut self, state: &AppState, socket: &mut WebSocket) {
        let Some(auth) = self.auth.clone() else {
            return;
        };
        let now = Instant::now();
        if let Some(last) = self.last_task_pull {
            if now.saturating_duration_since(last) < state.config.task_min_interval {
                let frame = self
                    .tasks
                    .current()
                    .map(|task| task.frame(state.config.max_keep_seconds))
                    .unwrap_or_else(protocol::empty_task);
                let _ = send_text(socket, frame).await;
                return;
            }
        }
        self.last_task_pull = Some(now);
        // The QLI/Jetski task schema carries no nonce-prefix field, so the
        // external miner chooses its own nonce. The gateway remains the
        // authority on nonce admission.
        state.counters.lease_pulls.inc();
        match state
            .gateway
            .pull(&auth.worker_id, &auth.worker_token)
            .await
        {
            Ok(Some(lease)) => match ServedTask::from_lease(lease) {
                Ok(task) => {
                    state.counters.tasks_served.inc();
                    let frame = task.frame(state.config.max_keep_seconds);
                    self.tasks.push(task);
                    let _ = send_text(socket, frame).await;
                }
                Err(reason) => {
                    state.counters.tasks_unavailable.inc();
                    tracing::warn!(
                        reason,
                        "internal lease cannot be represented as a QLI/Jetski task"
                    );
                    let _ = send_text(socket, protocol::empty_task()).await;
                }
            },
            Ok(None) => {
                state.counters.tasks_unavailable.inc();
                let _ = send_text(socket, protocol::empty_task()).await;
            }
            Err(error) => {
                state.counters.backend_errors.inc();
                state.counters.tasks_unavailable.inc();
                tracing::warn!(%error, "internal lease pull failed");
                let _ = send_text(socket, protocol::empty_task()).await;
            }
        }
    }

    async fn handle_submit(
        &mut self,
        state: &AppState,
        value: &serde_json::Value,
        socket: &mut WebSocket,
    ) {
        let Some(auth) = self.auth.clone() else {
            return;
        };
        if !self.submit_rate.take(Instant::now()) {
            state.counters.rate_limited.inc();
            close(socket, close_code::AGAIN, "submit rate limit").await;
            return;
        }
        state.counters.submits.inc();

        let body: SubmitRequest = match serde_json::from_value(value.clone()) {
            Ok(body) => body,
            Err(_) => {
                reject_local(state, socket, None, None, "invalid_submission").await;
                return;
            }
        };
        let epoch = body
            .epoch
            .and_then(|epoch| u64::try_from(epoch).ok())
            .unwrap_or(0);
        let Some(solution) = body.solution.as_ref().and_then(protocol::decode_bytes32) else {
            reject_local(state, socket, Some(epoch), None, "invalid_solution").await;
            return;
        };
        let Some(public_key) = body.public_key.as_ref().and_then(protocol::decode_bytes32) else {
            reject_local(
                state,
                socket,
                Some(epoch),
                Some(&solution),
                "invalid_public_key",
            )
            .await;
            return;
        };
        let Some(seed) = body
            .random_mining_seed
            .as_ref()
            .and_then(protocol::parse_seed)
        else {
            reject_local(state, socket, Some(epoch), Some(&solution), "invalid_seed").await;
            return;
        };
        let public_key_hex = protocol::hex(&public_key);
        let seed_hex = protocol::hex(&seed);
        let nonce_hex = protocol::hex(&solution);

        let lease_id = {
            let Some(task) = self.tasks.find_mut(epoch, &public_key_hex, &seed_hex) else {
                reject_local(state, socket, Some(epoch), Some(&solution), "stale_task").await;
                return;
            };
            task.lease_id.clone()
        };

        let key = (lease_id.clone(), nonce_hex.clone());
        if let Some(verdict) = replay_lookup(state, &key) {
            state.counters.submits_replayed.inc();
            send_verdict(socket, epoch, Some(&solution), &verdict).await;
            return;
        }

        let _flight = state
            .flights
            .acquire(format!("{lease_id}:{nonce_hex}"))
            .await;
        if let Some(verdict) = replay_lookup(state, &key) {
            state.counters.submits_replayed.inc();
            send_verdict(socket, epoch, Some(&solution), &verdict).await;
            return;
        }

        {
            let Some(task) = self.tasks.find_mut(epoch, &public_key_hex, &seed_hex) else {
                reject_local(state, socket, Some(epoch), Some(&solution), "stale_task").await;
                return;
            };
            if task.submitted >= state.config.max_submits_per_task {
                reject_local(
                    state,
                    socket,
                    Some(epoch),
                    Some(&solution),
                    "submission_limit",
                )
                .await;
                return;
            }
            task.submitted += 1;
        }

        // Forward the external nonce byte-for-byte. Rewriting it into the
        // internal lease's reserved tail would change the trainer's work and
        // invalidate its score; the gateway's nonce admission is authoritative
        // and may reject a nonce outside the lease's reservation.
        let score = body
            .score
            .as_ref()
            .and_then(|value| protocol::value_u64(Some(value)))
            .unwrap_or(0);
        let nonce = u64::from_be_bytes(solution[24..].try_into().expect("eight-byte tail"));
        let request = CandidateSubmitRequest {
            lease_id: lease_id.clone(),
            worker_id: auth.worker_id.clone(),
            nonce,
            score,
            payload_hash: payload_hash(&lease_id, &solution, score),
            nonce_hex: Some(nonce_hex.clone()),
            child_ann_hash: None,
        };

        match state.gateway.submit(&auth.worker_token, &request).await {
            Ok(response) => {
                let verdict = match response.status {
                    CandidateStatus::Accepted => CachedVerdict {
                        accepted: true,
                        submission_id: Some(response.candidate_id),
                        reason: None,
                    },
                    CandidateStatus::Rejected => CachedVerdict {
                        accepted: false,
                        submission_id: Some(response.candidate_id),
                        reason: response.reason.or_else(|| Some("rejected".to_owned())),
                    },
                };
                if verdict.accepted {
                    state.counters.submits_accepted.inc();
                } else {
                    state.counters.submits_rejected.inc();
                }
                replay_store(state, key, verdict.clone());
                send_verdict(socket, epoch, Some(&solution), &verdict).await;
            }
            Err(error) => {
                // No verdict: the client retries. A local rejection would be
                // terminal in QLI, and the gateway never recorded this
                // nonce, so the retry is safe.
                state.counters.backend_errors.inc();
                tracing::warn!(
                    %error,
                    %lease_id,
                    nonce = %nonce_hex,
                    "internal candidate submission failed; awaiting client retry"
                );
            }
        }
    }
}

fn replay_lookup(state: &AppState, key: &ReplayKey) -> Option<CachedVerdict> {
    state
        .replay
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(key, Instant::now())
}

fn replay_store(state: &AppState, key: ReplayKey, verdict: CachedVerdict) {
    state
        .replay
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(key, verdict, Instant::now());
}

async fn send_verdict(
    socket: &mut WebSocket,
    epoch: u64,
    solution: Option<&[u8; 32]>,
    verdict: &CachedVerdict,
) {
    if verdict.accepted {
        let id = verdict.submission_id.as_deref().unwrap_or("");
        let _ = send_text(socket, protocol::submit_accepted(id)).await;
    } else {
        let reason = verdict.reason.as_deref().unwrap_or("rejected");
        if let Some(solution) = solution {
            // QLI correlates its local record by nonce; Jetski ignores type 44.
            let _ = send_text(
                socket,
                protocol::submit_rejected_qli(&protocol::b64(solution), reason, epoch),
            )
            .await;
        }
        let _ = send_text(
            socket,
            protocol::submit_rejected(reason, verdict.submission_id.as_deref()),
        )
        .await;
    }
}

async fn reject_local(
    state: &AppState,
    socket: &mut WebSocket,
    epoch: Option<u64>,
    solution: Option<&[u8; 32]>,
    reason: &str,
) {
    state.counters.submits_rejected.inc();
    let verdict = CachedVerdict {
        accepted: false,
        submission_id: None,
        reason: Some(reason.to_owned()),
    };
    send_verdict(socket, epoch.unwrap_or(0), solution, &verdict).await;
}

async fn send_text(socket: &mut WebSocket, text: String) -> bool {
    socket.send(Message::Text(text.into())).await.is_ok()
}

async fn close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await;
}

fn payload_hash(lease_id: &str, nonce: &[u8; 32], score: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"glyph-pool-wire/v1");
    hasher.update(lease_id.as_bytes());
    hasher.update(nonce);
    hasher.update(score.to_be_bytes());
    protocol::hex(&hasher.finalize())
}

fn auth_fields_within_limits(auth: &AuthRequest) -> bool {
    fn within(value: &Option<String>, max: usize) -> bool {
        value
            .as_deref()
            .is_none_or(|value| value.chars().count() <= max)
    }
    within(&auth.token, config::MAX_TOKEN_CHARS)
        && within(&auth.device_id, 128)
        && within(&auth.payout_id, 128)
        && within(&auth.os, 32)
        && within(&auth.version, 64)
        && within(&auth.alias, 128)
        && within(&auth.app_id, 64)
        && within(&auth.cpu_model, 128)
        && within(&auth.gpu_model, 128)
}

fn sanitize_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_control() {
            out.push('_');
        } else {
            out.push(character);
        }
    }
    let out = out.trim().to_owned();
    if out.is_empty() {
        "external".to_owned()
    } else {
        out
    }
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

struct ServedTask {
    lease_id: String,
    epoch: u64,
    identity: String,
    public_key_hex: String,
    public_key_b64: String,
    seed_hex: String,
    miner_hash: String,
    submitted: u64,
}

impl ServedTask {
    fn from_lease(lease: Lease) -> Result<Self, &'static str> {
        let task = lease.task.as_deref().ok_or("lease_without_task")?;
        let seed = protocol::parse_hex32(&task.mining_seed).ok_or("invalid_mining_seed")?;
        let public_key = protocol::parse_hex32(&task.public_key).ok_or("invalid_public_key")?;
        if lease.identity.trim().is_empty() || lease.identity.chars().count() > 128 {
            return Err("invalid_identity");
        }
        Ok(Self {
            lease_id: lease.lease_id,
            epoch: lease.epoch,
            identity: lease.identity,
            public_key_hex: protocol::hex(&public_key),
            public_key_b64: protocol::b64(&public_key),
            seed_hex: protocol::hex(&seed),
            miner_hash: protocol::parse_hex32(lease.task_hash.trim())
                .map(|hash| protocol::b64(&hash))
                .unwrap_or_default(),
            submitted: 0,
        })
    }

    fn frame(&self, max_keep_seconds: u64) -> String {
        protocol::task(
            self.epoch,
            &self.identity,
            &self.public_key_b64,
            &self.seed_hex,
            &self.miner_hash,
            max_keep_seconds,
        )
    }
}

struct TaskCache {
    entries: VecDeque<ServedTask>,
    capacity: usize,
}

impl TaskCache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    fn current(&self) -> Option<&ServedTask> {
        self.entries.back()
    }

    /// A refreshed pull of the same lease keeps the per-task submit counter.
    fn push(&mut self, mut task: ServedTask) {
        if let Some(position) = self
            .entries
            .iter()
            .position(|entry| entry.lease_id == task.lease_id)
        {
            if let Some(existing) = self.entries.remove(position) {
                task.submitted = existing.submitted;
            }
        }
        self.entries.push_back(task);
        while self.entries.len() > self.capacity {
            self.entries.pop_front();
        }
    }

    fn find_mut(
        &mut self,
        epoch: u64,
        public_key_hex: &str,
        seed_hex: &str,
    ) -> Option<&mut ServedTask> {
        self.entries.iter_mut().rev().find(|task| {
            task.epoch == epoch
                && task.public_key_hex == public_key_hex
                && task.seed_hex == seed_hex
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{payload_hash, sanitize_label, truncate_chars};

    #[test]
    fn payload_hash_is_deterministic_and_hex() {
        let nonce = [9u8; 32];
        let first = payload_hash("l_1", &nonce, 42);
        assert_eq!(first, payload_hash("l_1", &nonce, 42));
        assert_eq!(first.len(), 64);
        assert_ne!(first, payload_hash("l_1", &nonce, 43));
    }

    #[test]
    fn labels_are_bounded_and_sanitized() {
        assert_eq!(sanitize_label("  rig\u{0}one  "), "rig_one");
        assert_eq!(sanitize_label("   "), "external");
        assert_eq!(truncate_chars("abcdef", 3), "abc");
    }
}
