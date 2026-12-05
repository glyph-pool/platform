//! Gateway service for the Glyph Pool control plane.
//!
//! The scaffold keeps all state in memory. Tokens are stored in plaintext so
//! the demo flow works without a database; that is explicitly demo-only and
//! must be replaced by a token hash before any real deployment.

use std::{
    collections::{HashMap, HashSet},
    env,
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::Duration,
};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use chrono::Utc;
use glyph_pool_common::{Counter, Metrics};
use glyph_pool_protocol::{
    CandidateStatus, CandidateSubmitRequest, CandidateSubmitResponse, ErrorResponse, Fees, Lease,
    LeaseGrantRequest, LeasePullRequest, LeasePullResponse, PoolSummary, Seats,
    WorkerRegisterRequest, WorkerRegisterResponse,
};
use sqlx::{PgPool, Row};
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

/// Cloneable in-memory gateway state.
#[derive(Clone)]
pub struct GatewayState {
    inner: Arc<RwLock<Inner>>,
    database: Option<DatabaseView>,
    scheduler: Option<SchedulerView>,
    verifier: Option<VerifierView>,
    http: reqwest::Client,
    demo_leases: bool,
    workers_registered: Counter,
    leases_pulled: Counter,
    candidates_accepted: Counter,
    candidates_rejected: Counter,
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
    /// True when the lease came from the scheduler and is verifier-bound.
    scheduler: bool,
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
            http: reqwest::Client::new(),
            demo_leases: true,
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

    /// Route scheduler-issued candidates to the verifier service.
    pub fn with_verifier(mut self, url: impl Into<String>) -> Self {
        self.verifier = Some(VerifierView { url: url.into() });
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
                    (SELECT count(*) FROM dry_run_workers) AS workers_online,
                    (SELECT count(*) FROM dry_run_leases l
                      WHERE l.epoch = c.epoch AND l.expires_at_tick > c.tick) AS leases_active,
                    (SELECT count(*) FROM dry_run_candidates dc
                      JOIN dry_run_leases l ON l.lease_id = dc.lease_id
                      WHERE l.epoch = c.epoch AND dc.verdict = 'accepted') AS candidates_verified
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
                tracing::warn!(%error, "live index unavailable; serving demo summary");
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
        .route("/v1/candidates", post(submit_candidate))
        .route("/v1/pool/summary", get(pool_summary))
        .route("/v1/governance/proposals", get(governance_proposals))
        .with_state(state)
        .layer(CorsLayer::permissive())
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
    if let Some(database) = state.database.as_ref() {
        if let Err(error) = persist_worker(&database.pool, &worker_id, name, version).await {
            tracing::warn!(%error, %worker_id, "failed to persist dry-run worker");
        }
    }
    tracing::info!(%worker_id, %name, %version, "worker registered");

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
    if !state.demo_leases && state.scheduler.is_none() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "leases_not_configured");
    }
    let worker_id = match authenticate(&state, &headers) {
        Ok(worker_id) => worker_id,
        Err(response) => return response,
    };
    if worker_id != payload.worker_id {
        return api_error(StatusCode::FORBIDDEN, "worker_mismatch");
    }
    if payload.max_leases == 0 {
        return api_error(StatusCode::BAD_REQUEST, "max_leases_must_be_positive");
    }

    if let Some(scheduler) = state.scheduler.clone() {
        return pull_from_scheduler(&state, &scheduler, &worker_id).await;
    }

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
            task: None,
        };
        inner.leases.insert(
            lease.lease_id.clone(),
            LeaseRecord {
                worker_id: worker_id.clone(),
                lease: lease.clone(),
                scheduler: false,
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
    let worker_id = match authenticate(&state, &headers) {
        Ok(worker_id) => worker_id,
        Err(response) => return response,
    };
    if worker_id != payload.worker_id {
        return api_error(StatusCode::FORBIDDEN, "worker_mismatch");
    }

    let record = state.read().leases.get(&payload.lease_id).cloned();
    match record {
        Some(record) if record.scheduler => {
            submit_scheduler_candidate(&state, &record, payload).await
        }
        _ => submit_demo_candidate(&state, &worker_id, payload),
    }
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

async fn submit_scheduler_candidate(
    state: &GatewayState,
    record: &LeaseRecord,
    payload: CandidateSubmitRequest,
) -> Response {
    let candidate_id = Uuid::new_v4();
    let candidate_id_text = candidate_id.to_string();

    if let Some(reason) = validate_scheduler_candidate(record, &payload) {
        state.candidates_rejected.inc();
        return rejected_candidate(candidate_id_text, reason);
    }

    let task_nonce = record.lease.task.as_ref().map(|task| task.nonce.as_str());
    let nonce_hex = match payload.nonce_hex.as_deref().or(task_nonce) {
        Some(value) if is_hex_32(value) => value.to_owned(),
        _ => {
            state.candidates_rejected.inc();
            return rejected_candidate(candidate_id_text, "invalid_nonce");
        }
    };
    if let Some(base_nonce) = task_nonce {
        let base = hex32(base_nonce);
        let nonce = hex32(&nonce_hex);
        let valid = match (base, nonce) {
            (Some(base), Some(nonce)) => {
                let expected_offset = payload.nonce;
                nonce[..24] == base[..24]
                    && u64::from_be_bytes(base[24..].try_into().expect("eight-byte tail")) == 0
                    && expected_offset < record.lease.nonce_count
                    && u64::from_be_bytes(nonce[24..].try_into().expect("eight-byte tail"))
                        == expected_offset
            }
            _ => false,
        };
        if !valid {
            state.candidates_rejected.inc();
            return rejected_candidate(candidate_id_text, "nonce_out_of_range");
        }
    }

    let verifier = match state.verifier.as_ref() {
        Some(verifier) => verifier,
        None => return api_error(StatusCode::SERVICE_UNAVAILABLE, "verifier_not_configured"),
    };
    let database = match state.database.as_ref() {
        Some(database) => database,
        None => return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable"),
    };

    let tick = match epoch_tick(&database.pool, record.lease.epoch).await {
        Ok(Some(tick)) => tick,
        Ok(None) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable"),
        Err(error) => {
            tracing::warn!(%error, "failed to read the lease epoch tick");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
    };
    if record.lease.expires_at_tick <= tick {
        state.candidates_rejected.inc();
        return rejected_candidate(candidate_id_text, "lease_expired");
    }

    let inserted = match insert_candidate(
        &database.pool,
        candidate_id,
        &record.lease.lease_id,
        &record.worker_id,
        &payload,
        &nonce_hex,
    )
    .await
    {
        Ok(inserted) => inserted,
        Err(error) => {
            tracing::warn!(%error, "failed to persist dry-run candidate");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
    };
    if !inserted {
        state.candidates_rejected.inc();
        return rejected_candidate(candidate_id_text, "duplicate_candidate");
    }

    let verdict = match call_verifier(
        &state.http,
        verifier,
        &record.lease.lease_id,
        &nonce_hex,
        &payload,
    )
    .await
    {
        Ok(verdict) => verdict,
        Err(code) => {
            // A transient verifier failure must be retryable, so the pending
            // evidence row is dropped instead of poisoning the nonce.
            let _ = delete_candidate(&database.pool, candidate_id).await;
            return api_error(StatusCode::SERVICE_UNAVAILABLE, code);
        }
    };

    if let Err(error) = update_candidate(&database.pool, candidate_id, &verdict).await {
        tracing::warn!(%error, "failed to record the verifier verdict");
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    }

    if verdict.submit_safe() {
        state.candidates_accepted.inc();
        tracing::info!(
            lease_id = %record.lease.lease_id,
            nonce = payload.nonce,
            %candidate_id_text,
            "candidate accepted by verifier"
        );
    } else {
        state.candidates_rejected.inc();
    }
    (
        StatusCode::OK,
        Json(verdict.into_response(candidate_id_text)),
    )
        .into_response()
}

fn validate_scheduler_candidate(
    record: &LeaseRecord,
    payload: &CandidateSubmitRequest,
) -> Option<&'static str> {
    if record.worker_id != payload.worker_id {
        return Some("lease_worker_mismatch");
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

async fn pull_from_scheduler(
    state: &GatewayState,
    scheduler: &SchedulerView,
    worker_id: &str,
) -> Response {
    let url = format!("{}/v1/leases:grant", scheduler.url.trim_end_matches('/'));
    let response = state
        .http
        .post(url)
        .bearer_auth(&scheduler.token)
        .timeout(Duration::from_secs(5))
        .json(&LeaseGrantRequest {
            worker_id: worker_id.to_owned(),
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

    if let Some(database) = state.database.as_ref() {
        if let Err(error) = persist_lease(&database.pool, worker_id, &lease, task).await {
            tracing::warn!(%error, lease_id = %lease.lease_id, "failed to persist lease");
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
        }
    }

    {
        let mut inner = state.write();
        inner.leases.insert(
            lease.lease_id.clone(),
            LeaseRecord {
                worker_id: worker_id.to_owned(),
                lease: lease.clone(),
                scheduler: true,
            },
        );
    }
    state.leases_pulled.inc();
    tracing::info!(%worker_id, lease_id = %lease.lease_id, "lease pulled from scheduler");
    (StatusCode::OK, Json(LeasePullResponse { lease })).into_response()
}

struct VerifierVerdict {
    /// The verifier recomputed matching evidence. This is not the same as
    /// node/submit admissibility.
    accepted: bool,
    /// The frame-0 floor and other admission checks passed.
    admissible: bool,
    reason: Option<String>,
}

impl VerifierVerdict {
    fn submit_safe(&self) -> bool {
        self.accepted && self.admissible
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
                reason: Some(if self.accepted {
                    "not_admissible".to_owned()
                } else {
                    self.reason
                        .unwrap_or_else(|| "verifier_rejected".to_owned())
                }),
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
    payload: &CandidateSubmitRequest,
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
            "claimed_score": payload.score,
            "claimed_ann_hash": payload.child_ann_hash,
        }))
        .send()
        .await
        .map_err(|_| "verifier_unavailable")?;
    let status = response.status();
    let body: Option<VerifierBody> = response.json().await.ok();
    let Some(body) = body else {
        return Err("verifier_unavailable");
    };
    if status.is_success() {
        Ok(VerifierVerdict {
            accepted: body.status == "accepted",
            admissible: body.admissible,
            reason: body.reason,
        })
    } else if status.is_client_error() && body.status == "rejected" {
        Ok(VerifierVerdict {
            accepted: false,
            admissible: false,
            reason: body.reason,
        })
    } else {
        Err("verifier_unavailable")
    }
}

async fn persist_worker(
    pool: &PgPool,
    worker_id: &str,
    name: &str,
    version: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO dry_run_workers (worker_id, name, version)
         VALUES ($1, $2, $3)
         ON CONFLICT (worker_id) DO UPDATE SET
            name = EXCLUDED.name,
            version = EXCLUDED.version",
    )
    .bind(worker_id)
    .bind(name)
    .bind(version)
    .execute(pool)
    .await
    .map(|_| ())
}

async fn persist_lease(
    pool: &PgPool,
    worker_id: &str,
    lease: &Lease,
    task: &glyph_pool_protocol::LeaseTask,
) -> Result<(), sqlx::Error> {
    let task_json = serde_json::to_value(task).map_err(|error| {
        sqlx::Error::Protocol(format!("lease task is not serializable: {error}"))
    })?;
    sqlx::query(
        "INSERT INTO dry_run_leases (
            lease_id, worker_id, identity, epoch, anchor_tick, nonce_start,
            nonce_count, task_hash, expires_at_tick, task
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)
         ON CONFLICT (lease_id) DO NOTHING",
    )
    .bind(&lease.lease_id)
    .bind(worker_id)
    .bind(&lease.identity)
    .bind(saturating_i64(lease.epoch))
    .bind(saturating_i64(lease.anchor_tick))
    .bind(saturating_i64(lease.nonce_start))
    .bind(saturating_i64(lease.nonce_count))
    .bind(&lease.task_hash)
    .bind(saturating_i64(lease.expires_at_tick))
    .bind(task_json)
    .execute(pool)
    .await
    .map(|_| ())
}

async fn epoch_tick(pool: &PgPool, epoch: u64) -> Result<Option<u64>, sqlx::Error> {
    let row = sqlx::query("SELECT tick FROM epoch_contexts WHERE epoch = $1")
        .bind(saturating_i64(epoch))
        .fetch_optional(pool)
        .await?;
    Ok(row
        .and_then(|row| row.try_get::<i64, _>("tick").ok())
        .map(|tick| tick.max(0) as u64))
}

async fn insert_candidate(
    pool: &PgPool,
    candidate_id: Uuid,
    lease_id: &str,
    worker_id: &str,
    payload: &CandidateSubmitRequest,
    nonce_hex: &str,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(
        "INSERT INTO dry_run_candidates (
            candidate_id, lease_id, worker_id, nonce, nonce_hex, score,
            ann_hash, verdict, reason
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',NULL)
         ON CONFLICT (lease_id, nonce) DO NOTHING",
    )
    .bind(candidate_id)
    .bind(lease_id)
    .bind(worker_id)
    .bind(saturating_i64(payload.nonce))
    .bind(nonce_hex)
    .bind(saturating_i64(payload.score))
    .bind(payload.child_ann_hash.as_deref())
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

async fn update_candidate(
    pool: &PgPool,
    candidate_id: Uuid,
    verdict: &VerifierVerdict,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE dry_run_candidates SET verdict = $2, reason = $3
          WHERE candidate_id = $1",
    )
    .bind(candidate_id)
    .bind(if verdict.submit_safe() {
        "accepted"
    } else {
        "rejected"
    })
    .bind(verdict.reason.as_deref())
    .execute(pool)
    .await
    .map(|_| ())
}

async fn delete_candidate(pool: &PgPool, candidate_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM dry_run_candidates WHERE candidate_id = $1")
        .bind(candidate_id)
        .execute(pool)
        .await
        .map(|_| ())
}

fn saturating_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

async fn pool_summary(State(state): State<GatewayState>) -> Json<PoolSummary> {
    let (demo_epoch, demo_tick, workers_online, leases_active, candidates_verified) = {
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

    let live = state.live_snapshot().await;
    let summary = match live {
        Some(snapshot) => {
            // The in-memory worker/lease demo is not a live accounting source.
            // Until the scheduler is DB-backed, live/stale summaries report
            // zero instead of mixing demo counters into live numbers.
            PoolSummary {
                mode: if snapshot.stale { "stale" } else { "live" }.to_owned(),
                epoch: snapshot.epoch,
                tick: snapshot.tick,
                stale: snapshot.stale,
                last_success_at: Some(snapshot.last_success_at.to_rfc3339()),
                age_secs: Some(snapshot.age_secs),
                counters_source: "dry_run_db".to_owned(),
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
            }
        }
        None => PoolSummary {
            mode: "demo".to_owned(),
            epoch: demo_epoch,
            tick: demo_tick,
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
        },
    };
    Json(summary)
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

fn authenticate(state: &GatewayState, headers: &HeaderMap) -> Result<String, Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer_token)
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "missing_bearer_token"))?;
    state
        .read()
        .tokens
        .get(token)
        .cloned()
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "invalid_token"))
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
    use super::VerifierVerdict;

    #[test]
    fn below_floor_verdict_is_not_submit_safe() {
        let verdict = VerifierVerdict {
            accepted: true,
            admissible: false,
            reason: Some("S_OK".to_owned()),
        };
        assert!(!verdict.submit_safe());
        assert_eq!(
            verdict.into_response("c_1".to_owned()).reason.as_deref(),
            Some("not_admissible")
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
