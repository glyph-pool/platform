//! Gateway service for the Glyph Pool control plane.
//!
//! The scaffold keeps all state in memory. Tokens are stored in plaintext so
//! the demo flow works without a database; that is explicitly demo-only and
//! must be replaced by a token hash before any real deployment.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use glyph_pool_common::{Counter, Metrics};
use glyph_pool_protocol::{
    CandidateStatus, CandidateSubmitRequest, CandidateSubmitResponse, ErrorResponse, Fees, Lease,
    LeasePullRequest, LeasePullResponse, PoolSummary, Seats, WorkerRegisterRequest,
    WorkerRegisterResponse,
};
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

const LEASE_NONCE_COUNT: u64 = 1_000;
const LEASE_TTL_TICKS: u64 = 120;
const NONCE_STRIDE: u64 = 1_000_000;
const MAX_NAME_CHARS: usize = 128;

/// Cloneable in-memory gateway state.
#[derive(Clone)]
pub struct GatewayState {
    inner: Arc<RwLock<Inner>>,
    workers_registered: Counter,
    leases_pulled: Counter,
    candidates_accepted: Counter,
    candidates_rejected: Counter,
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

struct LeaseRecord {
    worker_id: String,
    lease: Lease,
}

impl GatewayState {
    /// Create empty state and register its counters on `metrics`.
    pub fn new(metrics: Metrics) -> Self {
        Self {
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
    let worker_id = match authenticate(&state, &headers) {
        Ok(worker_id) => worker_id,
        Err(response) => return response,
    };
    if worker_id != payload.worker_id {
        return api_error(StatusCode::FORBIDDEN, "worker_mismatch");
    }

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

async fn pool_summary(State(state): State<GatewayState>) -> Json<PoolSummary> {
    let inner = state.read();
    let leases_active = inner
        .leases
        .values()
        .filter(|record| record.lease.expires_at_tick > inner.tick)
        .count() as u64;
    Json(PoolSummary {
        mode: "demo".to_owned(),
        epoch: inner.epoch,
        tick: inner.tick,
        workers_online: inner.workers.len() as u64,
        leases_active,
        candidates_verified: inner.candidates_verified,
        seats: Seats {
            target: SEATS_TARGET,
            active: 0,
        },
        fees: Fees {
            pool_percent: POOL_FEE_PERCENT,
            provider_percent: PROVIDER_FEE_PERCENT,
        },
    })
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

fn is_hex(value: &str) -> bool {
    !value.is_empty()
        && value.len().is_multiple_of(2)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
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
