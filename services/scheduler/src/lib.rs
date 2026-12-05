//! Scheduler service: internal Phase 1A lease grant.
//!
//! `POST /v1/leases:grant` selects a fresh indexed epoch, a live hosted
//! identity that should mine for the pool and has a virtual root ANN, plus a
//! valid task/anchor pair, and returns a task-bearing lease. It never writes
//! upstream state. Missing data is a typed 404; a scheduler that cannot read
//! its index is a typed 503.

use std::{
    env,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use glyph_pool_common::{Counter, Metrics};
use glyph_pool_protocol::{ErrorResponse, Lease, LeaseGrantRequest, LeasePullResponse, LeaseTask};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Target samples before the shifted frame: `WINDOW_WIDTH` in the reference
/// walk. A task must carry at least `8760 + shift_limit` target bytes.
pub const WINDOW_WIDTH: usize = 8760;
/// How long an issued lease stays valid, in provider ticks. A multi-nonce
/// batch can take hours on CPU, so the default covers a 512-nonce scan while
/// still staying inside the 15,000-tick anchor freshness window.
pub const LEASE_TTL_TICKS: i64 = 7_200;
/// Default freshness window for the indexed snapshot.
pub const DEFAULT_STALENESS_SECS: u64 = 180;

/// Scheduler configuration read from the environment.
#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    pub database_url: String,
    pub token: String,
    pub staleness: Duration,
    pub nonce_count: u64,
    pub lease_ttl_ticks: i64,
}

impl SchedulerConfig {
    /// Read `DATABASE_URL`, `SCHEDULER_TOKEN` and `SCHEDULER_STALENESS_SECS`.
    pub fn from_env() -> anyhow::Result<Self> {
        let database_url = env::var("DATABASE_URL")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow::anyhow!("DATABASE_URL is required for the scheduler"))?;
        let token = env::var("SCHEDULER_TOKEN")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow::anyhow!("SCHEDULER_TOKEN is required for the scheduler"))?;
        let staleness = env::var("SCHEDULER_STALENESS_SECS")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or_else(|| Duration::from_secs(DEFAULT_STALENESS_SECS));
        let nonce_count = env::var("LEASE_NONCE_COUNT")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(1)
            .clamp(1, 2048);
        let lease_ttl_ticks = env::var("LEASE_TTL_TICKS")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(LEASE_TTL_TICKS)
            .clamp(120, 20_000);
        Ok(Self {
            database_url,
            token,
            staleness,
            nonce_count,
            lease_ttl_ticks,
        })
    }
}

/// Cloneable scheduler state.
#[derive(Clone)]
pub struct SchedulerState {
    pool: PgPool,
    token: Arc<str>,
    staleness: Duration,
    nonce_count: u64,
    lease_ttl_ticks: i64,
    draining: bool,
    counter: Arc<AtomicU64>,
    granted: Counter,
    rejected: Counter,
}

impl SchedulerState {
    /// Create state backed by `pool` and register its counters on `metrics`.
    pub fn new(
        pool: PgPool,
        token: impl Into<String>,
        staleness: Duration,
        metrics: &Metrics,
    ) -> Self {
        Self {
            pool,
            token: Arc::from(token.into().into_boxed_str()),
            staleness,
            nonce_count: 1,
            lease_ttl_ticks: LEASE_TTL_TICKS,
            draining: std::env::var("SCHEDULER_DRAIN")
                .ok()
                .is_some_and(|value| matches!(value.trim(), "1" | "true" | "yes")),
            counter: Arc::new(AtomicU64::new(0)),
            granted: metrics.counter("scheduler_leases_granted"),
            rejected: metrics.counter("scheduler_leases_rejected"),
        }
    }

    /// Set the number of nonces a lease authorises. The worker may pick any
    /// offset in `[0, nonce_count)` from the base nonce.
    pub fn with_nonce_count(mut self, nonce_count: u64) -> Self {
        self.nonce_count = nonce_count.clamp(1, 2048);
        self
    }

    pub fn with_lease_ttl_ticks(mut self, lease_ttl_ticks: i64) -> Self {
        self.lease_ttl_ticks = lease_ttl_ticks.clamp(120, 20_000);
        self
    }
}

/// Build the scheduler router. Standard health routes are added by
/// [`glyph_pool_common::serve_with_metrics`].
pub fn router(state: SchedulerState) -> Router {
    Router::new()
        .route("/v1/scheduler/status", get(status))
        .route("/v1/leases:grant", post(grant))
        .with_state(state)
}

async fn status(State(state): State<SchedulerState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "scheduler",
        "draining": state.draining,
        "nonce_count": state.nonce_count,
        "lease_ttl_ticks": state.lease_ttl_ticks,
    }))
}

async fn grant(
    State(state): State<SchedulerState>,
    headers: HeaderMap,
    Json(payload): Json<LeaseGrantRequest>,
) -> Response {
    if !authorized(&state, &headers) {
        return api_error(StatusCode::UNAUTHORIZED, "invalid_scheduler_token");
    }
    if state.draining {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "scheduler_draining");
    }
    let worker_id = payload.worker_id.trim();
    if worker_id.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "invalid_worker_id");
    }

    match select_lease(&state, worker_id).await {
        Ok(lease) => {
            state.granted.inc();
            tracing::info!(
                %worker_id,
                lease_id = %lease.lease_id,
                epoch = lease.epoch,
                "lease granted"
            );
            (StatusCode::OK, Json(LeasePullResponse { lease })).into_response()
        }
        Err(error) => {
            state.rejected.inc();
            api_error(error.status, error.code)
        }
    }
}

fn authorized(state: &SchedulerState, headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer_token)
        .is_some_and(|token| token == &*state.token)
}

fn parse_bearer_token(value: &str) -> Option<&str> {
    let mut parts = value.split_whitespace();
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    parts.next().filter(|token| !token.is_empty())
}

struct GrantError {
    status: StatusCode,
    code: &'static str,
}

fn miss(status: StatusCode, code: &'static str) -> GrantError {
    GrantError { status, code }
}

fn db_error(error: sqlx::Error) -> GrantError {
    tracing::warn!(%error, "scheduler index query failed");
    miss(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
}

struct ContextRow {
    epoch: i64,
    tick: i64,
    solution_threshold: i64,
    advance_threshold: i64,
    population_threshold: i64,
    spectrum_digest: String,
    nonce_rules: Value,
    freshness_window: i64,
    max_children_per_parent: i64,
}

/// A verified indexed tree node usable as the new lease's parent.
struct ParentNode {
    tick: i64,
    index: i64,
    ann: String,
    shift: u32,
}

async fn select_lease(state: &SchedulerState, worker_id: &str) -> Result<Lease, GrantError> {
    let context = load_context(state).await?;
    let (identity, public_key) = load_identity(state, context.epoch, context.tick).await?;
    let task = load_task(state, context.epoch).await?;
    let anchor_tick = task.anchor_tick;
    let shift_limit = task.shift_limit;
    let target_bytes = targets_from_bits(&task.targets, shift_limit).map_err(|reason| {
        tracing::warn!(%reason, epoch = context.epoch, "task targets unusable");
        miss(StatusCode::NOT_FOUND, "invalid_targets")
    })?;

    let (l_min, l_max, k_min, k_max) = nonce_rules(&context.nonce_rules).ok_or_else(|| {
        tracing::warn!(epoch = context.epoch, "nonce rules unusable");
        miss(StatusCode::SERVICE_UNAVAILABLE, "nonce_rules_unavailable")
    })?;

    // A preferred parent must be a verified tree node whose stored parent ANN
    // is indexed, alive within the anchor freshness window, and readable by
    // this task's shift limit. If none qualifies, the lease stays a virtual
    // root child exactly as before.
    let parent = load_parent_node(
        state,
        context.epoch,
        &identity,
        context.tick,
        context.freshness_window,
        shift_limit,
        context.max_children_per_parent,
    )
    .await?;
    let k = if parent.is_some() { k_min } else { 0 };
    // Byte 0 is the algorithm and byte 1 packs mode 2 with L. A virtual-root
    // child needs K = 0; an ant child draws K from the epoch rules.
    if !(1..=15).contains(&l_min)
        || l_min > l_max
        || !(0..=255).contains(&k_min)
        || !(0..=255).contains(&k_max)
        || k_min > k_max
        || (parent.is_none() && k_min != 0)
    {
        tracing::warn!(
            epoch = context.epoch,
            l_min,
            l_max,
            k_min,
            k_max,
            "nonce rules cannot produce a canonical lease nonce"
        );
        return Err(miss(
            StatusCode::SERVICE_UNAVAILABLE,
            "nonce_rules_unavailable",
        ));
    }

    let counter = state.counter.fetch_add(1, Ordering::Relaxed);
    let lease_id = format!("l_{}_{}", context.epoch, Uuid::new_v4().simple());
    let nonce = canonical_nonce(
        worker_id,
        &lease_id,
        counter,
        context.epoch,
        l_min as u8,
        k as u8,
    );
    let targets = hex(&target_bytes);
    let task_hash = sha256_hex(&target_bytes);

    let task = LeaseTask {
        mining_seed: canonical_hex32(&context.spectrum_digest)
            .ok_or_else(|| miss(StatusCode::NOT_FOUND, "invalid_mining_seed"))?,
        public_key: hex(&public_key),
        nonce: hex(&nonce),
        anchor: task.anchor,
        targets,
        advance_threshold: u32_field(context.advance_threshold, "advance_threshold")?,
        population_threshold: u32_field(context.population_threshold, "population_threshold")?,
        solution_threshold: u32_field(context.solution_threshold, "solution_threshold")?,
        shift_limit: u32_field(shift_limit, "shift_limit")?,
        parent_ann: parent.as_ref().map(|node| node.ann.clone()),
        parent_shift: parent.as_ref().map(|node| node.shift),
    };

    Ok(Lease {
        lease_id,
        identity,
        epoch: context.epoch.max(0) as u64,
        anchor_tick: anchor_tick.max(0) as u64,
        nonce_start: 0,
        nonce_count: state.nonce_count,
        task_hash,
        expires_at_tick: (context.tick + state.lease_ttl_ticks).max(0) as u64,
        parent_tick: parent.as_ref().map_or(0, |node| node.tick.max(0) as u64),
        parent_index: parent
            .as_ref()
            .map_or(u32::MAX as u64, |node| node.index.max(0) as u64),
        task: Some(Box::new(task)),
    })
}

async fn load_parent_node(
    state: &SchedulerState,
    epoch: i64,
    identity: &str,
    tick: i64,
    freshness_window: i64,
    shift_limit: i64,
    max_children: i64,
) -> Result<Option<ParentNode>, GrantError> {
    let min_anchor = tick.saturating_sub(freshness_window.max(0));
    let rows = sqlx::query(
        "SELECT n.self_tick, n.self_index, n.shift, p.ann_hex, p.ann_bytes, p.ann_sha256
           FROM tree_nodes n
           JOIN parent_anns p
             ON p.epoch = n.epoch
            AND p.tick = n.self_tick
            AND p.index = n.self_index
          WHERE n.epoch = $1
            AND n.identity = $2
            AND NOT (n.self_tick = 0 AND n.self_index = 4294967295)
            AND n.self_tick <= $4
            AND n.anchor_tick IS NOT NULL
            AND n.anchor_tick >= $3
            AND n.anchor_tick <= $4
            AND n.shift IS NOT NULL
            AND n.shift >= 0
            AND n.shift <= $5
            AND n.score IS NOT NULL
            AND ($6 = 0 OR COALESCE(n.child_count, 0) < $6)
            AND p.status = 'ok'
            AND p.ann_hex IS NOT NULL
          ORDER BY n.shift DESC, n.score ASC, n.self_tick DESC, n.self_index DESC
          LIMIT 8",
    )
    .bind(epoch)
    .bind(identity)
    .bind(min_anchor)
    .bind(tick)
    .bind(shift_limit)
    .bind(max_children)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;

    for row in rows {
        let ann: String = row.try_get("ann_hex").map_err(db_error)?;
        let Some(bytes) = decode_hex(&ann) else {
            tracing::warn!(%identity, epoch, "indexed parent ANN is not hex");
            continue;
        };
        let ann_bytes: Option<i64> = row.try_get("ann_bytes").map_err(db_error)?;
        if ann_bytes.is_some_and(|value| value != bytes.len() as i64) {
            tracing::warn!(%identity, epoch, "indexed parent ANN length metadata differs");
            continue;
        }
        let ann_sha256: Option<String> = row.try_get("ann_sha256").map_err(db_error)?;
        if let Some(expected) = ann_sha256 {
            if !sha256_hex(&bytes).eq_ignore_ascii_case(&expected) {
                tracing::warn!(%identity, epoch, "indexed parent ANN SHA-256 differs");
                continue;
            }
        }
        let shift: i64 = row.try_get("shift").map_err(db_error)?;
        let Ok(shift) = u32::try_from(shift) else {
            continue;
        };
        let self_tick: i64 = row.try_get("self_tick").map_err(db_error)?;
        let self_index: i64 = row.try_get("self_index").map_err(db_error)?;
        return Ok(Some(ParentNode {
            tick: self_tick,
            index: self_index,
            ann,
            shift,
        }));
    }
    Ok(None)
}

async fn load_context(state: &SchedulerState) -> Result<ContextRow, GrantError> {
    let cutoff: DateTime<Utc> =
        Utc::now() - chrono::Duration::seconds(state.staleness.as_secs() as i64);
    let row = sqlx::query(
        "SELECT c.epoch, c.tick, c.threshold, c.advance_threshold,
                c.population_threshold, c.spectrum_digest, c.nonce_rules,
                c.freshness_window, c.raw
           FROM epoch_contexts c
           JOIN indexer_state s ON s.epoch = c.epoch
          WHERE s.last_success_at IS NOT NULL
            AND s.last_success_at >= $1
          ORDER BY c.epoch DESC
          LIMIT 1",
    )
    .bind(cutoff)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Err(miss(StatusCode::SERVICE_UNAVAILABLE, "no_fresh_epoch"));
    };
    let raw: Value = row.try_get("raw").map_err(db_error)?;
    let context = ContextRow {
        epoch: row.try_get("epoch").map_err(db_error)?,
        tick: row.try_get("tick").map_err(db_error)?,
        solution_threshold: row.try_get("threshold").map_err(db_error)?,
        advance_threshold: row.try_get("advance_threshold").map_err(db_error)?,
        population_threshold: row.try_get("population_threshold").map_err(db_error)?,
        spectrum_digest: row.try_get("spectrum_digest").map_err(db_error)?,
        nonce_rules: row.try_get("nonce_rules").map_err(db_error)?,
        freshness_window: row.try_get("freshness_window").map_err(db_error)?,
        max_children_per_parent: max_children_per_parent(&raw),
    };
    if context.epoch <= 0 || context.tick <= 0 {
        return Err(miss(StatusCode::SERVICE_UNAVAILABLE, "no_fresh_epoch"));
    }
    Ok(context)
}

async fn load_identity(
    state: &SchedulerState,
    epoch: i64,
    tick: i64,
) -> Result<(String, [u8; 32]), GrantError> {
    let rows = sqlx::query(
        "SELECT a.identity, a.public_key
           FROM pool_assignments a
           JOIN provider_roots r
             ON r.epoch = a.epoch AND r.identity = a.identity
          WHERE a.epoch = $1
            AND a.live
            AND a.should_mine_for
            AND a.public_key IS NOT NULL
            AND r.ann_hex IS NOT NULL
            AND NOT EXISTS (
                SELECT 1 FROM leases l
                 WHERE l.epoch = a.epoch
                   AND l.identity = a.identity
                   AND l.status IN ('issued', 'active', 'submitted', 'settled')
                   AND l.expires_at_tick > $2
            )
          ORDER BY
            EXISTS (
                SELECT 1
                  FROM tree_nodes n
                  JOIN parent_anns p
                    ON p.epoch = n.epoch AND p.tick = n.self_tick AND p.index = n.self_index
                 WHERE n.epoch = a.epoch AND n.identity = a.identity AND p.ann_hex IS NOT NULL
            ) DESC,
            a.qualified DESC, a.priority DESC, a.identity
          LIMIT 16",
    )
    .bind(epoch)
    .bind(tick)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    for row in rows {
        let identity: String = row.try_get("identity").map_err(db_error)?;
        let public_key: String = row.try_get("public_key").map_err(db_error)?;
        if let Some(decoded) = decode_base64_32(&public_key) {
            return Ok((identity, decoded));
        }
        tracing::warn!(%identity, "assignment public_key is not 32-byte base64");
    }
    Err(miss(StatusCode::NOT_FOUND, "no_eligible_identity"))
}

struct TaskRow {
    anchor_tick: i64,
    shift_limit: i64,
    targets: String,
    anchor: String,
}

async fn load_task(state: &SchedulerState, epoch: i64) -> Result<TaskRow, GrantError> {
    let row = sqlx::query(
        "SELECT t.anchor_tick, t.shift_limit, t.targets, a.digest
           FROM task_data t
           JOIN anchors a ON a.epoch = t.epoch AND a.tick = t.anchor_tick
          WHERE t.epoch = $1
            AND t.valid
            AND t.shift_limit IS NOT NULL
            AND t.targets IS NOT NULL
            AND a.digest IS NOT NULL
          ORDER BY t.anchor_tick DESC
          LIMIT 1",
    )
    .bind(epoch)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Err(miss(StatusCode::NOT_FOUND, "no_task_data"));
    };
    let anchor_tick: i64 = row.try_get("anchor_tick").map_err(db_error)?;
    let shift_limit: i64 = row.try_get("shift_limit").map_err(db_error)?;
    let targets: String = row.try_get("targets").map_err(db_error)?;
    let digest: String = row.try_get("digest").map_err(db_error)?;
    let anchor =
        canonical_hex32(&digest).ok_or_else(|| miss(StatusCode::NOT_FOUND, "invalid_anchor"))?;
    if shift_limit <= 0 || shift_limit > 100_000 {
        return Err(miss(StatusCode::NOT_FOUND, "invalid_shift_limit"));
    }
    Ok(TaskRow {
        anchor_tick,
        shift_limit,
        targets,
        anchor,
    })
}

fn nonce_rules(rules: &Value) -> Option<(i64, i64, i64, i64)> {
    Some((
        rules.get("lMin")?.as_i64()?,
        rules.get("lMax")?.as_i64()?,
        rules.get("kMin")?.as_i64()?,
        rules.get("kMax")?.as_i64()?,
    ))
}

/// Provider context field; zero means the provider did not cap children.
fn max_children_per_parent(raw: &Value) -> i64 {
    raw.get("maxChildrenPerParent")
        .or_else(|| raw.get("max_children_per_parent"))
        .and_then(Value::as_i64)
        .filter(|value| *value > 0)
        .unwrap_or(0)
}

/// Canonical nonce bytes: algo 1, mode 2 + L, K, then 29 hash bytes.
///
/// The hash input is `worker_id|lease_id|counter|epoch`. A virtual-root child
/// carries K = 0; an ant child uses the epoch's minimum K.
fn canonical_nonce(
    worker_id: &str,
    lease_id: &str,
    counter: u64,
    epoch: i64,
    l: u8,
    k: u8,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(worker_id.as_bytes());
    hasher.update(b"|");
    hasher.update(lease_id.as_bytes());
    hasher.update(b"|");
    hasher.update(counter.to_be_bytes());
    hasher.update(b"|");
    hasher.update(epoch.to_be_bytes());
    let digest = hasher.finalize();

    let mut nonce = [0u8; 32];
    nonce[0] = 1;
    nonce[1] = (l & 0x0f) | (2 << 4);
    nonce[2] = k;
    nonce[3..24].copy_from_slice(&digest[..21]);
    // The final eight bytes are the worker-selected offset within
    // [0, nonce_count); the base value is zero.
    nonce[24..].copy_from_slice(&0u64.to_be_bytes());
    nonce
}

/// Convert the provider's target sequence into one target byte per character.
///
/// `task_data.targets` is one character per target (`"0101..."`), not a packed
/// bitstream. `8760 + shift_limit` characters are required; each becomes one
/// 0/1 byte and trailing characters are ignored.
pub fn targets_from_bits(raw: &str, shift_limit: i64) -> Result<Vec<u8>, &'static str> {
    if shift_limit < 0 {
        return Err("shift_limit is negative");
    }
    let required = WINDOW_WIDTH
        .checked_add(shift_limit as usize)
        .ok_or("target length overflows")?;
    let bytes = raw.as_bytes();
    if bytes.len() < required {
        return Err("target sequence is shorter than WINDOW_WIDTH+shift_limit");
    }
    if !bytes[..required]
        .iter()
        .all(|byte| *byte == b'0' || *byte == b'1')
    {
        return Err("target sequence contains bytes other than 0 and 1");
    }
    Ok(bytes[..required]
        .iter()
        .map(|byte| u8::from(*byte == b'1'))
        .collect())
}

fn u32_field(value: i64, field: &'static str) -> Result<u32, GrantError> {
    u32::try_from(value).map_err(|_| {
        tracing::warn!(field, value, "epoch value does not fit u32");
        miss(StatusCode::SERVICE_UNAVAILABLE, "invalid_epoch_context")
    })
}

fn decode_base64_32(value: &str) -> Option<[u8; 32]> {
    let value = value.trim();
    let engines = [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(value) {
            if let Ok(array) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return Some(array);
            }
        }
    }
    None
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    value
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(pair, 16).ok()
        })
        .collect()
}

fn canonical_hex32(value: &str) -> Option<String> {
    let bytes = decode_hex(value.trim())?;
    let array = <[u8; 32]>::try_from(bytes.as_slice()).ok()?;
    Some(hex(&array))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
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

#[cfg(test)]
mod tests;
