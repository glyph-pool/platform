// Deployment marker: shadow PPS reporting.
//! Glyph Pool accounting: an evidence-frozen PPLNS close and an append-only
//! double-entry ledger.
//!
//! The close is deliberately conservative. It only consumes revenue
//! observations that are already net of the Qubic donation table and only
//! candidates that are accepted, node-admissible, on an unexpired lease, and
//! backed by a `scored` submission with a non-null on-chain commit. No payout
//! is built or signed here; allocations are recorded as a liability to the
//! worker.
//!
//! Weight policy: `omega = min(OMEGA_MAX, (1 + alpha*d_hat) *
//! (1 + beta*L_s) * (1 + gamma*B_s))`. `B_s` (the candidate is the identity's
//! final best) and `L_s` (the candidate is on the final best lineage) are
//! derived from the trusted indexed `tree_nodes`, never from a worker-supplied
//! body. The prediction (`A_s`) and qualification (`Q_s`) factors from
//! `docs/04-accounting.md` remain explicit false flags because the control
//! plane does not yet archive per-hour answer vectors; they are reported in
//! the frozen evidence so a later policy can consume the same snapshot format.
//!
//! Attempts that did not produce verified, accepted, on-chain work earn zero
//! weight. The close still counts them so the report exposes reward per
//! attempt and operations cost per accepted contribution.

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    sync::Arc,
};

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

/// Fee scale: parts per million of gross received revenue.
const PPM: u128 = 1_000_000;
/// Provider (node/API) pass-through fee: 6% of gross after donation.
const PROVIDER_FEE_PPM: u128 = 60_000;
/// Base weight is `1 + d_hat`; one whole weight unit is 1e6 micro-units.
const WEIGHT_SCALE: u64 = 1_000_000;
/// `depth` is capped at 64 by policy.
const DEPTH_CAP: i64 = 64;
/// Default per-solution cap (4.0).
const DEFAULT_OMEGA_MAX_MICROS: u64 = 4 * WEIGHT_SCALE;
/// Default depth coefficient (`alpha = 1`).
const DEFAULT_ALPHA_MICROS: u64 = WEIGHT_SCALE;
/// Default final-best-lineage coefficient (`beta = 2`).
const DEFAULT_BETA_MICROS: u64 = 2 * WEIGHT_SCALE;
/// Default final-best coefficient (`gamma = 2`).
const DEFAULT_GAMMA_MICROS: u64 = 2 * WEIGHT_SCALE;
/// Prediction hours are not archived in the control plane yet.
const DEFAULT_DELTA_MICROS: u64 = 0;
/// Qualification bonus is not archived in the control plane yet.
const DEFAULT_ETA_MICROS: u64 = 0;
/// Snapshot format version written into the hash prelude. Bump whenever the
/// frozen evidence or the weight formula changes.
const SNAPSHOT_VERSION: u32 = 2;

/// Account codes used by the close's ledger postings.
const A_SETTLEMENT_RECEIVABLE: &str = "A:SETTLEMENT:RECEIVABLE";
const R_MINING_GROSS: &str = "R:MINING:GROSS";
const R_POOL_FEE: &str = "R:POOL:FEE";
const E_POOL_RESERVE: &str = "E:POOL:RESERVE";
const L_MINER_UNPAID_PREFIX: &str = "L:MINER:UNPAID:";

/// Weight policy that can change without a schema change.
#[derive(Debug, Clone)]
pub struct WeightPolicy {
    /// Per-solution cap in micro-units. Defaults to 4.0.
    pub omega_max_micros: u64,
    /// Coefficient on the capped tree depth (`alpha`, default 1.0).
    pub alpha_micros: u64,
    /// Coefficient on final-best-lineage membership (`beta`, default 2.0).
    pub beta_micros: u64,
    /// Coefficient on being the identity's final best (`gamma`, default 2.0).
    pub gamma_micros: u64,
    /// Reserved prediction coefficient (`delta`); zero until answer vectors
    /// are archived.
    pub delta_micros: u64,
    /// Reserved qualification coefficient (`eta`); zero until the evidence is
    /// archived.
    pub eta_micros: u64,
}

impl Default for WeightPolicy {
    fn default() -> Self {
        Self {
            omega_max_micros: DEFAULT_OMEGA_MAX_MICROS,
            alpha_micros: DEFAULT_ALPHA_MICROS,
            beta_micros: DEFAULT_BETA_MICROS,
            gamma_micros: DEFAULT_GAMMA_MICROS,
            delta_micros: DEFAULT_DELTA_MICROS,
            eta_micros: DEFAULT_ETA_MICROS,
        }
    }
}

impl WeightPolicy {
    /// Parse a non-negative decimal knob (for example `2` or `0.5`) into
    /// micro-units. Negative or malformed values fall back to `default`.
    fn knob(env_key: &str, default: u64) -> u64 {
        env_text(env_key)
            .and_then(|text| parse_decimal_micros(&text))
            .unwrap_or(default)
    }
}

/// Inputs to a close beyond the candidate evidence.
#[derive(Debug, Clone)]
pub struct ClosePolicy {
    /// Pool fee in parts per million. Used only when `epochs.pool_fee_percent`
    /// is absent. Example: 1.2% = 12_000.
    pub pool_fee_ppm: Option<u128>,
    pub weights: WeightPolicy,
    /// Share model. Only `pplns` is accepted; PPS is shadow-only in this
    /// slice and never pays. Anything else fails the close closed.
    pub share_model: String,
    /// Shadow PPS rate in parts per million of QU per whole weight unit. The
    /// close computes targets from it but never posts or pays them.
    pub pps_rate_ppm: u64,
}

impl Default for ClosePolicy {
    fn default() -> Self {
        Self {
            pool_fee_ppm: None,
            weights: WeightPolicy::default(),
            share_model: "pplns".to_owned(),
            pps_rate_ppm: 0,
        }
    }
}

impl ClosePolicy {
    pub fn from_env() -> Self {
        let pool_fee_ppm = env_text("POOL_FEE_PERCENT").and_then(|text| parse_percent_ppm(&text));
        let omega_max_micros = env_text("OMEGA_MAX")
            .and_then(|text| parse_decimal_micros(&text))
            .unwrap_or(DEFAULT_OMEGA_MAX_MICROS);
        Self {
            pool_fee_ppm,
            weights: WeightPolicy {
                omega_max_micros,
                alpha_micros: WeightPolicy::knob("PPLNS_ALPHA", DEFAULT_ALPHA_MICROS),
                beta_micros: WeightPolicy::knob("PPLNS_BETA", DEFAULT_BETA_MICROS),
                gamma_micros: WeightPolicy::knob("PPLNS_GAMMA", DEFAULT_GAMMA_MICROS),
                delta_micros: WeightPolicy::knob("PPLNS_DELTA", DEFAULT_DELTA_MICROS),
                eta_micros: WeightPolicy::knob("PPLNS_ETA", DEFAULT_ETA_MICROS),
            },
            share_model: env_text("SHARE_MODEL").unwrap_or_else(|| "pplns".to_owned()),
            pps_rate_ppm: env_text("PPS_RATE_PPM")
                .and_then(|text| text.parse::<u64>().ok())
                .unwrap_or(0),
        }
    }

    /// Validate the share-model policy and return the shadow PPS rate.
    fn shadow_rate_ppm(&self) -> Result<u64, CloseError> {
        if !self.share_model.trim().eq_ignore_ascii_case("pplns") {
            return Err(CloseError::PolicyMissing("share_model_unsupported"));
        }
        Ok(self.pps_rate_ppm)
    }
}

/// Runtime configuration for the accounting service.
#[derive(Clone)]
pub struct Service {
    pub pool: Option<PgPool>,
    pub token: Option<String>,
}

impl Service {
    pub fn new(pool: Option<PgPool>, token: Option<String>) -> Self {
        Self { pool, token }
    }

    pub fn from_env(pool: Option<PgPool>) -> Self {
        let token = env::var("ACCOUNTING_TOKEN")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        Self { pool, token }
    }
}

/// Router for the accounting service. Tests mount the same routes.
pub fn app(state: Arc<Service>) -> Router {
    Router::new()
        .route("/v1/accounting/summary", get(summary_handler))
        .route("/v1/accounting/close", post(close_handler))
        .route(
            "/v1/accounting/revenue",
            get(revenue_handler).post(record_revenue_handler),
        )
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct SummaryQuery {
    epoch: Option<i64>,
}

async fn summary_handler(
    State(service): State<Arc<Service>>,
    Query(query): Query<SummaryQuery>,
) -> Response {
    let Some(pool) = service.pool.as_ref() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    match summary(pool, query.epoch).await {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(error) => {
            tracing::error!(error = ?error, "accounting summary failed");
            api_error(error.status_code(), error.code())
        }
    }
}

#[derive(Debug, Deserialize)]
struct RevenueBody {
    epoch: i64,
    identity: String,
    amount_qu: i64,
    source: String,
    reference: String,
    #[serde(default = "default_confidence")]
    confidence: String,
    #[serde(default = "default_donation_applied")]
    donation_applied: bool,
    #[serde(default)]
    raw: Option<Value>,
}

fn default_confidence() -> String {
    "final".to_owned()
}

fn default_donation_applied() -> bool {
    true
}

async fn record_revenue_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(body): Json<RevenueBody>,
) -> Response {
    let Some(token) = service.token.as_deref() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "accounting_token_unconfigured",
        );
    };
    if !authorized(&headers, token) {
        return api_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(pool) = service.pool.as_ref() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    if body.epoch <= 0 || body.amount_qu < 0 {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_revenue");
    }
    if body.identity.trim().len() != 60
        || !body
            .identity
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_identity");
    }
    if !matches!(
        body.confidence.as_str(),
        "provisional" | "final" | "attested"
    ) {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_confidence");
    }
    if body.source.trim().is_empty() || body.reference.trim().is_empty() {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "source_and_reference_required",
        );
    }
    let result = sqlx::query(
        "INSERT INTO revenue_observations
             (epoch, identity, amount_qu, source, reference, confidence,
              donation_applied, raw)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         ON CONFLICT (epoch, identity, source, reference) DO UPDATE SET
             amount_qu = EXCLUDED.amount_qu,
             confidence = EXCLUDED.confidence,
             donation_applied = EXCLUDED.donation_applied,
             raw = EXCLUDED.raw,
             observed_at = now()",
    )
    .bind(body.epoch)
    .bind(&body.identity)
    .bind(body.amount_qu)
    .bind(&body.source)
    .bind(&body.reference)
    .bind(&body.confidence)
    .bind(body.donation_applied)
    .bind(&body.raw)
    .execute(pool)
    .await;
    match result {
        Ok(_) => Json(json!({"status":"recorded"})).into_response(),
        Err(error) => {
            tracing::error!(%error, "failed to record revenue observation");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "database_error")
        }
    }
}

async fn revenue_handler(
    State(service): State<Arc<Service>>,
    Query(query): Query<SummaryQuery>,
) -> Response {
    let Some(pool) = service.pool.as_ref() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    let rows = sqlx::query(
        "SELECT epoch, identity, amount_qu, source, reference, confidence,
                donation_applied, observed_at
           FROM revenue_observations
          WHERE ($1::bigint IS NULL OR epoch = $1)
          ORDER BY epoch DESC, identity
          LIMIT 500",
    )
    .bind(query.epoch)
    .fetch_all(pool)
    .await;
    match rows {
        Ok(rows) => {
            let observations: Vec<Value> = rows
                .into_iter()
                .map(|row| {
                    json!({
                        "epoch": row.get::<i64,_>("epoch"),
                        "identity": row.get::<String,_>("identity"),
                        "amount_qu": row.get::<i64,_>("amount_qu"),
                        "source": row.get::<String,_>("source"),
                        "reference": row.get::<String,_>("reference"),
                        "confidence": row.get::<String,_>("confidence"),
                        "donation_applied": row.get::<bool,_>("donation_applied"),
                        "observed_at": row.get::<DateTime<Utc>,_>("observed_at"),
                    })
                })
                .collect();
            Json(json!({"observations": observations})).into_response()
        }
        Err(error) => {
            tracing::error!(%error, "failed to read revenue observations");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "database_error")
        }
    }
}

#[derive(Debug, Deserialize)]
struct CloseBody {
    epoch: i64,
    #[serde(default)]
    dry_run: bool,
}

async fn close_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(token) = service.token.as_deref() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "accounting_token_unconfigured",
        );
    };
    if !authorized(&headers, token) {
        return api_error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(pool) = service.pool.as_ref() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable");
    };
    let body: CloseBody = match serde_json::from_slice(&body) {
        Ok(body) => body,
        Err(_) => return api_error(StatusCode::UNPROCESSABLE_ENTITY, "malformed_request"),
    };
    if body.epoch <= 0 {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_epoch");
    }
    let policy = ClosePolicy::from_env();
    match close_epoch(pool, body.epoch, body.dry_run, &policy).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(error) => {
            if matches!(error, CloseError::Database(_) | CloseError::Internal(_)) {
                tracing::error!(error = ?error, epoch = body.epoch, "accounting close failed");
            }
            api_error(error.status_code(), error.code())
        }
    }
}

fn authorized(headers: &HeaderMap, token: &str) -> bool {
    if let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        if let Some(bearer) = value.strip_prefix("Bearer ") {
            if bearer == token {
                return true;
            }
        }
    }
    headers
        .get("x-accounting-token")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == token)
}

fn api_error(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

/// Errors from a close attempt. Policy/evidence errors are conflicts; the
/// caller never gets a partial write because every close runs in one
/// transaction.
#[derive(Debug)]
pub enum CloseError {
    InvalidRequest(&'static str),
    EvidenceMissing(&'static str),
    PolicyMissing(&'static str),
    NoEligibleContributions,
    ClosedSnapshotMismatch,
    FeesExceedGross,
    Database(sqlx::Error),
    Internal(String),
}

impl From<sqlx::Error> for CloseError {
    fn from(error: sqlx::Error) -> Self {
        CloseError::Database(error)
    }
}

impl CloseError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            CloseError::InvalidRequest(_) => StatusCode::UNPROCESSABLE_ENTITY,
            CloseError::EvidenceMissing(_)
            | CloseError::PolicyMissing(_)
            | CloseError::NoEligibleContributions
            | CloseError::ClosedSnapshotMismatch
            | CloseError::FeesExceedGross => StatusCode::CONFLICT,
            CloseError::Database(_) | CloseError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            CloseError::InvalidRequest(code)
            | CloseError::EvidenceMissing(code)
            | CloseError::PolicyMissing(code) => code,
            CloseError::NoEligibleContributions => "no_eligible_contributions",
            CloseError::ClosedSnapshotMismatch => "epoch_closed_snapshot_mismatch",
            CloseError::FeesExceedGross => "fees_exceed_gross",
            CloseError::Database(_) => "database_error",
            CloseError::Internal(_) => "internal_error",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkerAllocation {
    pub worker_id: String,
    pub weight: String,
    pub amount_qu: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CloseReport {
    pub status: String,
    pub epoch: i64,
    pub dry_run: bool,
    pub snapshot_sha256: String,
    pub gross_qu: String,
    pub provider_fee_qu: String,
    pub pool_fee_qu: String,
    /// Provider plus pool fee, presented to operators as one operations cost.
    pub operations_fee_qu: String,
    pub operations_fee_ppm: u64,
    pub distributable_qu: String,
    pub reserve_dust_qu: String,
    pub total_weight: String,
    pub eligible_candidates: usize,
    pub excluded_candidates: usize,
    pub exclusions: BTreeMap<String, u64>,
    /// Mining leases (attempts) for the epoch, including failed attempts.
    pub attempts: i64,
    /// Eligible accepted contributions used for the allocation.
    pub accepted: i64,
    /// Accepted contributions that were the final best or on its lineage.
    pub improved: i64,
    pub reward_per_attempt_qu: String,
    pub reward_per_accepted_qu: String,
    /// Operations cost per eligible accepted contribution.
    pub cost_per_accepted_qu: String,
    /// Accepted contributions per attempt, in parts per million.
    pub accepted_per_attempt_ppm: u64,
    pub workers: Vec<WorkerAllocation>,
    pub ledger_transactions: usize,
    /// Shadow PPS target per worker. Empty when the shadow rate is zero.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub pps_shadow_target_qu: BTreeMap<String, String>,
    /// Shadow PPS rate in ppm of QU per whole weight unit. Never paid.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub pps_shadow_rate_ppm: u64,
    #[serde(skip_serializing_if = "is_zero_string")]
    pub pps_shadow_target_total_qu: String,
    #[serde(skip_serializing_if = "is_zero_string")]
    pub pps_shadow_shortfall_total_qu: String,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub pps_shadow_epochs_observed: u64,
}

/// Computed shadow PPS targets. These are diagnostics only: nothing in this
/// struct reaches the ledger, the reserve, or a payout.
#[derive(Debug, Clone, Default)]
struct ShadowPps {
    rate_ppm: u64,
    target_by_worker: BTreeMap<String, String>,
    target_total_qu: u128,
    shortfall_total_qu: u128,
}

impl ShadowPps {
    /// `target_w = floor(rate_ppm * weight_micros / (WEIGHT_SCALE * PPM))`.
    /// The shortfall is the per-worker excess over the current PPLNS
    /// allocation, floored at zero; a surplus never reduces a PPLNS share.
    fn compute(
        worker_weights: &BTreeMap<String, u128>,
        allocations: &[WorkerAllocation],
        rate_ppm: u64,
    ) -> Self {
        let mut shadow = Self {
            rate_ppm,
            ..Self::default()
        };
        if rate_ppm == 0 {
            return shadow;
        }
        let divisor = u128::from(WEIGHT_SCALE).saturating_mul(PPM);
        for (worker_id, weight) in worker_weights {
            let target = weight
                .saturating_mul(u128::from(rate_ppm))
                .checked_div(divisor)
                .unwrap_or(0);
            shadow.target_total_qu = shadow.target_total_qu.saturating_add(target);
            shadow
                .target_by_worker
                .insert(worker_id.clone(), target.to_string());
        }
        for allocation in allocations {
            let amount = parse_u128_numeric(&allocation.amount_qu).unwrap_or(0);
            let target = shadow
                .target_by_worker
                .get(&allocation.worker_id)
                .and_then(|target| target.parse::<u128>().ok())
                .unwrap_or(0);
            if target > amount {
                shadow.shortfall_total_qu = shadow
                    .shortfall_total_qu
                    .saturating_add(target.saturating_sub(amount));
            }
        }
        shadow
    }

    fn persisted_rate_ppm(&self) -> Option<i64> {
        if self.rate_ppm == 0 {
            None
        } else {
            Some(i64::try_from(self.rate_ppm).unwrap_or(i64::MAX))
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CycleSummary {
    pub status: String,
    pub snapshot_sha256: Option<String>,
    pub gross_qu: String,
    pub provider_fee_qu: String,
    pub pool_fee_qu: String,
    pub operations_fee_qu: String,
    pub operations_fee_ppm: Option<i64>,
    pub distributable_qu: String,
    pub reserve_qu: String,
    pub eligible_count: i64,
    pub excluded_count: i64,
    pub attempt_count: i64,
    pub accepted_count: i64,
    pub improved_count: i64,
    pub reward_per_attempt_qu: String,
    pub reward_per_accepted_qu: String,
    pub cost_per_accepted_qu: String,
    pub accepted_per_attempt_ppm: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pps_shadow_rate_ppm: Option<i64>,
    #[serde(skip_serializing_if = "is_zero_string")]
    pub pps_shadow_target_total_qu: String,
    #[serde(skip_serializing_if = "is_zero_string")]
    pub pps_shadow_shortfall_total_qu: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub pps_shadow_epochs_observed: i64,
    pub closed_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountSummary {
    pub candidates_total: i64,
    pub candidates_eligible: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WeightSummary {
    pub rows: i64,
    pub total_weight: String,
    pub by_worker: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub service: &'static str,
    pub database: bool,
    pub epoch: Option<i64>,
    pub cycle: Option<CycleSummary>,
    pub counts: CountSummary,
    pub weights: WeightSummary,
    pub payouts: PayoutSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayoutSummary {
    pub promised: bool,
}

pub async fn summary(pool: &PgPool, requested_epoch: Option<i64>) -> Result<Summary, CloseError> {
    let epoch = match requested_epoch {
        Some(epoch) => Some(epoch),
        None => {
            sqlx::query_scalar::<_, Option<i64>>(
                "SELECT COALESCE(
                (SELECT max(epoch) FROM epoch_cycles),
                (SELECT max(l.epoch) FROM candidates c JOIN leases l ON l.id = c.lease_id),
                (SELECT max(epoch) FROM revenue_observations)
            )",
            )
            .fetch_one(pool)
            .await?
        }
    };

    let Some(epoch) = epoch else {
        return Ok(Summary {
            service: "accounting",
            database: true,
            epoch: None,
            cycle: None,
            counts: CountSummary {
                candidates_total: 0,
                candidates_eligible: 0,
            },
            weights: WeightSummary {
                rows: 0,
                total_weight: "0.000000".to_owned(),
                by_worker: BTreeMap::new(),
            },
            payouts: PayoutSummary { promised: false },
        });
    };

    let cycle = load_cycle_row(pool, epoch)
        .await?
        .map(CycleRow::into_summary);

    let counts = sqlx::query(
        "SELECT
            count(*) AS candidates_total,
            count(*) FILTER (
                WHERE c.status = 'accepted'
                  AND c.admissible IS TRUE
                  AND COALESCE(l.status, '') NOT IN ('expired', 'rejected', 'retracted')
                  AND s.status = 'scored'
                  AND s.epoch = l.epoch
                  AND s.onchain IS NOT NULL
                  AND s.onchain <> 'null'::jsonb
            ) AS candidates_eligible
         FROM candidates c
         JOIN leases l ON l.id = c.lease_id
         LEFT JOIN submissions s ON s.candidate_id = c.id
         WHERE l.epoch = $1",
    )
    .bind(epoch)
    .fetch_one(pool)
    .await?;
    let counts = CountSummary {
        candidates_total: counts.try_get("candidates_total")?,
        candidates_eligible: counts.try_get("candidates_eligible")?,
    };

    let weights_row = sqlx::query(
        "SELECT count(*) AS rows,
                COALESCE(sum(weight), 0)::text AS total_weight
         FROM share_weights
         WHERE epoch = $1 AND eligible",
    )
    .bind(epoch)
    .fetch_one(pool)
    .await?;
    let weight_rows: i64 = weights_row.try_get("rows")?;
    let total_weight: String = weights_row.try_get("total_weight")?;

    let worker_rows = sqlx::query(
        "SELECT COALESCE(w.worker_id, sw.worker_id::text) AS worker,
                sum(sw.weight)::text AS weight
         FROM share_weights sw
         LEFT JOIN workers w ON w.id = sw.worker_id
         WHERE sw.epoch = $1 AND sw.eligible
         GROUP BY 1
         ORDER BY 1",
    )
    .bind(epoch)
    .fetch_all(pool)
    .await?;
    let mut by_worker = BTreeMap::new();
    for row in worker_rows {
        let worker: String = row.try_get("worker")?;
        let weight: String = row.try_get("weight")?;
        by_worker.insert(worker, weight);
    }

    Ok(Summary {
        service: "accounting",
        database: true,
        epoch: Some(epoch),
        cycle,
        counts,
        weights: WeightSummary {
            rows: weight_rows,
            total_weight: parse_weight_text(&total_weight)
                .map(micros_to_decimal)
                .unwrap_or(total_weight),
            by_worker: by_worker
                .into_iter()
                .map(|(worker, weight)| {
                    let weight = parse_weight_text(&weight)
                        .map(micros_to_decimal)
                        .unwrap_or(weight);
                    (worker, weight)
                })
                .collect(),
        },
        payouts: PayoutSummary { promised: false },
    })
}

/// Close (or dry-run) one epoch.
///
/// The whole operation takes a per-epoch advisory lock and one transaction.
/// A closed epoch with the same evidence and policy is a no-op; any difference
/// fails closed because closed cycles are immutable.
pub async fn close_epoch(
    pool: &PgPool,
    epoch: i64,
    dry_run: bool,
    policy: &ClosePolicy,
) -> Result<CloseReport, CloseError> {
    if epoch <= 0 {
        return Err(CloseError::InvalidRequest("invalid_epoch"));
    }
    let shadow_rate_ppm = policy.shadow_rate_ppm()?;

    let mut tx = pool.begin().await?;
    // Serialize concurrent closes for the same epoch.
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(epoch)
        .execute(&mut *tx)
        .await?;

    let existing = load_cycle_row_tx(&mut tx, epoch).await?;

    let revenue = sqlx::query(
        "SELECT COALESCE(sum(amount_qu), 0)::text AS total,
                count(*) AS observations,
                count(*) FILTER (WHERE confidence NOT IN ('final', 'attested')) AS nonfinal,
                count(*) FILTER (WHERE donation_applied IS NOT TRUE) AS not_donated
         FROM revenue_observations
         WHERE epoch = $1",
    )
    .bind(epoch)
    .fetch_one(&mut *tx)
    .await?;
    let gross_text: String = revenue.try_get("total")?;
    let observations: i64 = revenue.try_get("observations")?;
    let nonfinal: i64 = revenue.try_get("nonfinal")?;
    let not_donated: i64 = revenue.try_get("not_donated")?;
    if observations == 0 {
        return Err(CloseError::EvidenceMissing("revenue_observations_missing"));
    }
    if nonfinal > 0 {
        return Err(CloseError::EvidenceMissing("revenue_evidence_not_final"));
    }
    if not_donated > 0 {
        return Err(CloseError::EvidenceMissing("revenue_not_after_donation"));
    }
    let gross = parse_u128_numeric(&gross_text)
        .ok_or(CloseError::Internal("revenue_sum_not_integer".to_owned()))?;

    let epoch_fee: Option<String> =
        sqlx::query_scalar("SELECT pool_fee_percent::text FROM epochs WHERE epoch = $1")
            .bind(epoch)
            .fetch_optional(&mut *tx)
            .await?;
    let pool_fee_ppm = match epoch_fee.as_deref() {
        Some(text) => {
            parse_percent_ppm(text).ok_or(CloseError::PolicyMissing("pool_fee_percent_invalid"))?
        }
        None => policy
            .pool_fee_ppm
            .ok_or(CloseError::PolicyMissing("pool_fee_unconfigured"))?,
    };
    if PROVIDER_FEE_PPM.saturating_add(pool_fee_ppm) > PPM {
        return Err(CloseError::FeesExceedGross);
    }

    let rows = load_candidate_rows(&mut tx, epoch).await?;
    let improvement = load_improvement_index(&mut tx, epoch).await?;
    let (evidence, exclusions) = freeze_evidence(rows, epoch, &policy.weights, &improvement)?;
    let snapshot_sha256 = snapshot_hash(&evidence);

    let provider_fee = gross.saturating_mul(PROVIDER_FEE_PPM) / PPM;
    let pool_fee = gross.saturating_mul(pool_fee_ppm) / PPM;
    let fees = provider_fee.saturating_add(pool_fee);
    if fees > gross {
        return Err(CloseError::FeesExceedGross);
    }
    let distributable = gross - fees;
    let operations_fee = fees;
    let operations_fee_ppm = PROVIDER_FEE_PPM + pool_fee_ppm;

    let attempts: i64 = sqlx::query_scalar("SELECT count(*) FROM leases WHERE epoch = $1")
        .bind(epoch)
        .fetch_one(&mut *tx)
        .await?;
    let accepted = evidence.len() as i64;
    let improved = evidence
        .iter()
        .filter(|item| item.flags.best || item.flags.lineage)
        .count() as i64;

    let mut worker_weights: BTreeMap<String, u128> = BTreeMap::new();
    for item in &evidence {
        *worker_weights.entry(item.worker_id.clone()).or_insert(0) +=
            u128::from(item.weight_micros);
    }
    let total_weight: u128 = worker_weights.values().sum();
    if total_weight == 0 && distributable > 0 {
        return Err(CloseError::NoEligibleContributions);
    }

    let mut allocations = Vec::with_capacity(worker_weights.len());
    let mut allocated = 0u128;
    for (worker_id, weight) in &worker_weights {
        let amount = distributable
            .saturating_mul(*weight)
            .checked_div(total_weight)
            .unwrap_or(0);
        allocated = allocated.saturating_add(amount);
        allocations.push(WorkerAllocation {
            worker_id: worker_id.clone(),
            weight: micros_to_decimal(u64::try_from(*weight).unwrap_or(u64::MAX)),
            amount_qu: amount.to_string(),
        });
    }
    let dust = distributable.saturating_sub(allocated);
    let excluded_candidates: usize = exclusions.values().map(|count| *count as usize).sum();

    check_cycle_invariants(
        gross,
        provider_fee,
        pool_fee,
        distributable,
        allocated,
        dust,
        total_weight,
    )?;

    let reward_per_attempt = divide_floor(distributable, attempts.max(0) as u128);
    let reward_per_accepted = divide_floor(distributable, accepted.max(0) as u128);
    let cost_per_accepted = divide_floor(operations_fee, accepted.max(0) as u128);
    let accepted_per_attempt_ppm = if attempts > 0 {
        u64::try_from(
            (accepted.max(0) as u128)
                .saturating_mul(PPM)
                .checked_div(attempts as u128)
                .unwrap_or(0),
        )
        .unwrap_or(u64::MAX)
    } else {
        0
    };

    let shadow = ShadowPps::compute(&worker_weights, &allocations, shadow_rate_ppm);
    // Count closed epochs already observed at this same shadow rate, then add
    // this close. A rate change starts a fresh observation window. A re-close
    // reuses the frozen count so later epochs cannot make it fail closed.
    let existing_closed = existing.as_ref().filter(|cycle| cycle.status == "closed");
    let pps_shadow_epochs_observed = if shadow.rate_ppm == 0 {
        0u64
    } else if let Some(cycle) = existing_closed {
        u64::try_from(cycle.pps_shadow_epochs_observed.max(0)).unwrap_or(0)
    } else {
        let prior: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM epoch_cycles
              WHERE status = 'closed'
                AND pps_shadow_rate_ppm = $1
                AND epoch <> $2",
        )
        .bind(shadow.persisted_rate_ppm())
        .bind(epoch)
        .fetch_one(&mut *tx)
        .await?;
        u64::try_from(prior.max(0)).unwrap_or(0).saturating_add(1)
    };

    let report = CloseReport {
        status: "dry_run".to_owned(),
        epoch,
        dry_run,
        snapshot_sha256: snapshot_sha256.clone(),
        gross_qu: gross.to_string(),
        provider_fee_qu: provider_fee.to_string(),
        pool_fee_qu: pool_fee.to_string(),
        operations_fee_qu: operations_fee.to_string(),
        operations_fee_ppm: u64::try_from(operations_fee_ppm).unwrap_or(u64::MAX),
        distributable_qu: distributable.to_string(),
        reserve_dust_qu: dust.to_string(),
        total_weight: micros_to_decimal(u64::try_from(total_weight).unwrap_or(u64::MAX)),
        eligible_candidates: evidence.len(),
        excluded_candidates,
        exclusions: exclusions.clone(),
        attempts,
        accepted,
        improved,
        reward_per_attempt_qu: reward_per_attempt.to_string(),
        reward_per_accepted_qu: reward_per_accepted.to_string(),
        cost_per_accepted_qu: cost_per_accepted.to_string(),
        accepted_per_attempt_ppm,
        workers: allocations.clone(),
        ledger_transactions: 0,
        pps_shadow_target_qu: shadow.target_by_worker.clone(),
        pps_shadow_rate_ppm: shadow.rate_ppm,
        pps_shadow_target_total_qu: shadow.target_total_qu.to_string(),
        pps_shadow_shortfall_total_qu: shadow.shortfall_total_qu.to_string(),
        pps_shadow_epochs_observed,
    };

    if let Some(cycle) = existing.as_ref() {
        if cycle.status == "closed" {
            let same = cycle.snapshot_sha256.as_deref() == Some(snapshot_sha256.as_str())
                && parse_u128_numeric(&cycle.gross_qu) == Some(gross)
                && parse_u128_numeric(&cycle.provider_fee_qu) == Some(provider_fee)
                && parse_u128_numeric(&cycle.pool_fee_qu) == Some(pool_fee)
                && parse_u128_numeric(&cycle.operations_fee_qu) == Some(operations_fee)
                && parse_u128_numeric(&cycle.distributable_qu) == Some(distributable)
                && parse_u128_numeric(&cycle.reserve_qu) == Some(dust)
                && cycle.eligible_count == accepted
                && cycle.excluded_count == excluded_candidates as i64
                && cycle.attempt_count == attempts
                && cycle.accepted_count == accepted
                && cycle.improved_count == improved
                && parse_u128_numeric(&cycle.reward_per_attempt_qu) == Some(reward_per_attempt)
                && parse_u128_numeric(&cycle.reward_per_accepted_qu) == Some(reward_per_accepted)
                && parse_u128_numeric(&cycle.cost_per_accepted_qu) == Some(cost_per_accepted)
                && cycle.accepted_per_attempt_ppm
                    == i64::try_from(accepted_per_attempt_ppm).unwrap_or(i64::MAX)
                && cycle.provider_fee_ppm == Some(PROVIDER_FEE_PPM as i64)
                && cycle.pool_fee_ppm == Some(pool_fee_ppm as i64)
                && cycle.pps_shadow_rate_ppm == shadow.persisted_rate_ppm()
                && parse_u128_numeric(&cycle.pps_shadow_target_total_qu)
                    == Some(shadow.target_total_qu)
                && parse_u128_numeric(&cycle.pps_shadow_shortfall_total_qu)
                    == Some(shadow.shortfall_total_qu)
                && cycle.pps_shadow_epochs_observed
                    == i64::try_from(pps_shadow_epochs_observed).unwrap_or(i64::MAX);
            let existing_transactions: i64 =
                sqlx::query_scalar("SELECT count(*) FROM ledger_transactions WHERE epoch = $1")
                    .bind(epoch)
                    .fetch_one(&mut *tx)
                    .await?;
            tx.rollback().await?;
            if same {
                let mut report = report;
                report.status = "idempotent".to_owned();
                report.ledger_transactions = usize::try_from(existing_transactions).unwrap_or(0);
                return Ok(report);
            }
            return Err(CloseError::ClosedSnapshotMismatch);
        }
    }

    if dry_run {
        tx.rollback().await?;
        return Ok(report);
    }

    sqlx::query("DELETE FROM share_weights WHERE epoch = $1")
        .bind(epoch)
        .execute(&mut *tx)
        .await?;
    for item in &evidence {
        let evidence = serde_json::to_value(item)
            .map_err(|error| CloseError::Internal(format!("evidence_json: {error}")))?;
        sqlx::query(
            "INSERT INTO share_weights (
                epoch, identity, worker_id, candidate_id, weight, eligible, reason, evidence
             ) VALUES ($1, $2, $3, $4, $5::numeric, true, $6, $7::jsonb)",
        )
        .bind(epoch)
        .bind(&item.identity)
        .bind(item.worker_uuid)
        .bind(item.candidate_uuid)
        .bind(&item.weight)
        .bind(&item.reason)
        .bind(evidence)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO epoch_cycles (
            epoch, revenue_epoch, status, snapshot_sha256, gross_qu,
            provider_fee_qu, pool_fee_qu, operations_fee_qu, operations_fee_ppm,
            distributable_qu, closed_at, updated_at,
            provider_fee_ppm, pool_fee_ppm, reserve_qu, eligible_count, excluded_count,
            attempt_count, accepted_count, improved_count,
            reward_per_attempt_qu, reward_per_accepted_qu, cost_per_accepted_qu,
            accepted_per_attempt_ppm, pps_shadow_rate_ppm,
            pps_shadow_target_total_qu, pps_shadow_shortfall_total_qu,
            pps_shadow_epochs_observed
         ) VALUES (
            $1, $1, 'closed', $2, $3::numeric, $4::numeric, $5::numeric, $6::numeric,
            $7, $8::numeric, now(), now(), $9, $10, $11::numeric, $12, $13,
            $14, $15, $16, $17::numeric, $18::numeric, $19::numeric, $20,
            $21, $22::numeric, $23::numeric, $24
         )
         ON CONFLICT (epoch) DO UPDATE SET
            revenue_epoch = EXCLUDED.revenue_epoch,
            status = 'closed',
            snapshot_sha256 = EXCLUDED.snapshot_sha256,
            gross_qu = EXCLUDED.gross_qu,
            provider_fee_qu = EXCLUDED.provider_fee_qu,
            pool_fee_qu = EXCLUDED.pool_fee_qu,
            operations_fee_qu = EXCLUDED.operations_fee_qu,
            operations_fee_ppm = EXCLUDED.operations_fee_ppm,
            distributable_qu = EXCLUDED.distributable_qu,
            closed_at = EXCLUDED.closed_at,
            updated_at = EXCLUDED.updated_at,
            provider_fee_ppm = EXCLUDED.provider_fee_ppm,
            pool_fee_ppm = EXCLUDED.pool_fee_ppm,
            reserve_qu = EXCLUDED.reserve_qu,
            eligible_count = EXCLUDED.eligible_count,
            excluded_count = EXCLUDED.excluded_count,
            attempt_count = EXCLUDED.attempt_count,
            accepted_count = EXCLUDED.accepted_count,
            improved_count = EXCLUDED.improved_count,
            reward_per_attempt_qu = EXCLUDED.reward_per_attempt_qu,
            reward_per_accepted_qu = EXCLUDED.reward_per_accepted_qu,
            cost_per_accepted_qu = EXCLUDED.cost_per_accepted_qu,
            accepted_per_attempt_ppm = EXCLUDED.accepted_per_attempt_ppm,
            pps_shadow_rate_ppm = EXCLUDED.pps_shadow_rate_ppm,
            pps_shadow_target_total_qu = EXCLUDED.pps_shadow_target_total_qu,
            pps_shadow_shortfall_total_qu = EXCLUDED.pps_shadow_shortfall_total_qu,
            pps_shadow_epochs_observed = EXCLUDED.pps_shadow_epochs_observed",
    )
    .bind(epoch)
    .bind(&snapshot_sha256)
    .bind(gross.to_string())
    .bind(provider_fee.to_string())
    .bind(pool_fee.to_string())
    .bind(operations_fee.to_string())
    .bind(i64::try_from(operations_fee_ppm).unwrap_or(i64::MAX))
    .bind(distributable.to_string())
    .bind(PROVIDER_FEE_PPM as i64)
    .bind(pool_fee_ppm as i64)
    .bind(dust.to_string())
    .bind(accepted)
    .bind(excluded_candidates as i64)
    .bind(attempts)
    .bind(accepted)
    .bind(improved)
    .bind(reward_per_attempt.to_string())
    .bind(reward_per_accepted.to_string())
    .bind(cost_per_accepted.to_string())
    .bind(i64::try_from(accepted_per_attempt_ppm).unwrap_or(i64::MAX))
    .bind(shadow.persisted_rate_ppm())
    .bind(shadow.target_total_qu.to_string())
    .bind(shadow.shortfall_total_qu.to_string())
    .bind(i64::try_from(pps_shadow_epochs_observed).unwrap_or(i64::MAX))
    .execute(&mut *tx)
    .await?;

    let gross_i = to_i128(gross)?;
    let provider_i = to_i128(provider_fee)?;
    let pool_i = to_i128(pool_fee)?;
    let dust_i = to_i128(dust)?;
    let mut ledger_transactions = 0usize;

    ledger_transactions += usize::from(
        insert_transaction(
            &mut tx,
            epoch,
            "recognition",
            &format!("epoch:{epoch}:recognition:gross"),
            &[
                (A_SETTLEMENT_RECEIVABLE.to_owned(), gross_i),
                (R_MINING_GROSS.to_owned(), -gross_i),
            ],
        )
        .await?,
    );

    ledger_transactions += usize::from(
        insert_transaction(
            &mut tx,
            epoch,
            "provider_fee",
            &format!("epoch:{epoch}:provider_fee:provider"),
            &[
                (R_MINING_GROSS.to_owned(), provider_i),
                (A_SETTLEMENT_RECEIVABLE.to_owned(), -provider_i),
            ],
        )
        .await?,
    );

    for allocation in &allocations {
        let amount = parse_u128_numeric(&allocation.amount_qu)
            .ok_or(CloseError::Internal("allocation_not_integer".to_owned()))?;
        if amount == 0 {
            continue;
        }
        let amount_i = to_i128(amount)?;
        ledger_transactions += usize::from(
            insert_transaction(
                &mut tx,
                epoch,
                "miner_allocation",
                &format!("epoch:{epoch}:miner:{}", allocation.worker_id),
                &[
                    (R_MINING_GROSS.to_owned(), amount_i),
                    (
                        format!("{L_MINER_UNPAID_PREFIX}{}", allocation.worker_id),
                        -amount_i,
                    ),
                ],
            )
            .await?,
        );
    }

    if pool_i > 0 {
        ledger_transactions += usize::from(
            insert_transaction(
                &mut tx,
                epoch,
                "pool_fee",
                &format!("epoch:{epoch}:pool_fee:pool"),
                &[
                    (R_MINING_GROSS.to_owned(), pool_i),
                    (R_POOL_FEE.to_owned(), -pool_i),
                ],
            )
            .await?,
        );
    }
    if dust_i > 0 {
        ledger_transactions += usize::from(
            insert_transaction(
                &mut tx,
                epoch,
                "reserve_dust",
                &format!("epoch:{epoch}:reserve:dust"),
                &[
                    (R_MINING_GROSS.to_owned(), dust_i),
                    (E_POOL_RESERVE.to_owned(), -dust_i),
                ],
            )
            .await?,
        );
    }

    verify_ledger_invariants(&mut tx, epoch, to_i128(allocated)?).await?;
    tx.commit().await?;

    let mut report = report;
    report.status = "closed".to_owned();
    report.ledger_transactions = ledger_transactions;
    Ok(report)
}

/// Insert one balanced journal entry. Positive amounts are debits and
/// negative amounts are credits; the postings must sum to zero.
async fn insert_transaction(
    tx: &mut Transaction<'_, Postgres>,
    epoch: i64,
    kind: &str,
    reference: &str,
    postings: &[(String, i128)],
) -> Result<bool, CloseError> {
    if postings.iter().map(|(_, amount)| *amount).sum::<i128>() != 0 {
        return Err(CloseError::Internal(
            "unbalanced_ledger_transaction".to_owned(),
        ));
    }
    if postings.iter().all(|(_, amount)| *amount == 0) {
        return Ok(false);
    }
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO ledger_transactions (epoch, kind, reference)
         VALUES ($1, $2, $3)
         ON CONFLICT (reference) DO NOTHING
         RETURNING id",
    )
    .bind(epoch)
    .bind(kind)
    .bind(reference)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(id) = id else {
        return Ok(false);
    };
    for (account, amount) in postings {
        if *amount == 0 {
            continue;
        }
        sqlx::query(
            "INSERT INTO ledger_postings (transaction_id, account, amount)
             VALUES ($1, $2, $3::numeric)",
        )
        .bind(id)
        .bind(account)
        .bind(amount.to_string())
        .execute(&mut **tx)
        .await?;
    }
    Ok(true)
}

#[derive(Debug)]
struct CycleRow {
    status: String,
    snapshot_sha256: Option<String>,
    gross_qu: String,
    provider_fee_qu: String,
    pool_fee_qu: String,
    operations_fee_qu: String,
    operations_fee_ppm: Option<i64>,
    distributable_qu: String,
    reserve_qu: String,
    eligible_count: i64,
    excluded_count: i64,
    attempt_count: i64,
    accepted_count: i64,
    improved_count: i64,
    reward_per_attempt_qu: String,
    reward_per_accepted_qu: String,
    cost_per_accepted_qu: String,
    accepted_per_attempt_ppm: i64,
    pps_shadow_rate_ppm: Option<i64>,
    pps_shadow_target_total_qu: String,
    pps_shadow_shortfall_total_qu: String,
    pps_shadow_epochs_observed: i64,
    provider_fee_ppm: Option<i64>,
    pool_fee_ppm: Option<i64>,
    closed_at: Option<DateTime<Utc>>,
    updated_at: Option<DateTime<Utc>>,
}

impl CycleRow {
    fn into_summary(self) -> CycleSummary {
        CycleSummary {
            status: self.status,
            snapshot_sha256: self.snapshot_sha256,
            gross_qu: self.gross_qu,
            provider_fee_qu: self.provider_fee_qu,
            pool_fee_qu: self.pool_fee_qu,
            operations_fee_qu: self.operations_fee_qu,
            operations_fee_ppm: self.operations_fee_ppm,
            distributable_qu: self.distributable_qu,
            reserve_qu: self.reserve_qu,
            eligible_count: self.eligible_count,
            excluded_count: self.excluded_count,
            attempt_count: self.attempt_count,
            accepted_count: self.accepted_count,
            improved_count: self.improved_count,
            reward_per_attempt_qu: self.reward_per_attempt_qu,
            reward_per_accepted_qu: self.reward_per_accepted_qu,
            cost_per_accepted_qu: self.cost_per_accepted_qu,
            accepted_per_attempt_ppm: self.accepted_per_attempt_ppm,
            pps_shadow_rate_ppm: self.pps_shadow_rate_ppm,
            pps_shadow_target_total_qu: self.pps_shadow_target_total_qu,
            pps_shadow_shortfall_total_qu: self.pps_shadow_shortfall_total_qu,
            pps_shadow_epochs_observed: self.pps_shadow_epochs_observed,
            closed_at: self.closed_at,
            updated_at: self.updated_at,
        }
    }
}

const CYCLE_COLUMNS: &str = "status,
    snapshot_sha256,
    gross_qu::text AS gross_qu,
    provider_fee_qu::text AS provider_fee_qu,
    pool_fee_qu::text AS pool_fee_qu,
    CASE
        WHEN operations_fee_qu = 0 AND provider_fee_qu + pool_fee_qu > 0
        THEN provider_fee_qu + pool_fee_qu
        ELSE operations_fee_qu
    END::text AS operations_fee_qu,
    operations_fee_ppm,
    distributable_qu::text AS distributable_qu,
    COALESCE(reserve_qu, 0)::text AS reserve_qu,
    eligible_count,
    excluded_count,
    attempt_count,
    accepted_count,
    improved_count,
    reward_per_attempt_qu::text AS reward_per_attempt_qu,
    reward_per_accepted_qu::text AS reward_per_accepted_qu,
    cost_per_accepted_qu::text AS cost_per_accepted_qu,
    accepted_per_attempt_ppm,
    pps_shadow_rate_ppm,
    pps_shadow_target_total_qu::text AS pps_shadow_target_total_qu,
    pps_shadow_shortfall_total_qu::text AS pps_shadow_shortfall_total_qu,
    pps_shadow_epochs_observed,
    provider_fee_ppm,
    pool_fee_ppm,
    closed_at,
    updated_at";

async fn load_cycle_row(pool: &PgPool, epoch: i64) -> Result<Option<CycleRow>, CloseError> {
    let row = sqlx::query(&format!(
        "SELECT {CYCLE_COLUMNS} FROM epoch_cycles WHERE epoch = $1"
    ))
    .bind(epoch)
    .fetch_optional(pool)
    .await?;
    row.map(decode_cycle_row).transpose()
}

async fn load_cycle_row_tx(
    tx: &mut Transaction<'_, Postgres>,
    epoch: i64,
) -> Result<Option<CycleRow>, CloseError> {
    let row = sqlx::query(&format!(
        "SELECT {CYCLE_COLUMNS} FROM epoch_cycles WHERE epoch = $1"
    ))
    .bind(epoch)
    .fetch_optional(&mut **tx)
    .await?;
    row.map(decode_cycle_row).transpose()
}

fn decode_cycle_row(row: sqlx::postgres::PgRow) -> Result<CycleRow, CloseError> {
    Ok(CycleRow {
        status: row.try_get("status")?,
        snapshot_sha256: row.try_get("snapshot_sha256")?,
        gross_qu: row.try_get("gross_qu")?,
        provider_fee_qu: row.try_get("provider_fee_qu")?,
        pool_fee_qu: row.try_get("pool_fee_qu")?,
        operations_fee_qu: row.try_get("operations_fee_qu")?,
        operations_fee_ppm: row.try_get("operations_fee_ppm")?,
        distributable_qu: row.try_get("distributable_qu")?,
        reserve_qu: row.try_get("reserve_qu")?,
        eligible_count: row.try_get("eligible_count")?,
        excluded_count: row.try_get("excluded_count")?,
        attempt_count: row.try_get("attempt_count")?,
        accepted_count: row.try_get("accepted_count")?,
        improved_count: row.try_get("improved_count")?,
        reward_per_attempt_qu: row.try_get("reward_per_attempt_qu")?,
        reward_per_accepted_qu: row.try_get("reward_per_accepted_qu")?,
        cost_per_accepted_qu: row.try_get("cost_per_accepted_qu")?,
        accepted_per_attempt_ppm: row.try_get("accepted_per_attempt_ppm")?,
        pps_shadow_rate_ppm: row.try_get("pps_shadow_rate_ppm")?,
        pps_shadow_target_total_qu: row.try_get("pps_shadow_target_total_qu")?,
        pps_shadow_shortfall_total_qu: row.try_get("pps_shadow_shortfall_total_qu")?,
        pps_shadow_epochs_observed: row.try_get("pps_shadow_epochs_observed")?,
        provider_fee_ppm: row.try_get("provider_fee_ppm")?,
        pool_fee_ppm: row.try_get("pool_fee_ppm")?,
        closed_at: row.try_get("closed_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

struct CandidateRow {
    candidate_uuid: Uuid,
    candidate_id: String,
    worker_uuid: Uuid,
    worker_id: String,
    lease_id: String,
    identity: String,
    lease_status: String,
    nonce: i64,
    nonce_hex: Option<String>,
    score: i64,
    child_ann_hash: Option<String>,
    candidate_status: String,
    admissible: Option<bool>,
    submission_dedup_id: Option<String>,
    submission_status: Option<String>,
    submission_epoch: Option<i64>,
    onchain: Option<Value>,
    depth: Option<i64>,
    tree_self_tick: Option<i64>,
    tree_self_index: Option<i64>,
}

async fn load_candidate_rows(
    tx: &mut Transaction<'_, Postgres>,
    epoch: i64,
) -> Result<Vec<CandidateRow>, CloseError> {
    let rows = sqlx::query(
        "SELECT c.id AS candidate_uuid,
                c.candidate_id,
                c.worker_id AS worker_uuid,
                w.worker_id,
                l.lease_id,
                l.identity,
                l.epoch,
                l.status AS lease_status,
                c.nonce,
                c.nonce_hex,
                c.score,
                c.child_ann_hash,
                c.status AS candidate_status,
                c.admissible,
                s.dedup_id AS submission_dedup_id,
                s.status AS submission_status,
                s.epoch AS submission_epoch,
                s.onchain,
                tn.depth,
                tn.self_tick AS tree_self_tick,
                tn.self_index AS tree_self_index
         FROM candidates c
         JOIN leases l ON l.id = c.lease_id
         JOIN workers w ON w.id = c.worker_id
         LEFT JOIN submissions s ON s.candidate_id = c.id
         LEFT JOIN LATERAL (
             SELECT t.depth, t.self_tick, t.self_index
             FROM tree_nodes t
             WHERE t.epoch = l.epoch
               AND t.identity = l.identity
               AND (
                   (c.nonce_hex IS NOT NULL AND lower(t.nonce) = lower(c.nonce_hex))
                   OR (c.nonce_hex IS NULL AND t.nonce = c.nonce::text)
               )
             ORDER BY t.self_tick DESC, t.self_index DESC
             LIMIT 1
         ) tn ON true
         WHERE l.epoch = $1
         ORDER BY c.candidate_id",
    )
    .bind(epoch)
    .fetch_all(&mut **tx)
    .await?;

    rows.into_iter()
        .map(|row| {
            Ok(CandidateRow {
                candidate_uuid: row.try_get("candidate_uuid")?,
                candidate_id: row.try_get("candidate_id")?,
                worker_uuid: row.try_get("worker_uuid")?,
                worker_id: row.try_get("worker_id")?,
                lease_id: row.try_get("lease_id")?,
                identity: row.try_get("identity")?,
                lease_status: row.try_get("lease_status")?,
                nonce: row.try_get("nonce")?,
                nonce_hex: row.try_get("nonce_hex")?,
                score: row.try_get("score")?,
                child_ann_hash: row.try_get("child_ann_hash")?,
                candidate_status: row.try_get("candidate_status")?,
                admissible: row.try_get("admissible")?,
                submission_dedup_id: row.try_get("submission_dedup_id")?,
                submission_status: row.try_get("submission_status")?,
                submission_epoch: row.try_get("submission_epoch")?,
                onchain: row.try_get("onchain")?,
                depth: row.try_get("depth")?,
                tree_self_tick: row.try_get("tree_self_tick")?,
                tree_self_index: row.try_get("tree_self_index")?,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct WeightFlags {
    /// The candidate improved the identity's best-so-far rating at acceptance.
    pub best: bool,
    /// The candidate is on the identity's final best parent chain.
    pub lineage: bool,
    pub prediction: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FrozenEvidence {
    pub candidate_id: String,
    pub lease_id: String,
    pub worker_id: String,
    pub identity: String,
    pub epoch: i64,
    pub nonce: i64,
    pub nonce_hex: Option<String>,
    pub score: i64,
    pub depth: i64,
    pub depth_capped: bool,
    pub lease_status: String,
    pub candidate_status: String,
    pub admissible: Option<bool>,
    pub child_ann_hash: Option<String>,
    pub weight: String,
    pub weight_micros: u64,
    pub caps: Vec<String>,
    pub flags: WeightFlags,
    pub submission_dedup_id: Option<String>,
    pub submission_status: String,
    pub onchain_sha256: String,
    #[serde(skip)]
    pub worker_uuid: Uuid,
    #[serde(skip)]
    pub candidate_uuid: Uuid,
    #[serde(skip)]
    pub reason: String,
}

/// Trusted final-best and final-best-lineage membership, keyed by the indexed
/// tree position. A candidate only earns an improvement factor if its nonce
/// resolved to one of these nodes; a worker body can never claim it.
#[derive(Debug, Default)]
struct ImprovementIndex {
    /// Best-so-far positions in acceptance order.
    best: BTreeSet<(String, i64, i64)>,
    /// Positions on the final best parent chain.
    lineage: BTreeSet<(String, i64, i64)>,
}

async fn load_improvement_index(
    tx: &mut Transaction<'_, Postgres>,
    epoch: i64,
) -> Result<ImprovementIndex, CloseError> {
    // Best-so-far at acceptance: no earlier indexed node for the identity
    // strictly beats this node's rating. Higher shift wins; equal shift uses a
    // lower error. This is the `B_s` factor from the accounting design.
    let best_rows = sqlx::query(
        "SELECT tn.identity, tn.self_tick, tn.self_index
           FROM tree_nodes tn
          WHERE tn.epoch = $1
            AND NOT EXISTS (
                SELECT 1
                  FROM tree_nodes previous
                 WHERE previous.epoch = tn.epoch
                   AND previous.identity = tn.identity
                   AND (
                       previous.self_tick < tn.self_tick
                       OR (
                           previous.self_tick = tn.self_tick
                           AND previous.self_index < tn.self_index
                       )
                   )
                   AND (
                       COALESCE(previous.shift, -1) > COALESCE(tn.shift, -1)
                       OR (
                           COALESCE(previous.shift, -1) = COALESCE(tn.shift, -1)
                           AND COALESCE(previous.score, 9223372036854775807)
                               < COALESCE(tn.score, 9223372036854775807)
                       )
                   )
            )",
    )
    .bind(epoch)
    .fetch_all(&mut **tx)
    .await?;

    let mut index = ImprovementIndex::default();
    for row in best_rows {
        index.best.insert((
            row.try_get("identity")?,
            row.try_get("self_tick")?,
            row.try_get("self_index")?,
        ));
    }

    let lineage_rows = sqlx::query(
        "WITH RECURSIVE ranked AS (
             SELECT identity, self_tick, self_index,
                    row_number() OVER (
                        PARTITION BY identity
                        ORDER BY shift DESC NULLS LAST,
                                 score ASC NULLS LAST,
                                 self_tick DESC,
                                 self_index DESC
                    ) AS rank
               FROM tree_nodes
              WHERE epoch = $1
         ),
         best AS (
             SELECT identity, self_tick, self_index
               FROM ranked
              WHERE rank = 1
         ),
         lineage AS (
             SELECT tn.identity, tn.self_tick, tn.self_index,
                    tn.parent_tick, tn.parent_index
               FROM tree_nodes tn
               JOIN best b
                 ON b.identity = tn.identity
                AND b.self_tick = tn.self_tick
                AND b.self_index = tn.self_index
              WHERE tn.epoch = $1
             UNION
             SELECT parent.identity, parent.self_tick, parent.self_index,
                    parent.parent_tick, parent.parent_index
               FROM tree_nodes parent
               JOIN lineage child
                 ON child.identity = parent.identity
                AND child.parent_tick = parent.self_tick
                AND child.parent_index = parent.self_index
              WHERE parent.epoch = $1
         )
         SELECT identity, self_tick, self_index FROM lineage",
    )
    .bind(epoch)
    .fetch_all(&mut **tx)
    .await?;
    for row in lineage_rows {
        index.lineage.insert((
            row.try_get("identity")?,
            row.try_get("self_tick")?,
            row.try_get("self_index")?,
        ));
    }

    Ok(index)
}

fn freeze_evidence(
    rows: Vec<CandidateRow>,
    epoch: i64,
    policy: &WeightPolicy,
    improvement: &ImprovementIndex,
) -> Result<(Vec<FrozenEvidence>, BTreeMap<String, u64>), CloseError> {
    let mut evidence = Vec::new();
    let mut exclusions: BTreeMap<String, u64> = BTreeMap::new();

    for row in rows {
        if let Some(reason) = ineligible_reason(&row, epoch) {
            *exclusions.entry(reason).or_insert(0) += 1;
            continue;
        }
        let depth_raw = row.depth.unwrap_or(0);
        let depth = depth_raw.clamp(0, DEPTH_CAP);
        let depth_capped = depth_raw > DEPTH_CAP;
        let (best, lineage) = match (row.tree_self_tick, row.tree_self_index) {
            (Some(tick), Some(position)) => {
                let key = (row.identity.clone(), tick, position);
                (
                    improvement.best.contains(&key),
                    improvement.lineage.contains(&key),
                )
            }
            _ => (false, false),
        };
        let base = raw_weight_micros(depth, best, lineage, policy);
        let weight_micros = base.min(policy.omega_max_micros);
        let mut caps = Vec::new();
        if base > policy.omega_max_micros {
            caps.push("solution".to_owned());
        }
        let flags = WeightFlags {
            best,
            lineage,
            prediction: false,
        };
        let onchain_sha256 = match row.onchain.as_ref() {
            Some(onchain) => sha256_hex(
                &serde_json::to_vec(onchain)
                    .map_err(|error| CloseError::Internal(format!("onchain_json: {error}")))?,
            ),
            None => String::new(),
        };
        let reason = format!(
            "base=(1+alpha*d_hat)*(1+beta*lineage)*(1+gamma*best);depth={depth};flags=best:{best},lineage:{lineage},prediction:false;caps={}",
            if caps.is_empty() {
                "none".to_owned()
            } else {
                caps.join(",")
            }
        );
        evidence.push(FrozenEvidence {
            candidate_id: row.candidate_id,
            lease_id: row.lease_id,
            worker_id: row.worker_id,
            identity: row.identity,
            epoch,
            nonce: row.nonce,
            nonce_hex: row.nonce_hex,
            score: row.score,
            depth,
            depth_capped,
            lease_status: row.lease_status,
            candidate_status: row.candidate_status,
            admissible: row.admissible,
            child_ann_hash: row.child_ann_hash,
            weight: micros_to_decimal(weight_micros),
            weight_micros,
            caps,
            flags,
            submission_dedup_id: row.submission_dedup_id,
            submission_status: row.submission_status.unwrap_or_default(),
            onchain_sha256,
            worker_uuid: row.worker_uuid,
            candidate_uuid: row.candidate_uuid,
            reason,
        });
    }

    evidence.sort_by(|left, right| left.candidate_id.cmp(&right.candidate_id));
    Ok((evidence, exclusions))
}

fn ineligible_reason(row: &CandidateRow, epoch: i64) -> Option<String> {
    if !row.candidate_status.eq_ignore_ascii_case("accepted") {
        return Some(format!("candidate_{}", sanitize_key(&row.candidate_status)));
    }
    if row.admissible != Some(true) {
        return Some("not_admissible".to_owned());
    }
    match row.lease_status.to_ascii_lowercase().as_str() {
        "expired" | "rejected" | "retracted" => {
            return Some(format!("lease_{}", sanitize_key(&row.lease_status)));
        }
        _ => {}
    }
    let Some(status) = row.submission_status.as_deref() else {
        return Some("submission_missing".to_owned());
    };
    if status != "scored" {
        return Some(format!("submission_{}", sanitize_key(status)));
    }
    if matches!(row.onchain.as_ref(), None | Some(Value::Null)) {
        return Some("onchain_missing".to_owned());
    }
    if row.submission_epoch != Some(epoch) {
        return Some("submission_epoch_mismatch".to_owned());
    }
    None
}

fn sanitize_key(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// PPLNS contribution weight in micro-units, before the `omega_max` cap.
///
/// `(1 + alpha*d_hat) * (1 + beta*lineage) * (1 + gamma*best)`. Every
/// coefficient is expressed in micro-units so an operator can publish decimal
/// policy without a schema change.
fn raw_weight_micros(depth: i64, best: bool, lineage: bool, policy: &WeightPolicy) -> u64 {
    let scale = u128::from(WEIGHT_SCALE);
    let depth = u128::from(depth.clamp(0, DEPTH_CAP) as u64);
    let depth_hat = depth * scale / u128::from(DEPTH_CAP as u64);
    let base = scale + u128::from(policy.alpha_micros).saturating_mul(depth_hat) / scale;
    let lineage_factor = scale
        + if lineage {
            u128::from(policy.beta_micros)
        } else {
            0
        };
    let best_factor = scale
        + if best {
            u128::from(policy.gamma_micros)
        } else {
            0
        };
    let weight = base
        .saturating_mul(best_factor)
        .saturating_div(scale)
        .saturating_mul(lineage_factor)
        .saturating_div(scale);
    u64::try_from(weight).unwrap_or(u64::MAX)
}

fn divide_floor(numerator: u128, denominator: u128) -> u128 {
    numerator.checked_div(denominator).unwrap_or(0)
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

fn is_zero_string(value: &str) -> bool {
    value == "0" || value.is_empty()
}

/// Fail closed when the close arithmetic cannot be represented by the ledger.
///
/// Invariants:
/// 1. `provider + pool + distributable == gross` (fee floors only remove
///    value once).
/// 2. `sum(allocations) + dust == distributable` (nothing is minted or lost).
/// 3. A positive distributable implies positive total weight.
/// 4. No single allocation exceeds the distributable.
fn check_cycle_invariants(
    gross: u128,
    provider_fee: u128,
    pool_fee: u128,
    distributable: u128,
    allocated: u128,
    dust: u128,
    total_weight: u128,
) -> Result<(), CloseError> {
    if provider_fee
        .saturating_add(pool_fee)
        .saturating_add(distributable)
        != gross
    {
        return Err(CloseError::Internal(
            "cycle_fee_split_does_not_reconstruct_gross".to_owned(),
        ));
    }
    if allocated.saturating_add(dust) != distributable {
        return Err(CloseError::Internal(
            "cycle_allocation_does_not_reconstruct_distributable".to_owned(),
        ));
    }
    if distributable > 0 && total_weight == 0 {
        return Err(CloseError::NoEligibleContributions);
    }
    if allocated > distributable {
        return Err(CloseError::Internal(
            "cycle_allocated_exceeds_distributable".to_owned(),
        ));
    }
    Ok(())
}

/// Verify the postings written by this close before the transaction commits.
///
/// Every transaction must balance, the total `L:MINER:UNPAID` liability must
/// equal the allocation sum, and `R:MINING:GROSS` must net to zero. A failure
/// aborts the close instead of leaving an unpayable ledger.
async fn verify_ledger_invariants(
    tx: &mut Transaction<'_, Postgres>,
    epoch: i64,
    expected_liability: i128,
) -> Result<(), CloseError> {
    let unbalanced: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (
             SELECT p.transaction_id
               FROM ledger_postings p
               JOIN ledger_transactions t ON t.id = p.transaction_id
              WHERE t.epoch = $1
              GROUP BY p.transaction_id
             HAVING sum(p.amount) <> 0
         ) unbalanced",
    )
    .bind(epoch)
    .fetch_one(&mut **tx)
    .await?;
    if unbalanced != 0 {
        return Err(CloseError::Internal(
            "ledger_transaction_unbalanced".to_owned(),
        ));
    }

    let rows = sqlx::query(
        "SELECT p.account,
                COALESCE(sum(p.amount), 0)::numeric(38, 0)::text AS amount
           FROM ledger_postings p
           JOIN ledger_transactions t ON t.id = p.transaction_id
          WHERE t.epoch = $1
          GROUP BY p.account",
    )
    .bind(epoch)
    .fetch_all(&mut **tx)
    .await?;

    let mut balances: BTreeMap<String, i128> = BTreeMap::new();
    for row in rows {
        let account: String = row.try_get("account")?;
        let text: String = row.try_get("amount")?;
        let amount = parse_i128_numeric(&text)
            .ok_or(CloseError::Internal("ledger_amount_not_integer".to_owned()))?;
        balances.insert(account, amount);
    }

    let liability: i128 = balances
        .iter()
        .filter(|(account, _)| account.starts_with(L_MINER_UNPAID_PREFIX))
        .map(|(_, amount)| *amount)
        .sum();
    if liability != -expected_liability {
        return Err(CloseError::Internal("ledger_liability_mismatch".to_owned()));
    }
    if balances.get(R_MINING_GROSS).copied().unwrap_or(0) != 0 {
        return Err(CloseError::Internal("ledger_revenue_not_netted".to_owned()));
    }
    if balances.values().copied().sum::<i128>() != 0 {
        return Err(CloseError::Internal("ledger_epoch_not_balanced".to_owned()));
    }
    Ok(())
}

fn snapshot_hash(evidence: &[FrozenEvidence]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("glyph-pool-accounting-snapshot-v{SNAPSHOT_VERSION}\n").as_bytes());
    match serde_json::to_vec(evidence) {
        Ok(bytes) => hasher.update(&bytes),
        Err(_) => hasher.update(b"[]"),
    }
    hex(&hasher.finalize())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

fn micros_to_decimal(micros: u64) -> String {
    format!("{}.{:06}", micros / WEIGHT_SCALE, micros % WEIGHT_SCALE)
}

fn parse_weight_text(text: &str) -> Option<u64> {
    parse_decimal_u64(text)
}

fn parse_decimal_u64(text: &str) -> Option<u64> {
    let text = text.trim();
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (text, ""),
    };
    if whole.is_empty() || !whole.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !fraction.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let whole: u64 = whole.parse().ok()?;
    let significant = if fraction.len() > 6 {
        if !fraction[6..].chars().all(|c| c == '0') {
            return None;
        }
        &fraction[..6]
    } else {
        fraction
    };
    let mut fraction_bytes = [b'0'; 6];
    let digits = significant.as_bytes();
    fraction_bytes[..digits.len()].copy_from_slice(digits);
    let fraction_text = std::str::from_utf8(&fraction_bytes).ok()?;
    let fraction: u64 = fraction_text.parse().ok()?;
    whole.checked_mul(WEIGHT_SCALE)?.checked_add(fraction)
}

fn parse_decimal_micros(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.contains('.') {
        parse_decimal_u64(text)
    } else {
        let whole: u64 = text.parse().ok()?;
        whole.checked_mul(WEIGHT_SCALE)
    }
}

/// Parse a percentage (for example `1.2`) into parts per million of gross.
fn parse_percent_ppm(text: &str) -> Option<u128> {
    let text = text.trim();
    if text.is_empty() || text.starts_with('-') {
        return None;
    }
    let mut parts = text.split('.');
    let whole = parts.next()?;
    let fraction = parts.next().unwrap_or("");
    if parts.next().is_some() {
        return None;
    }
    if !whole.chars().all(|c| c.is_ascii_digit()) && !whole.is_empty() {
        return None;
    }
    let whole: u128 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    if !fraction.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if fraction.len() > 4 {
        return None;
    }
    let mut fraction_value = 0u128;
    for character in fraction.chars() {
        fraction_value = fraction_value * 10 + u128::from(character.to_digit(10)?);
    }
    let exponent = 4u32.saturating_sub(fraction.len() as u32);
    let fraction_ppm = fraction_value.checked_mul(10u128.checked_pow(exponent)?)?;
    whole.checked_mul(10_000)?.checked_add(fraction_ppm)
}

fn parse_u128_numeric(text: &str) -> Option<u128> {
    let text = text.trim();
    if text.is_empty() || text.starts_with('-') {
        return None;
    }
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (text, ""),
    };
    if !whole.chars().all(|c| c.is_ascii_digit()) || !fraction.chars().all(|c| c == '0') {
        return None;
    }
    whole.parse().ok()
}

/// Parse signed integer text such as `123`, `-5` or `123.000`. The ledger
/// stores integer QU postings, so a non-zero fractional part is a hard error.
fn parse_i128_numeric(text: &str) -> Option<i128> {
    let text = text.trim();
    let (negative, text) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (text, ""),
    };
    if whole.is_empty()
        || !whole.chars().all(|c| c.is_ascii_digit())
        || !fraction.chars().all(|c| c == '0')
    {
        return None;
    }
    let value: i128 = whole.parse().ok()?;
    Some(if negative { -value } else { value })
}

fn to_i128(value: u128) -> Result<i128, CloseError> {
    i128::try_from(value).map_err(|_| CloseError::Internal("amount_exceeds_i128".to_owned()))
}

fn env_text(key: &str) -> Option<String> {
    env::var(key).ok().map(|value| value.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_depth_weight_matches_policy() {
        let policy = WeightPolicy::default();
        assert_eq!(raw_weight_micros(0, false, false, &policy), 1_000_000);
        assert_eq!(raw_weight_micros(1, false, false, &policy), 1_015_625);
        assert_eq!(raw_weight_micros(32, false, false, &policy), 1_500_000);
        assert_eq!(raw_weight_micros(64, false, false, &policy), 2_000_000);
        assert_eq!(raw_weight_micros(65, false, false, &policy), 2_000_000);
        assert_eq!(raw_weight_micros(-4, false, false, &policy), 1_000_000);
    }

    #[test]
    fn improvement_and_lineage_multiply_weight() {
        let policy = WeightPolicy::default();
        assert_eq!(raw_weight_micros(0, false, false, &policy), 1_000_000);
        assert_eq!(raw_weight_micros(64, false, false, &policy), 2_000_000);
        assert_eq!(raw_weight_micros(0, true, false, &policy), 3_000_000);
        assert_eq!(raw_weight_micros(0, false, true, &policy), 3_000_000);
        assert_eq!(raw_weight_micros(0, true, true, &policy), 9_000_000);
    }

    #[test]
    fn improvement_flags_require_indexed_tree_position() {
        let policy = WeightPolicy::default();
        let mut index = ImprovementIndex::default();
        index.best.insert(("ID-1".to_owned(), 10, 0));
        index.lineage.insert(("ID-1".to_owned(), 10, 0));

        let row = test_row("c1", 0, "accepted", Some(true), "scored", true);
        let (evidence, _) = freeze_evidence(vec![row], 242, &policy, &index).unwrap();
        assert!(evidence[0].flags.best);
        assert!(evidence[0].flags.lineage);
        assert_eq!(evidence[0].weight_micros, policy.omega_max_micros);
        assert!(evidence[0].reason.contains("best:true,lineage:true"));

        let mut unindexed = test_row("c2", 0, "accepted", Some(true), "scored", true);
        unindexed.tree_self_tick = None;
        unindexed.tree_self_index = None;
        let (evidence, _) = freeze_evidence(vec![unindexed], 242, &policy, &index).unwrap();
        assert!(!evidence[0].flags.best);
        assert!(!evidence[0].flags.lineage);
        assert_eq!(evidence[0].weight_micros, 1_000_000);
    }

    #[test]
    fn cycle_invariants_fail_closed_on_imbalance() {
        assert!(check_cycle_invariants(150, 9, 2, 139, 139, 0, 10).is_ok());
        assert_eq!(
            check_cycle_invariants(150, 9, 2, 138, 139, 0, 10)
                .unwrap_err()
                .code(),
            "internal_error"
        );
        assert_eq!(
            check_cycle_invariants(150, 9, 2, 139, 138, 0, 10)
                .unwrap_err()
                .code(),
            "internal_error"
        );
        assert_eq!(
            check_cycle_invariants(150, 9, 2, 139, 139, 0, 0)
                .unwrap_err()
                .code(),
            "no_eligible_contributions"
        );
    }

    #[test]
    fn solution_cap_is_applied() {
        let policy = WeightPolicy {
            omega_max_micros: 1_500_000,
            ..WeightPolicy::default()
        };
        let row = test_row("c1", 64, "accepted", Some(true), "scored", true);
        let (evidence, exclusions) =
            freeze_evidence(vec![row], 242, &policy, &ImprovementIndex::default()).unwrap();
        assert!(exclusions.is_empty());
        assert_eq!(evidence[0].weight_micros, 1_500_000);
        assert_eq!(evidence[0].caps, vec!["solution"]);
        assert!(evidence[0].reason.contains("caps=solution"));
    }

    #[test]
    fn ineligible_rows_are_reasoned() {
        let policy = WeightPolicy::default();
        let rows = vec![
            test_row("rejected", 0, "rejected", Some(true), "scored", true),
            test_row("not_admissible", 0, "accepted", Some(false), "scored", true),
            test_row("queued", 0, "accepted", Some(true), "queued", true),
            test_row("no_onchain", 0, "accepted", Some(true), "scored", false),
        ];
        let (evidence, exclusions) =
            freeze_evidence(rows, 242, &policy, &ImprovementIndex::default()).unwrap();
        assert!(evidence.is_empty());
        assert_eq!(exclusions.get("candidate_rejected"), Some(&1));
        assert_eq!(exclusions.get("not_admissible"), Some(&1));
        assert_eq!(exclusions.get("submission_queued"), Some(&1));
        assert_eq!(exclusions.get("onchain_missing"), Some(&1));
    }

    #[test]
    fn expired_and_retracted_rows_are_excluded() {
        let policy = WeightPolicy::default();
        let mut expired_lease = test_row("expired", 0, "accepted", Some(true), "scored", true);
        expired_lease.lease_status = "expired".to_owned();
        let retracted = test_row("retracted", 0, "retracted", Some(true), "scored", true);
        let (evidence, exclusions) = freeze_evidence(
            vec![expired_lease, retracted],
            242,
            &policy,
            &ImprovementIndex::default(),
        )
        .unwrap();
        assert!(evidence.is_empty());
        assert_eq!(exclusions.get("lease_expired"), Some(&1));
        assert_eq!(exclusions.get("candidate_retracted"), Some(&1));
    }

    #[test]
    fn snapshot_hash_is_stable_and_order_independent() {
        let policy = WeightPolicy::default();
        let left = test_row("b", 2, "accepted", Some(true), "scored", true);
        let right = test_row("a", 4, "accepted", Some(true), "scored", true);
        let (mut evidence, _) =
            freeze_evidence(vec![left], 242, &policy, &ImprovementIndex::default()).unwrap();
        let (mut more, _) =
            freeze_evidence(vec![right], 242, &policy, &ImprovementIndex::default()).unwrap();
        evidence.append(&mut more);
        evidence.sort_by(|left, right| left.candidate_id.cmp(&right.candidate_id));
        let forward = snapshot_hash(&evidence);
        evidence.reverse();
        evidence.sort_by(|left, right| left.candidate_id.cmp(&right.candidate_id));
        let backward = snapshot_hash(&evidence);
        assert_eq!(forward, backward);
        assert_eq!(forward.len(), 64);
    }

    #[test]
    fn shadow_pps_target_and_shortfall_are_diagnostic() {
        let mut weights = BTreeMap::new();
        weights.insert("w1".to_owned(), 2_000_000u128);
        weights.insert("w2".to_owned(), 1_000_000u128);
        let allocations = vec![
            WorkerAllocation {
                worker_id: "w1".to_owned(),
                weight: "2.000000".to_owned(),
                amount_qu: "1".to_owned(),
            },
            WorkerAllocation {
                worker_id: "w2".to_owned(),
                weight: "1.000000".to_owned(),
                amount_qu: "5".to_owned(),
            },
        ];
        let shadow = ShadowPps::compute(&weights, &allocations, 1_000_000);
        assert_eq!(shadow.rate_ppm, 1_000_000);
        assert_eq!(
            shadow.target_by_worker.get("w1").map(String::as_str),
            Some("2")
        );
        assert_eq!(
            shadow.target_by_worker.get("w2").map(String::as_str),
            Some("1")
        );
        assert_eq!(shadow.target_total_qu, 3);
        // w1 is short by 1; w2's surplus never offsets another worker.
        assert_eq!(shadow.shortfall_total_qu, 1);
        assert_eq!(shadow.persisted_rate_ppm(), Some(1_000_000));
    }

    #[test]
    fn zero_shadow_rate_is_inert_and_share_model_is_enforced() {
        let mut weights = BTreeMap::new();
        weights.insert("w1".to_owned(), 2_000_000u128);
        let allocations = vec![WorkerAllocation {
            worker_id: "w1".to_owned(),
            weight: "2.000000".to_owned(),
            amount_qu: "10".to_owned(),
        }];
        let shadow = ShadowPps::compute(&weights, &allocations, 0);
        assert!(shadow.target_by_worker.is_empty());
        assert_eq!(shadow.target_total_qu, 0);
        assert_eq!(shadow.shortfall_total_qu, 0);
        assert_eq!(shadow.persisted_rate_ppm(), None);

        assert_eq!(ClosePolicy::default().shadow_rate_ppm().unwrap(), 0);
        let unsupported = ClosePolicy {
            share_model: "pps".to_owned(),
            ..ClosePolicy::default()
        };
        assert_eq!(
            unsupported.shadow_rate_ppm().unwrap_err().code(),
            "share_model_unsupported"
        );
    }

    #[test]
    fn floors_and_dust() {
        let distributable = 139_200_000u128;
        let weights = [50u128, 30, 20, 10];
        let total: u128 = weights.iter().sum();
        let amounts: Vec<u128> = weights
            .iter()
            .map(|weight| distributable * weight / total)
            .collect();
        assert_eq!(
            amounts,
            vec![63_272_727, 37_963_636, 25_309_090, 12_654_545]
        );
        let dust = distributable - amounts.iter().sum::<u128>();
        assert_eq!(dust, 2);
    }

    #[test]
    fn fees_use_post_donation_gross() {
        let gross = 150_000_000u128;
        let provider = gross * PROVIDER_FEE_PPM / PPM;
        let pool = gross * parse_percent_ppm("1.2").unwrap() / PPM;
        assert_eq!(provider, 9_000_000);
        assert_eq!(pool, 1_800_000);
        assert_eq!(gross - provider - pool, 139_200_000);
    }

    #[test]
    fn percent_parser_rejects_extra_precision() {
        assert_eq!(parse_percent_ppm("1.2"), Some(12_000));
        assert_eq!(parse_percent_ppm("0.125"), Some(1_250));
        assert_eq!(parse_percent_ppm("6"), Some(60_000));
        assert_eq!(parse_percent_ppm("1.23456"), None);
        assert_eq!(parse_percent_ppm("-1"), None);
    }

    #[test]
    fn numeric_parsing_is_strict() {
        assert_eq!(parse_u128_numeric("150000000"), Some(150_000_000));
        assert_eq!(parse_u128_numeric("150000000.000"), Some(150_000_000));
        assert_eq!(parse_u128_numeric("150.5"), None);
        assert_eq!(parse_u128_numeric("-1"), None);
        assert_eq!(parse_weight_text("2.000000000000000000"), Some(2_000_000));
        assert_eq!(parse_weight_text("0"), Some(0));
    }

    fn test_row(
        candidate_id: &str,
        depth: i64,
        status: &str,
        admissible: Option<bool>,
        submission_status: &str,
        onchain: bool,
    ) -> CandidateRow {
        CandidateRow {
            candidate_uuid: Uuid::new_v4(),
            candidate_id: candidate_id.to_owned(),
            worker_uuid: Uuid::new_v4(),
            worker_id: "worker-1".to_owned(),
            lease_id: "lease-1".to_owned(),
            identity: "ID-1".to_owned(),
            lease_status: "issued".to_owned(),
            nonce: 1,
            nonce_hex: Some("00".repeat(32)),
            score: 100,
            child_ann_hash: Some("ann".to_owned()),
            candidate_status: status.to_owned(),
            admissible,
            submission_dedup_id: Some("dedup".to_owned()),
            submission_status: Some(submission_status.to_owned()),
            submission_epoch: Some(242),
            onchain: onchain.then(|| json!({"tick": 10})),
            depth: Some(depth),
            tree_self_tick: Some(10),
            tree_self_index: Some(0),
        }
    }
}

#[cfg(test)]
mod db_tests {
    use std::{
        env,
        sync::atomic::{AtomicU64, Ordering},
    };

    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use serde_json::json;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    use super::*;

    static SCHEMA_COUNTER: AtomicU64 = AtomicU64::new(0);

    const EPOCH: i64 = 242;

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
            "accounting_test_{}_{}",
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
        for migration in [
            include_str!("../../../migrations/0001_init.sql"),
            include_str!("../../../migrations/0002_live_index.sql"),
            include_str!("../../../migrations/0003_dry_run.sql"),
            include_str!("../../../migrations/0004_control_plane.sql"),
            include_str!("../../../migrations/0005_accounting.sql"),
            include_str!("../../../migrations/0012_accounting_metrics.sql"),
            include_str!("../../../migrations/0015_pps_shadow.sql"),
        ] {
            sqlx::raw_sql(migration).execute(&pool).await.ok()?;
        }
        admin.close().await;
        Some(pool)
    }

    struct Seed {
        worker_id: Uuid,
        lease_uuid: Uuid,
    }

    async fn seed_epoch(pool: &PgPool, fee: &str) {
        sqlx::query(
            "INSERT INTO epochs (epoch, tick, seats_target, pool_fee_percent, provider_fee_percent)
             VALUES ($1, 100, 225, $2::numeric, 6.0)",
        )
        .bind(EPOCH)
        .bind(fee)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn seed_revenue(pool: &PgPool, amount: &str) {
        sqlx::query(
            "INSERT INTO revenue_observations (
                epoch, identity, amount_qu, source, reference, confidence, donation_applied
             ) VALUES ($1, 'ID-1', $2::numeric, 'statement', 'stmt-1', 'final', true)",
        )
        .bind(EPOCH)
        .bind(amount)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn seed(pool: &PgPool) -> Seed {
        let worker_id = Uuid::new_v4();
        let lease_uuid = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO workers (id, worker_id, name, version, token_hash)
             VALUES ($1, 'worker-1', 'worker', '0.1.0', 'hash-1')",
        )
        .bind(worker_id)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO leases (
                id, lease_id, worker_id, identity, epoch, anchor_tick,
                nonce_start, nonce_count, task_hash, status, expires_at_tick
             ) VALUES ($1, 'lease-1', $2, 'ID-1', $3, 100, 0, 1000, 'task', 'issued', 200)",
        )
        .bind(lease_uuid)
        .bind(worker_id)
        .bind(EPOCH)
        .execute(pool)
        .await
        .unwrap();
        Seed {
            worker_id,
            lease_uuid,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_candidate(
        pool: &PgPool,
        seed: &Seed,
        candidate_id: &str,
        candidate_status: &str,
        admissible: bool,
        submission_status: &str,
        onchain: bool,
        nonce: i64,
    ) {
        let candidate_uuid = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO candidates (
                id, candidate_id, lease_id, worker_id, nonce, score,
                payload_hash, status, nonce_hex, admissible
             ) VALUES ($1, $2, $3, $4, $5, 100, 'payload', $6, NULL, $7)",
        )
        .bind(candidate_uuid)
        .bind(candidate_id)
        .bind(seed.lease_uuid)
        .bind(seed.worker_id)
        .bind(nonce)
        .bind(candidate_status)
        .bind(admissible)
        .execute(pool)
        .await
        .unwrap();
        let onchain = onchain.then(|| json!({"tick": 10}));
        sqlx::query(
            "INSERT INTO submissions (
                candidate_id, dedup_id, epoch, identity, parent_tick, parent_index,
                anchor_tick, nonce, claimed_score, mode, status, onchain
             ) VALUES ($1, $2, $3, 'ID-1', 1, 0, 100, $4::text, 100, 'canary', $5, $6)",
        )
        .bind(candidate_uuid)
        .bind(format!("dedup-{candidate_id}"))
        .bind(EPOCH)
        .bind(nonce.to_string())
        .bind(submission_status)
        .bind(onchain)
        .execute(pool)
        .await
        .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_tree_node(
        pool: &PgPool,
        identity: &str,
        self_tick: i64,
        self_index: i64,
        parent: Option<(i64, i64)>,
        depth: i64,
        score: i64,
        shift: i64,
        nonce: &str,
    ) {
        let (parent_tick, parent_index) = match parent {
            Some((tick, index)) => (Some(tick), Some(index)),
            None => (None, None),
        };
        sqlx::query(
            "INSERT INTO tree_nodes (
                epoch, identity, self_tick, self_index, parent_tick, parent_index,
                anchor_tick, depth, score, shift, child_count, nonce,
                raw, raw_bytes, raw_sha256
             ) VALUES ($1, $2, $3, $4, $5, $6, 100, $7, $8, $9, 0, $10,
                       '{}'::jsonb, ''::bytea, 'x')",
        )
        .bind(EPOCH)
        .bind(identity)
        .bind(self_tick)
        .bind(self_index)
        .bind(parent_tick)
        .bind(parent_index)
        .bind(depth)
        .bind(score)
        .bind(shift)
        .bind(nonce)
        .execute(pool)
        .await
        .unwrap();
    }

    fn policy() -> ClosePolicy {
        ClosePolicy::default()
    }

    fn shadow_policy(rate_ppm: u64) -> ClosePolicy {
        ClosePolicy {
            pps_rate_ppm: rate_ppm,
            ..ClosePolicy::default()
        }
    }

    #[tokio::test]
    async fn close_is_idempotent_and_deterministic() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch(&pool, "1.2").await;
        seed_revenue(&pool, "150000000").await;
        let seed = seed(&pool).await;
        seed_candidate(&pool, &seed, "c1", "accepted", true, "scored", true, 1).await;
        seed_candidate(&pool, &seed, "c2", "accepted", true, "scored", true, 2).await;

        let first = close_epoch(&pool, EPOCH, false, &policy()).await.unwrap();
        assert_eq!(first.status, "closed");
        assert_eq!(first.gross_qu, "150000000");
        assert_eq!(first.provider_fee_qu, "9000000");
        assert_eq!(first.pool_fee_qu, "1800000");
        assert_eq!(first.distributable_qu, "139200000");
        assert_eq!(first.eligible_candidates, 2);
        assert_eq!(first.excluded_candidates, 0);
        assert_eq!(first.attempts, 1);
        assert_eq!(first.accepted, 2);
        assert_eq!(first.improved, 0);
        assert_eq!(first.operations_fee_qu, "10800000");
        assert_eq!(first.operations_fee_ppm, 72_000);
        assert_eq!(first.reward_per_attempt_qu, "139200000");
        assert_eq!(first.reward_per_accepted_qu, "69600000");
        assert_eq!(first.cost_per_accepted_qu, "5400000");
        assert_eq!(first.accepted_per_attempt_ppm, 2_000_000);
        assert_eq!(first.pps_shadow_rate_ppm, 0);
        assert!(first.pps_shadow_target_qu.is_empty());
        assert_eq!(first.pps_shadow_target_total_qu, "0");
        assert_eq!(first.pps_shadow_shortfall_total_qu, "0");
        assert_eq!(first.pps_shadow_epochs_observed, 0);
        let serialized = serde_json::to_value(&first).unwrap();
        assert!(serialized.get("pps_shadow_rate_ppm").is_none());
        assert!(serialized.get("pps_shadow_target_qu").is_none());
        assert!(serialized.get("pps_shadow_target_total_qu").is_none());
        assert!(serialized.get("pps_shadow_shortfall_total_qu").is_none());
        assert!(serialized.get("pps_shadow_epochs_observed").is_none());
        let debug_snapshot = first.snapshot_sha256.clone();

        let second = close_epoch(&pool, EPOCH, false, &policy()).await.unwrap();
        assert_eq!(second.status, "idempotent");
        assert_eq!(second.snapshot_sha256, debug_snapshot);
        assert_eq!(second.ledger_transactions, first.ledger_transactions);

        let ledger: i64 =
            sqlx::query_scalar("SELECT count(*) FROM ledger_transactions WHERE epoch = $1")
                .bind(EPOCH)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(ledger, first.ledger_transactions as i64);
        let weights: i64 =
            sqlx::query_scalar("SELECT count(*) FROM share_weights WHERE epoch = $1")
                .bind(EPOCH)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(weights, 2);

        let balanced: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM (
                SELECT transaction_id
                FROM ledger_postings
                GROUP BY transaction_id
                HAVING sum(amount) <> 0
             ) t",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(balanced, 0);
    }

    #[tokio::test]
    async fn shadow_pps_is_measured_without_ledger_or_liability_change() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch(&pool, "1.2").await;
        seed_revenue(&pool, "150000000").await;
        let seed = seed(&pool).await;
        seed_candidate(&pool, &seed, "c1", "accepted", true, "scored", true, 1).await;
        seed_candidate(&pool, &seed, "c2", "accepted", true, "scored", true, 2).await;

        // 1e14 ppm = 100,000,000 QU per whole weight unit. Two weight units
        // promise 200,000,000 QU against 139,200,000 distributable.
        let rate_ppm = 100_000_000_000_000u64;
        let report = close_epoch(&pool, EPOCH, false, &shadow_policy(rate_ppm))
            .await
            .unwrap();
        assert_eq!(report.status, "closed");
        assert_eq!(report.pps_shadow_rate_ppm, rate_ppm);
        assert_eq!(report.pps_shadow_target_total_qu, "200000000");
        assert_eq!(report.pps_shadow_shortfall_total_qu, "60800000");
        assert_eq!(report.pps_shadow_epochs_observed, 1);
        let worker_id = report.workers[0].worker_id.clone();
        assert_eq!(
            report
                .pps_shadow_target_qu
                .get(&worker_id)
                .map(String::as_str),
            Some("200000000")
        );

        let row = sqlx::query(
            "SELECT pps_shadow_rate_ppm,
                    pps_shadow_target_total_qu::text AS target_total,
                    pps_shadow_shortfall_total_qu::text AS shortfall_total,
                    pps_shadow_epochs_observed
               FROM epoch_cycles WHERE epoch = $1",
        )
        .bind(EPOCH)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row.get::<Option<i64>, _>("pps_shadow_rate_ppm"),
            Some(rate_ppm as i64)
        );
        assert_eq!(row.get::<String, _>("target_total"), "200000000");
        assert_eq!(row.get::<String, _>("shortfall_total"), "60800000");
        assert_eq!(row.get::<i64, _>("pps_shadow_epochs_observed"), 1);

        // No shadow posting exists and the ledger still carries exactly the
        // PPLNS liability plus dust.
        let pps_transactions: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM ledger_transactions
              WHERE kind ILIKE '%pps%' OR reference ILIKE '%pps%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(pps_transactions, 0);

        let allocated: u128 = report
            .workers
            .iter()
            .map(|worker| parse_u128_numeric(&worker.amount_qu).unwrap())
            .sum();
        let liability: String = sqlx::query_scalar(
            "SELECT COALESCE(sum(amount), 0)::text FROM ledger_postings
              WHERE account LIKE 'L:MINER:UNPAID:%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            parse_i128_numeric(&liability),
            Some(-i128::try_from(allocated).unwrap())
        );

        let reserve: String = sqlx::query_scalar(
            "SELECT COALESCE(sum(amount), 0)::text FROM ledger_postings
              WHERE account = $1",
        )
        .bind(E_POOL_RESERVE)
        .fetch_one(&pool)
        .await
        .unwrap();
        let dust = parse_u128_numeric(&report.reserve_dust_qu).unwrap();
        assert_eq!(
            parse_i128_numeric(&reserve),
            Some(-i128::try_from(dust).unwrap())
        );
    }

    #[tokio::test]
    async fn closed_epoch_shadow_rate_change_fails_closed() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch(&pool, "1.2").await;
        seed_revenue(&pool, "150000000").await;
        let seed = seed(&pool).await;
        seed_candidate(&pool, &seed, "c1", "accepted", true, "scored", true, 1).await;

        close_epoch(&pool, EPOCH, false, &policy()).await.unwrap();
        let error = close_epoch(&pool, EPOCH, false, &shadow_policy(1_000_000))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "epoch_closed_snapshot_mismatch");
        let rate: Option<i64> =
            sqlx::query_scalar("SELECT pps_shadow_rate_ppm FROM epoch_cycles WHERE epoch = $1")
                .bind(EPOCH)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(rate, None);
    }

    #[tokio::test]
    async fn ineligible_candidates_are_excluded() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch(&pool, "1.2").await;
        seed_revenue(&pool, "150000000").await;
        let seed = seed(&pool).await;
        seed_candidate(&pool, &seed, "good", "accepted", true, "scored", true, 1).await;
        seed_candidate(
            &pool, &seed, "rejected", "rejected", true, "scored", true, 2,
        )
        .await;
        seed_candidate(&pool, &seed, "queued", "accepted", true, "queued", false, 3).await;
        seed_candidate(
            &pool, &seed, "no-chain", "accepted", true, "scored", false, 4,
        )
        .await;

        let report = close_epoch(&pool, EPOCH, false, &policy()).await.unwrap();
        assert_eq!(report.eligible_candidates, 1);
        assert_eq!(report.excluded_candidates, 3);
        assert_eq!(report.exclusions.get("candidate_rejected"), Some(&1));
        assert_eq!(report.exclusions.get("submission_queued"), Some(&1));
        assert_eq!(report.exclusions.get("onchain_missing"), Some(&1));
        assert_eq!(report.workers.len(), 1);
        assert_eq!(report.workers[0].amount_qu, report.distributable_qu);
    }

    #[tokio::test]
    async fn dry_run_is_stable_and_writes_nothing() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch(&pool, "1.2").await;
        seed_revenue(&pool, "150000000").await;
        let seed = seed(&pool).await;
        seed_candidate(&pool, &seed, "c1", "accepted", true, "scored", true, 1).await;

        let first = close_epoch(&pool, EPOCH, true, &policy()).await.unwrap();
        let second = close_epoch(&pool, EPOCH, true, &policy()).await.unwrap();
        assert_eq!(first.status, "dry_run");
        assert_eq!(second.snapshot_sha256, first.snapshot_sha256);
        let cycles: i64 = sqlx::query_scalar("SELECT count(*) FROM epoch_cycles")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(cycles, 0);
        let ledger: i64 = sqlx::query_scalar("SELECT count(*) FROM ledger_transactions")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(ledger, 0);
    }

    #[tokio::test]
    async fn close_fails_without_revenue_evidence() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch(&pool, "1.2").await;
        let seed = seed(&pool).await;
        seed_candidate(&pool, &seed, "c1", "accepted", true, "scored", true, 1).await;

        let error = close_epoch(&pool, EPOCH, false, &policy())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "revenue_observations_missing");
        let cycles: i64 = sqlx::query_scalar("SELECT count(*) FROM epoch_cycles")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(cycles, 0);
    }

    #[tokio::test]
    async fn summary_reports_cycle_and_weights() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch(&pool, "1.2").await;
        seed_revenue(&pool, "150000000").await;
        let seed = seed(&pool).await;
        seed_candidate(&pool, &seed, "c1", "accepted", true, "scored", true, 1).await;
        seed_candidate(&pool, &seed, "c2", "rejected", true, "scored", true, 2).await;
        close_epoch(&pool, EPOCH, false, &policy()).await.unwrap();

        let summary = summary(&pool, Some(EPOCH)).await.unwrap();
        let cycle = summary.cycle.unwrap();
        assert_eq!(cycle.status, "closed");
        assert_eq!(cycle.distributable_qu, "139200000");
        assert_eq!(cycle.operations_fee_qu, "10800000");
        assert_eq!(cycle.operations_fee_ppm, Some(72_000));
        assert_eq!(cycle.attempt_count, 1);
        assert_eq!(cycle.accepted_count, 1);
        assert_eq!(cycle.cost_per_accepted_qu, "10800000");
        assert_eq!(summary.counts.candidates_total, 2);
        assert_eq!(summary.counts.candidates_eligible, 1);
        assert_eq!(summary.weights.rows, 1);
        assert!(!summary.payouts.promised);
    }

    #[tokio::test]
    async fn close_weights_best_and_lineage_from_indexed_tree() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping: DATABASE_URL/TEST_DATABASE_URL not set");
            return;
        };
        seed_epoch(&pool, "1.2").await;
        seed_revenue(&pool, "150000000").await;
        let seed = seed(&pool).await;
        seed_candidate(&pool, &seed, "c1", "accepted", true, "scored", true, 1).await;
        seed_candidate(&pool, &seed, "c2", "accepted", true, "scored", true, 2).await;
        // c1 is the root child and best-so-far; c2 strictly improves it and is
        // on the final best lineage.
        seed_tree_node(&pool, "ID-1", 10, 0, None, 0, 100, 1, "1").await;
        seed_tree_node(&pool, "ID-1", 11, 0, Some((10, 0)), 1, 90, 1, "2").await;

        let report = close_epoch(&pool, EPOCH, false, &policy()).await.unwrap();
        assert_eq!(report.attempts, 1);
        assert_eq!(report.accepted, 2);
        assert_eq!(report.improved, 2);
        // Both are best-so-far and on the final lineage, so each raw weight
        // exceeds the 4.0 cap; the worker total is 8.0.
        assert_eq!(report.workers[0].weight, "8.000000");

        let rows = sqlx::query(
            "SELECT c.candidate_id,
                    (sw.evidence->'flags'->>'best')::bool AS best,
                    (sw.evidence->'flags'->>'lineage')::bool AS lineage
               FROM share_weights sw
               JOIN candidates c ON c.id = sw.candidate_id
              WHERE sw.epoch = $1
              ORDER BY c.candidate_id",
        )
        .bind(EPOCH)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get::<String, _>("candidate_id"), "c1");
        assert!(rows[0].get::<bool, _>("best"));
        assert!(rows[0].get::<bool, _>("lineage"));
        assert_eq!(rows[1].get::<String, _>("candidate_id"), "c2");
        assert!(rows[1].get::<bool, _>("best"));
        assert!(rows[1].get::<bool, _>("lineage"));
    }

    #[tokio::test]
    async fn close_requires_token_at_http_layer() {
        let state = Arc::new(Service::new(None, Some("secret".to_owned())));
        let app = app(state);
        let request = Request::builder()
            .method("POST")
            .uri("/v1/accounting/close")
            .header("content-type", "application/json")
            .body(Body::from(json!({"epoch": EPOCH}).to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let request = Request::builder()
            .method("POST")
            .uri("/v1/accounting/close")
            .header("content-type", "application/json")
            .header("authorization", "Bearer secret")
            .body(Body::from(json!({"epoch": EPOCH}).to_string()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"], "database_unavailable");
    }
}
