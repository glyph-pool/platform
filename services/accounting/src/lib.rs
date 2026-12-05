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
//! Weight policy (phase 1): `omega = 1 + min(depth, 64)/64`, capped by
//! `OMEGA_MAX` (default 4.0). The `best`/`lineage`/`prediction` factors from
//! `docs/04-accounting.md` are represented as explicit false flags in the
//! frozen evidence so richer policy can be added without changing the
//! snapshot format.

use std::{collections::BTreeMap, env, sync::Arc};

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
/// Snapshot format version written into the hash prelude.
const SNAPSHOT_VERSION: u32 = 1;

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
}

impl Default for WeightPolicy {
    fn default() -> Self {
        Self {
            omega_max_micros: DEFAULT_OMEGA_MAX_MICROS,
        }
    }
}

/// Inputs to a close beyond the candidate evidence.
#[derive(Debug, Clone, Default)]
pub struct ClosePolicy {
    /// Pool fee in parts per million. Used only when `epochs.pool_fee_percent`
    /// is absent. Example: 1.2% = 12_000.
    pub pool_fee_ppm: Option<u128>,
    pub weights: WeightPolicy,
}

impl ClosePolicy {
    pub fn from_env() -> Self {
        let pool_fee_ppm = env_text("POOL_FEE_PERCENT").and_then(|text| parse_percent_ppm(&text));
        let omega_max_micros = env_text("OMEGA_MAX")
            .and_then(|text| parse_decimal_micros(&text))
            .unwrap_or(DEFAULT_OMEGA_MAX_MICROS);
        Self {
            pool_fee_ppm,
            weights: WeightPolicy { omega_max_micros },
        }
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
    .bind(i64::from(body.amount_qu))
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
    pub distributable_qu: String,
    pub reserve_dust_qu: String,
    pub total_weight: String,
    pub eligible_candidates: usize,
    pub excluded_candidates: usize,
    pub exclusions: BTreeMap<String, u64>,
    pub workers: Vec<WorkerAllocation>,
    pub ledger_transactions: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CycleSummary {
    pub status: String,
    pub snapshot_sha256: Option<String>,
    pub gross_qu: String,
    pub provider_fee_qu: String,
    pub pool_fee_qu: String,
    pub distributable_qu: String,
    pub reserve_qu: String,
    pub eligible_count: i64,
    pub excluded_count: i64,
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
    let (evidence, exclusions) = freeze_evidence(rows, epoch, &policy.weights)?;
    let snapshot_sha256 = snapshot_hash(&evidence);

    let provider_fee = gross.saturating_mul(PROVIDER_FEE_PPM) / PPM;
    let pool_fee = gross.saturating_mul(pool_fee_ppm) / PPM;
    let fees = provider_fee.saturating_add(pool_fee);
    if fees > gross {
        return Err(CloseError::FeesExceedGross);
    }
    let distributable = gross - fees;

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

    let report = CloseReport {
        status: "dry_run".to_owned(),
        epoch,
        dry_run,
        snapshot_sha256: snapshot_sha256.clone(),
        gross_qu: gross.to_string(),
        provider_fee_qu: provider_fee.to_string(),
        pool_fee_qu: pool_fee.to_string(),
        distributable_qu: distributable.to_string(),
        reserve_dust_qu: dust.to_string(),
        total_weight: micros_to_decimal(u64::try_from(total_weight).unwrap_or(u64::MAX)),
        eligible_candidates: evidence.len(),
        excluded_candidates,
        exclusions: exclusions.clone(),
        workers: allocations.clone(),
        ledger_transactions: 0,
    };

    if let Some(cycle) = existing.as_ref() {
        if cycle.status == "closed" {
            let same = cycle.snapshot_sha256.as_deref() == Some(snapshot_sha256.as_str())
                && parse_u128_numeric(&cycle.gross_qu) == Some(gross)
                && parse_u128_numeric(&cycle.provider_fee_qu) == Some(provider_fee)
                && parse_u128_numeric(&cycle.pool_fee_qu) == Some(pool_fee)
                && parse_u128_numeric(&cycle.distributable_qu) == Some(distributable)
                && parse_u128_numeric(&cycle.reserve_qu) == Some(dust)
                && cycle.eligible_count == evidence.len() as i64
                && cycle.excluded_count == excluded_candidates as i64
                && cycle.provider_fee_ppm == Some(PROVIDER_FEE_PPM as i64)
                && cycle.pool_fee_ppm == Some(pool_fee_ppm as i64);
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
            provider_fee_qu, pool_fee_qu, distributable_qu, closed_at, updated_at,
            provider_fee_ppm, pool_fee_ppm, reserve_qu, eligible_count, excluded_count
         ) VALUES (
            $1, $1, 'closed', $2, $3::numeric, $4::numeric, $5::numeric, $6::numeric,
            now(), now(), $7, $8, $9::numeric, $10, $11
         )
         ON CONFLICT (epoch) DO UPDATE SET
            revenue_epoch = EXCLUDED.revenue_epoch,
            status = 'closed',
            snapshot_sha256 = EXCLUDED.snapshot_sha256,
            gross_qu = EXCLUDED.gross_qu,
            provider_fee_qu = EXCLUDED.provider_fee_qu,
            pool_fee_qu = EXCLUDED.pool_fee_qu,
            distributable_qu = EXCLUDED.distributable_qu,
            closed_at = EXCLUDED.closed_at,
            updated_at = EXCLUDED.updated_at,
            provider_fee_ppm = EXCLUDED.provider_fee_ppm,
            pool_fee_ppm = EXCLUDED.pool_fee_ppm,
            reserve_qu = EXCLUDED.reserve_qu,
            eligible_count = EXCLUDED.eligible_count,
            excluded_count = EXCLUDED.excluded_count",
    )
    .bind(epoch)
    .bind(&snapshot_sha256)
    .bind(gross.to_string())
    .bind(provider_fee.to_string())
    .bind(pool_fee.to_string())
    .bind(distributable.to_string())
    .bind(PROVIDER_FEE_PPM as i64)
    .bind(pool_fee_ppm as i64)
    .bind(dust.to_string())
    .bind(evidence.len() as i64)
    .bind(excluded_candidates as i64)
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
    distributable_qu: String,
    reserve_qu: String,
    eligible_count: i64,
    excluded_count: i64,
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
            distributable_qu: self.distributable_qu,
            reserve_qu: self.reserve_qu,
            eligible_count: self.eligible_count,
            excluded_count: self.excluded_count,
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
    distributable_qu::text AS distributable_qu,
    COALESCE(reserve_qu, 0)::text AS reserve_qu,
    eligible_count,
    excluded_count,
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
        distributable_qu: row.try_get("distributable_qu")?,
        reserve_qu: row.try_get("reserve_qu")?,
        eligible_count: row.try_get("eligible_count")?,
        excluded_count: row.try_get("excluded_count")?,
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
                tn.depth
         FROM candidates c
         JOIN leases l ON l.id = c.lease_id
         JOIN workers w ON w.id = c.worker_id
         LEFT JOIN submissions s ON s.candidate_id = c.id
         LEFT JOIN LATERAL (
             SELECT t.depth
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
            })
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct WeightFlags {
    pub best: bool,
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

fn freeze_evidence(
    rows: Vec<CandidateRow>,
    epoch: i64,
    policy: &WeightPolicy,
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
        let base = base_weight_micros(depth);
        let weight_micros = base.min(policy.omega_max_micros);
        let mut caps = Vec::new();
        if base > policy.omega_max_micros {
            caps.push("solution".to_owned());
        }
        let flags = WeightFlags {
            best: false,
            lineage: false,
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
            "base=1+d_hat;depth={depth};flags=best:false,lineage:false,prediction:false;caps={}",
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

fn base_weight_micros(depth: i64) -> u64 {
    let depth = depth.clamp(0, DEPTH_CAP) as u64;
    WEIGHT_SCALE + depth * (WEIGHT_SCALE / DEPTH_CAP as u64)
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
    fn base_weight_matches_policy() {
        assert_eq!(base_weight_micros(0), 1_000_000);
        assert_eq!(base_weight_micros(1), 1_015_625);
        assert_eq!(base_weight_micros(32), 1_500_000);
        assert_eq!(base_weight_micros(64), 2_000_000);
        assert_eq!(base_weight_micros(65), 2_000_000);
        assert_eq!(base_weight_micros(-4), 1_000_000);
    }

    #[test]
    fn solution_cap_is_applied() {
        let policy = WeightPolicy {
            omega_max_micros: 1_500_000,
        };
        let row = test_row("c1", 64, "accepted", Some(true), "scored", true);
        let (evidence, exclusions) = freeze_evidence(vec![row], 242, &policy).unwrap();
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
        let (evidence, exclusions) = freeze_evidence(rows, 242, &policy).unwrap();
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
        let (evidence, exclusions) =
            freeze_evidence(vec![expired_lease, retracted], 242, &policy).unwrap();
        assert!(evidence.is_empty());
        assert_eq!(exclusions.get("lease_expired"), Some(&1));
        assert_eq!(exclusions.get("candidate_retracted"), Some(&1));
    }

    #[test]
    fn snapshot_hash_is_stable_and_order_independent() {
        let policy = WeightPolicy::default();
        let left = test_row("b", 2, "accepted", Some(true), "scored", true);
        let right = test_row("a", 4, "accepted", Some(true), "scored", true);
        let (mut evidence, _) = freeze_evidence(vec![left], 242, &policy).unwrap();
        let (mut more, _) = freeze_evidence(vec![right], 242, &policy).unwrap();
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

    fn policy() -> ClosePolicy {
        ClosePolicy {
            pool_fee_ppm: None,
            weights: WeightPolicy::default(),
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
        assert_eq!(summary.counts.candidates_total, 2);
        assert_eq!(summary.counts.candidates_eligible, 1);
        assert_eq!(summary.weights.rows, 1);
        assert!(!summary.payouts.promised);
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
