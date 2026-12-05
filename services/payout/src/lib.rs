//! Glyph Pool payout control plane.
//!
//! This service decides *who is owed what*, records a two-person approval and
//! emits a deterministic, unsigned transfer instruction for an HSM/custodian
//! signer. It deliberately cannot sign, derive a key, hold a seed, broadcast
//! or write provider state: the only write surface is the local Postgres
//! payout tables.
//!
//! Flow:
//! - `POST /v1/payout/plan` reads the closed epoch's `L:MINER:UNPAID:*`
//!   liability postings and creates one `payout_intents` row per worker, using
//!   only the trusted `payout_recipients` mapping. The epoch must be closed,
//!   its revenue observations final/attested after the donation table, and the
//!   received revenue must cover the provider + pool operations cost and the
//!   ledger liability; any shortfall fails closed.
//! - `POST /v1/payout/batch` groups approved/instruction-ready intents into
//!   deterministic 25-recipient unsigned batch instructions and reports the
//!   nonce saving. Changed bytes for an already-stored batch fail closed.
//! - `POST /v1/payout/{id}/approve` records distinct approvers until two
//!   approve the intent.
//! - `GET  /v1/payout/{id}/instruction` freezes an unsigned instruction and
//!   its SHA-256 for the signer.
//! - `POST /v1/payout/reconcile` compares intents, ledger liabilities,
//!   revenue observations, batches and legacy payout rows and stores a hashed
//!   report. A funding shortfall is a first-class status.
//!
//! There is no code path here that produces a signature or a transaction
//! hash. Reconciliation never rewrites on-chain truth and never rebroadcasts.

mod approval;
mod batch;
mod funding;
mod instruction;
mod plan;
mod reconcile;

pub use approval::{approve, cancel, next_approval_status, IntentView, REQUIRED_APPROVALS};
pub use batch::{
    build_batch_instruction, plan_batches, BatchInstruction, BatchPlanEntry, BatchPlanReport,
    BatchRecipient, BATCH_SCHEMA, BATCH_VERSION, MAX_BATCH_RECIPIENTS,
};
pub use instruction::{
    build_instruction, issue_instruction, Instruction, INSTRUCTION_SCHEMA, INSTRUCTION_VERSION,
};
pub use plan::{plan_epoch, PlanEntry, PlanExclusion, PlanReport};
pub use reconcile::{
    reconcile, DuplicateSuspicion, EpochReconcile, ReconcileReport, ReconcileTotals,
    StoredReconciliation, UnmatchedPayout, UnmatchedReceipt,
};

use std::{collections::BTreeMap, env, sync::Arc};

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Internal bearer token environment variable.
const TOKEN_ENV: &str = "PAYOUT_TOKEN";
/// Approvers are resolved against the application account table.
const APPROVER_HEADER: &str = "x-approver-id";
const APPROVER_HEADER_ALT: &str = "x-approver-account";
const OPERATOR_HEADER: &str = "x-operator-id";

/// Runtime configuration for the payout service.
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
        let token = env::var(TOKEN_ENV)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        Self { pool, token }
    }
}

/// Router for the payout service. Integration tests mount the same routes.
pub fn app(state: Arc<Service>) -> Router {
    Router::new()
        .route("/v1/payout/status", get(status_handler))
        .route("/v1/payout/summary", get(status_handler))
        .route("/v1/payout/plan", post(plan_handler))
        .route("/v1/payout/batch", post(batch_handler))
        .route("/v1/payout/reconcile", post(reconcile_handler))
        .route("/v1/payout/{id}/approve", post(approve_handler))
        .route("/v1/payout/{id}/cancel", post(cancel_handler))
        .route("/v1/payout/{id}/instruction", get(instruction_handler))
        .route(
            "/v1/payout/recipients",
            get(recipients_handler).post(upsert_recipient_handler),
        )
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct RecipientBody {
    worker_code: String,
    recipient: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default = "default_active")]
    active: bool,
}

fn default_active() -> bool {
    true
}

async fn recipients_handler(State(service): State<Arc<Service>>, headers: HeaderMap) -> Response {
    let pool = match require_internal(&service, &headers) {
        Ok(pool) => pool,
        Err(response) => return response,
    };
    let rows = sqlx::query(
        "SELECT w.worker_id, pr.recipient, pr.tenant, pr.network, pr.active, pr.note,
                pr.updated_at
           FROM payout_recipients pr
           JOIN workers w ON w.id = pr.worker_id
          ORDER BY w.worker_id",
    )
    .fetch_all(pool)
    .await;
    match rows {
        Ok(rows) => {
            let recipients: Vec<Value> = rows
                .into_iter()
                .filter_map(|row| {
                    Some(json!({
                        "worker_code": row.try_get::<String, _>("worker_id").ok()?,
                        "recipient": row.try_get::<String, _>("recipient").ok()?,
                        "tenant": row.try_get::<Option<String>, _>("tenant").ok().flatten(),
                        "network": row.try_get::<String, _>("network").ok()?,
                        "active": row.try_get::<bool, _>("active").ok()?,
                        "note": row.try_get::<Option<String>, _>("note").ok().flatten(),
                        "updated_at": row.try_get::<DateTime<Utc>, _>("updated_at").ok()?,
                    }))
                })
                .collect();
            Json(json!({"recipients": recipients})).into_response()
        }
        Err(error) => {
            tracing::error!(%error, "recipient list failed");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "database_error")
        }
    }
}

async fn upsert_recipient_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(body): Json<RecipientBody>,
) -> Response {
    let pool = match require_internal(&service, &headers) {
        Ok(pool) => pool,
        Err(response) => return response,
    };
    let worker_code = body.worker_code.trim();
    let recipient = body.recipient.trim();
    if !valid_identity(recipient) {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_recipient");
    }
    let Some(worker_id) =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM workers WHERE worker_id = $1")
            .bind(worker_code)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten()
    else {
        return api_error(StatusCode::NOT_FOUND, "worker_not_found");
    };
    let result = sqlx::query(
        "INSERT INTO payout_recipients (worker_id, recipient, tenant, active, note)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (worker_id) DO UPDATE SET
            recipient = EXCLUDED.recipient,
            tenant = EXCLUDED.tenant,
            active = EXCLUDED.active,
            note = EXCLUDED.note,
            updated_at = now()",
    )
    .bind(worker_id)
    .bind(recipient)
    .bind(body.tenant.as_deref())
    .bind(body.active)
    .bind(None::<&str>)
    .execute(pool)
    .await;
    match result {
        Ok(_) => {
            Json(json!({"status": "saved", "worker_code": worker_code, "recipient": recipient}))
                .into_response()
        }
        Err(error) => {
            tracing::error!(%error, "recipient upsert failed");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "database_error")
        }
    }
}

fn valid_identity(value: &str) -> bool {
    value.len() == 60
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Errors from a payout operation. They always carry a stable code so callers
/// and alerts never parse prose.
#[derive(Debug)]
pub enum PayoutError {
    InvalidRequest(&'static str),
    NotFound(&'static str),
    Conflict(&'static str),
    Forbidden(&'static str),
    Database(sqlx::Error),
    Internal(String),
}

impl From<sqlx::Error> for PayoutError {
    fn from(error: sqlx::Error) -> Self {
        PayoutError::Database(error)
    }
}

impl PayoutError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            PayoutError::InvalidRequest(_) => StatusCode::UNPROCESSABLE_ENTITY,
            PayoutError::NotFound(_) => StatusCode::NOT_FOUND,
            PayoutError::Conflict(_) => StatusCode::CONFLICT,
            PayoutError::Forbidden(_) => StatusCode::FORBIDDEN,
            PayoutError::Database(_) | PayoutError::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    pub fn code(&self) -> &str {
        match self {
            PayoutError::InvalidRequest(code)
            | PayoutError::NotFound(code)
            | PayoutError::Conflict(code)
            | PayoutError::Forbidden(code) => code,
            PayoutError::Database(_) => "database_error",
            PayoutError::Internal(_) => "internal_error",
        }
    }
}

fn api_error(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

fn unauthorized() -> Response {
    api_error(StatusCode::UNAUTHORIZED, "unauthorized")
}

fn database_unavailable() -> Response {
    api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
}

/// Accept the internal bearer or the scoped header, matching the accounting
/// service so operators have one convention.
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
        .get("x-payout-token")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == token)
}

/// Check the internal token and the database, in that order. The returned
/// error response is ready to send.
fn require_internal<'a>(service: &'a Service, headers: &HeaderMap) -> Result<&'a PgPool, Response> {
    let Some(token) = service.token.as_deref() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "payout_token_unconfigured",
        ));
    };
    if !authorized(headers, token) {
        return Err(unauthorized());
    }
    service.pool.as_ref().ok_or_else(database_unavailable)
}

fn approver_from_headers(headers: &HeaderMap) -> Option<String> {
    for name in [APPROVER_HEADER, APPROVER_HEADER_ALT] {
        if let Some(value) = headers.get(name).and_then(|value| value.to_str().ok()) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

fn operator_from_headers(headers: &HeaderMap) -> Option<String> {
    for name in [OPERATOR_HEADER, APPROVER_HEADER, APPROVER_HEADER_ALT] {
        if let Some(value) = headers.get(name).and_then(|value| value.to_str().ok()) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

fn parse_intent_id(raw: &str) -> Result<Uuid, PayoutError> {
    Uuid::parse_str(raw.trim()).map_err(|_| PayoutError::InvalidRequest("invalid_intent_id"))
}

#[derive(Debug, Deserialize)]
struct SummaryQuery {
    epoch: Option<i64>,
}

async fn status_handler(
    State(service): State<Arc<Service>>,
    Query(query): Query<SummaryQuery>,
) -> Response {
    let Some(pool) = service.pool.as_ref() else {
        return database_unavailable();
    };
    match summary(pool, query.epoch).await {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(error) => {
            tracing::error!(error = ?error, "payout summary failed");
            api_error(error.status_code(), error.code())
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ClosedEpoch {
    pub epoch: i64,
    pub gross_qu: String,
    pub distributable_qu: String,
    pub closed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StateTotals {
    pub count: i64,
    pub amount_qu: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EpochIntentSummary {
    pub epoch: i64,
    pub total_qu: String,
    pub states: BTreeMap<String, StateTotals>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntentTotals {
    pub intents_total: i64,
    pub planned_qu: String,
    pub approved_qu: String,
    pub instruction_ready_qu: String,
    pub paid_qu: String,
    pub cancelled_qu: String,
    pub by_state: BTreeMap<String, StateTotals>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnmatchedRevenue {
    pub epoch: i64,
    pub amount_qu: String,
    pub observations: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LastReconciliation {
    pub id: Uuid,
    pub epoch: Option<i64>,
    pub status: String,
    pub report_sha256: String,
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub report: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub service: &'static str,
    pub database: bool,
    pub closed_epoch_count: i64,
    pub recent_closed_epochs: Vec<ClosedEpoch>,
    pub intents: IntentTotals,
    pub intents_by_epoch: Vec<EpochIntentSummary>,
    pub unmatched_revenue: Vec<UnmatchedRevenue>,
    pub unmatched_revenue_total_qu: String,
    pub last_reconciliation: Option<LastReconciliation>,
}

pub async fn summary(pool: &PgPool, requested_epoch: Option<i64>) -> Result<Summary, PayoutError> {
    if matches!(requested_epoch, Some(epoch) if epoch <= 0) {
        return Err(PayoutError::InvalidRequest("invalid_epoch"));
    }

    let closed_epoch_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM epoch_cycles WHERE status = 'closed'")
            .fetch_one(pool)
            .await?;

    let closed_rows = sqlx::query(
        "SELECT epoch, gross_qu::text AS gross_qu,
                distributable_qu::text AS distributable_qu, closed_at
         FROM epoch_cycles
         WHERE status = 'closed'
         ORDER BY epoch DESC
         LIMIT 24",
    )
    .fetch_all(pool)
    .await?;
    let recent_closed_epochs = closed_rows
        .into_iter()
        .map(|row| {
            Ok::<_, PayoutError>(ClosedEpoch {
                epoch: row.try_get("epoch")?,
                gross_qu: row.try_get("gross_qu")?,
                distributable_qu: row.try_get("distributable_qu")?,
                closed_at: row.try_get("closed_at")?,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut by_state: BTreeMap<String, StateTotals> = BTreeMap::new();
    let state_rows = sqlx::query(
        "SELECT status, count(*) AS count,
                COALESCE(sum(amount_qu), 0)::numeric(38, 0)::text AS amount_qu
         FROM payout_intents
         GROUP BY status
         ORDER BY status",
    )
    .fetch_all(pool)
    .await?;
    for row in state_rows {
        let status: String = row.try_get("status")?;
        let total = StateTotals {
            count: row.try_get("count")?,
            amount_qu: row.try_get("amount_qu")?,
        };
        by_state.insert(status, total);
    }
    let pick = |state: &str| {
        by_state
            .get(state)
            .map(|entry| entry.amount_qu.clone())
            .unwrap_or_else(|| "0".to_owned())
    };
    let intents_total: i64 = by_state.values().map(|entry| entry.count).sum();
    let intents = IntentTotals {
        intents_total,
        planned_qu: pick("planned"),
        approved_qu: pick("approved"),
        instruction_ready_qu: pick("instruction_ready"),
        paid_qu: pick("paid"),
        cancelled_qu: pick("cancelled"),
        by_state,
    };

    let epoch_rows = sqlx::query(
        "SELECT epoch, status, count(*) AS count,
                COALESCE(sum(amount_qu), 0)::numeric(38, 0)::text AS amount_qu
         FROM payout_intents
         WHERE ($1::bigint IS NULL OR epoch = $1)
           AND epoch IN (
               SELECT epoch FROM payout_intents GROUP BY epoch ORDER BY epoch DESC LIMIT 24
           )
         GROUP BY epoch, status
         ORDER BY epoch DESC, status",
    )
    .bind(requested_epoch)
    .fetch_all(pool)
    .await?;
    let total_rows = sqlx::query(
        "SELECT epoch, COALESCE(sum(amount_qu), 0)::numeric(38, 0)::text AS total_qu
         FROM payout_intents
         WHERE ($1::bigint IS NULL OR epoch = $1)
           AND epoch IN (
               SELECT epoch FROM payout_intents GROUP BY epoch ORDER BY epoch DESC LIMIT 24
           )
         GROUP BY epoch
         ORDER BY epoch DESC",
    )
    .bind(requested_epoch)
    .fetch_all(pool)
    .await?;
    let mut by_epoch: BTreeMap<i64, EpochIntentSummary> = BTreeMap::new();
    for row in total_rows {
        let epoch: i64 = row.try_get("epoch")?;
        by_epoch.insert(
            epoch,
            EpochIntentSummary {
                epoch,
                total_qu: row.try_get("total_qu")?,
                states: BTreeMap::new(),
            },
        );
    }
    for row in epoch_rows {
        let epoch: i64 = row.try_get("epoch")?;
        let status: String = row.try_get("status")?;
        let total = StateTotals {
            count: row.try_get("count")?,
            amount_qu: row.try_get("amount_qu")?,
        };
        if let Some(summary) = by_epoch.get_mut(&epoch) {
            summary.states.insert(status, total);
        }
    }
    let mut intents_by_epoch: Vec<EpochIntentSummary> = by_epoch.into_values().collect();
    intents_by_epoch.sort_by_key(|left| std::cmp::Reverse(left.epoch));

    let unmatched_rows = sqlx::query(
        "SELECT r.epoch,
                COALESCE(sum(r.amount_qu), 0)::numeric(38, 0)::text AS amount_qu,
                count(*) AS observations
         FROM revenue_observations r
         WHERE NOT EXISTS (
             SELECT 1 FROM epoch_cycles c
             WHERE c.epoch = r.epoch AND c.status = 'closed'
         )
         GROUP BY r.epoch
         ORDER BY r.epoch",
    )
    .fetch_all(pool)
    .await?;
    let unmatched_revenue = unmatched_rows
        .into_iter()
        .map(|row| {
            Ok::<_, PayoutError>(UnmatchedRevenue {
                epoch: row.try_get("epoch")?,
                amount_qu: row.try_get("amount_qu")?,
                observations: row.try_get("observations")?,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let unmatched_revenue_total_qu: String = sqlx::query_scalar(
        "SELECT COALESCE(sum(r.amount_qu), 0)::numeric(38, 0)::text
         FROM revenue_observations r
         WHERE NOT EXISTS (
             SELECT 1 FROM epoch_cycles c
             WHERE c.epoch = r.epoch AND c.status = 'closed'
         )",
    )
    .fetch_one(pool)
    .await?;

    let last_reconciliation = sqlx::query(
        "SELECT id, epoch, status, report_sha256, created_by, created_at, report
         FROM payout_reconciliation_reports
         ORDER BY created_at DESC, id DESC
         LIMIT 1",
    )
    .fetch_optional(pool)
    .await?
    .map(|row| {
        Ok::<_, PayoutError>(LastReconciliation {
            id: row.try_get("id")?,
            epoch: row.try_get("epoch")?,
            status: row.try_get("status")?,
            report_sha256: row.try_get("report_sha256")?,
            created_by: row.try_get("created_by")?,
            created_at: row.try_get("created_at")?,
            report: row.try_get("report")?,
        })
    })
    .transpose()?;

    Ok(Summary {
        service: "payout",
        database: true,
        closed_epoch_count,
        recent_closed_epochs,
        intents,
        intents_by_epoch,
        unmatched_revenue,
        unmatched_revenue_total_qu,
        last_reconciliation,
    })
}

#[derive(Debug, Deserialize)]
struct PlanBody {
    epoch: i64,
    #[serde(default)]
    dry_run: bool,
}

async fn plan_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pool = match require_internal(&service, &headers) {
        Ok(pool) => pool,
        Err(response) => return response,
    };
    let body: PlanBody = match parse_json_body(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.epoch <= 0 {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_epoch");
    }
    match plan::plan_epoch(pool, body.epoch, body.dry_run).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(error) => log_and_error(error, "payout plan failed"),
    }
}

#[derive(Debug, Deserialize)]
struct BatchBody {
    epoch: i64,
    #[serde(default)]
    dry_run: bool,
    /// Fee per batch transfer in whole QU. Defaults to
    /// `PAYOUT_BATCH_FEE_QU` or zero; the custodian sets the live contract fee.
    #[serde(default)]
    fee_qu: Option<i64>,
}

fn batch_fee_from_env() -> i128 {
    env::var("PAYOUT_BATCH_FEE_QU")
        .ok()
        .and_then(|value| value.trim().parse::<i64>().ok())
        .filter(|value| *value >= 0)
        .map(i128::from)
        .unwrap_or(0)
}

async fn batch_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pool = match require_internal(&service, &headers) {
        Ok(pool) => pool,
        Err(response) => return response,
    };
    let body: BatchBody = match parse_json_body(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.epoch <= 0 {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_epoch");
    }
    let fee_qu = match body.fee_qu {
        Some(value) if value < 0 => {
            return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_batch_fee")
        }
        Some(value) => i128::from(value),
        None => batch_fee_from_env(),
    };
    match batch::plan_batches(pool, body.epoch, body.dry_run, fee_qu).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(error) => log_and_error(error, "payout batch plan failed"),
    }
}

async fn approve_handler(
    State(service): State<Arc<Service>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let pool = match require_internal(&service, &headers) {
        Ok(pool) => pool,
        Err(response) => return response,
    };
    let intent_id = match parse_intent_id(&id) {
        Ok(id) => id,
        Err(error) => return api_error(error.status_code(), error.code()),
    };
    let Some(approver) = approver_from_headers(&headers) else {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "missing_approver");
    };
    match approval::approve(pool, intent_id, &approver).await {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(error) => log_and_error(error, "payout approval failed"),
    }
}

#[derive(Debug, Deserialize)]
struct CancelBody {
    reason: String,
}

async fn cancel_handler(
    State(service): State<Arc<Service>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pool = match require_internal(&service, &headers) {
        Ok(pool) => pool,
        Err(response) => return response,
    };
    let intent_id = match parse_intent_id(&id) {
        Ok(id) => id,
        Err(error) => return api_error(error.status_code(), error.code()),
    };
    let body: CancelBody = match parse_json_body(&body) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let actor = operator_from_headers(&headers);
    match approval::cancel(pool, intent_id, &body.reason, actor.as_deref()).await {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(error) => log_and_error(error, "payout cancellation failed"),
    }
}

async fn instruction_handler(
    State(service): State<Arc<Service>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let pool = match require_internal(&service, &headers) {
        Ok(pool) => pool,
        Err(response) => return response,
    };
    let intent_id = match parse_intent_id(&id) {
        Ok(id) => id,
        Err(error) => return api_error(error.status_code(), error.code()),
    };
    match instruction::issue_instruction(pool, intent_id).await {
        Ok(instruction) => (StatusCode::OK, Json(instruction)).into_response(),
        Err(error) => log_and_error(error, "payout instruction failed"),
    }
}

#[derive(Debug, Default, Deserialize)]
struct ReconcileBody {
    epoch: Option<i64>,
}

async fn reconcile_handler(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pool = match require_internal(&service, &headers) {
        Ok(pool) => pool,
        Err(response) => return response,
    };
    let body: ReconcileBody = if body.is_empty() {
        ReconcileBody::default()
    } else {
        match parse_json_body(&body) {
            Ok(body) => body,
            Err(response) => return response,
        }
    };
    if matches!(body.epoch, Some(epoch) if epoch <= 0) {
        return api_error(StatusCode::UNPROCESSABLE_ENTITY, "invalid_epoch");
    }
    let created_by = operator_from_headers(&headers).unwrap_or_else(|| "internal-token".to_owned());
    match reconcile::reconcile(pool, body.epoch, &created_by).await {
        Ok(stored) => (StatusCode::OK, Json(stored)).into_response(),
        Err(error) => log_and_error(error, "payout reconciliation failed"),
    }
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(body)
        .map_err(|_| api_error(StatusCode::UNPROCESSABLE_ENTITY, "malformed_request"))
}

fn log_and_error(error: PayoutError, message: &'static str) -> Response {
    if matches!(error, PayoutError::Database(_) | PayoutError::Internal(_)) {
        tracing::error!(error = ?error, "{message}");
    }
    api_error(error.status_code(), error.code())
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Parse an integer-valued numeric text (`123`, `-5` or `123.000`) into
/// `i128`. Variance totals are signed, so a leading minus is accepted.
pub(crate) fn parse_qu_i128(text: &str) -> Option<i128> {
    let text = text.trim();
    let (negative, text) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (whole, fraction) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (text, ""),
    };
    if whole.is_empty() || !whole.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !fraction.chars().all(|c| c == '0') {
        return None;
    }
    let value: i128 = whole.parse().ok()?;
    Some(if negative { -value } else { value })
}

pub(crate) fn sum_qu<'a>(values: impl IntoIterator<Item = &'a str>) -> Result<i128, PayoutError> {
    let mut total = 0i128;
    for value in values {
        let parsed = parse_qu_i128(value)
            .ok_or_else(|| PayoutError::Internal(format!("non_integer_qu:{value}")))?;
        total = total
            .checked_add(parsed)
            .ok_or_else(|| PayoutError::Internal("amount_overflow".to_owned()))?;
    }
    Ok(total)
}
