//! Two-person approval and cancellation.
//!
//! Approvers are canonicalised to a `pool_accounts` id before the approval is
//! recorded, so one operator cannot approve twice by sending a different
//! username or email. A second distinct approval moves a `planned` intent to
//! `approved`. Cancellation records a reason and never broadcasts anything.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::PayoutError;

/// Distinct approvals required before an intent is `approved`.
pub const REQUIRED_APPROVALS: i64 = 2;

const MAX_APPROVER_LEN: usize = 200;
const MAX_REASON_LEN: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalView {
    pub approver: String,
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntentView {
    pub id: Uuid,
    pub epoch: i64,
    pub worker_id: Option<Uuid>,
    pub worker_code: String,
    pub recipient: String,
    pub tenant: Option<String>,
    pub amount_qu: String,
    pub status: String,
    pub approval_count: i64,
    pub approvals: Vec<ApprovalView>,
    pub approved_at: Option<DateTime<Utc>>,
    pub cancelled_reason: Option<String>,
    pub cancelled_by: Option<String>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub instruction_sha256: Option<String>,
    pub instruction_ready_at: Option<DateTime<Utc>>,
    pub tx_hash: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Pure approval rule: only a `planned` intent with enough distinct approvals
/// advances, and it advances exactly once to `approved`.
pub fn next_approval_status(current: &str, approvals: i64) -> Option<&'static str> {
    (current == "planned" && approvals >= REQUIRED_APPROVALS).then_some("approved")
}

pub(crate) struct IntentRow {
    pub id: Uuid,
    pub epoch: i64,
    pub worker_id: Option<Uuid>,
    pub worker_code: String,
    pub recipient: String,
    pub tenant: Option<String>,
    pub amount_qu: String,
    pub status: String,
    pub approval_count: i64,
    pub approved_at: Option<DateTime<Utc>>,
    pub cancelled_reason: Option<String>,
    pub cancelled_by: Option<String>,
    pub cancelled_at: Option<DateTime<Utc>>,
    pub instruction: Option<Value>,
    pub instruction_sha256: Option<String>,
    pub instruction_ready_at: Option<DateTime<Utc>>,
    pub tx_hash: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const INTENT_COLUMNS: &str = "id, epoch, worker_id, worker_code, recipient, tenant,
    amount_qu::text AS amount_qu, status, approval_count, approved_at,
    cancelled_reason, cancelled_by, cancelled_at, instruction, instruction_sha256,
    instruction_ready_at, tx_hash, created_at, updated_at";

pub(crate) async fn load_intent_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> Result<Option<IntentRow>, PayoutError> {
    let row = sqlx::query(&format!(
        "SELECT {INTENT_COLUMNS} FROM payout_intents WHERE id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    row.map(decode_intent).transpose()
}

fn decode_intent(row: sqlx::postgres::PgRow) -> Result<IntentRow, PayoutError> {
    Ok(IntentRow {
        id: row.try_get("id")?,
        epoch: row.try_get("epoch")?,
        worker_id: row.try_get("worker_id")?,
        worker_code: row.try_get("worker_code")?,
        recipient: row.try_get("recipient")?,
        tenant: row.try_get("tenant")?,
        amount_qu: row.try_get("amount_qu")?,
        status: row.try_get("status")?,
        approval_count: i64::from(row.try_get::<i32, _>("approval_count")?),
        approved_at: row.try_get("approved_at")?,
        cancelled_reason: row.try_get("cancelled_reason")?,
        cancelled_by: row.try_get("cancelled_by")?,
        cancelled_at: row.try_get("cancelled_at")?,
        instruction: row.try_get("instruction")?,
        instruction_sha256: row.try_get("instruction_sha256")?,
        instruction_ready_at: row.try_get("instruction_ready_at")?,
        tx_hash: row.try_get("tx_hash")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn load_approvals(
    tx: &mut Transaction<'_, Postgres>,
    intent_id: Uuid,
) -> Result<Vec<ApprovalView>, PayoutError> {
    let rows = sqlx::query(
        "SELECT approver, approver_label, created_at
         FROM payout_approvals
         WHERE intent_id = $1
         ORDER BY created_at, approver",
    )
    .bind(intent_id)
    .fetch_all(&mut **tx)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(ApprovalView {
                approver: row.try_get("approver")?,
                label: row.try_get("approver_label")?,
                created_at: row.try_get("created_at")?,
            })
        })
        .collect()
}

impl IntentRow {
    fn into_view(self, approvals: Vec<ApprovalView>) -> IntentView {
        IntentView {
            id: self.id,
            epoch: self.epoch,
            worker_id: self.worker_id,
            worker_code: self.worker_code,
            recipient: self.recipient,
            tenant: self.tenant,
            amount_qu: self.amount_qu,
            status: self.status,
            approval_count: self.approval_count,
            approvals,
            approved_at: self.approved_at,
            cancelled_reason: self.cancelled_reason,
            cancelled_by: self.cancelled_by,
            cancelled_at: self.cancelled_at,
            instruction_sha256: self.instruction_sha256,
            instruction_ready_at: self.instruction_ready_at,
            tx_hash: self.tx_hash,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// Record one approval. Returns the refreshed intent.
pub async fn approve(
    pool: &PgPool,
    intent_id: Uuid,
    approver: &str,
) -> Result<IntentView, PayoutError> {
    let approver = approver.trim();
    if approver.is_empty() {
        return Err(PayoutError::InvalidRequest("missing_approver"));
    }
    if approver.len() > MAX_APPROVER_LEN {
        return Err(PayoutError::InvalidRequest("approver_too_long"));
    }

    let mut tx = pool.begin().await?;
    let account = sqlx::query(
        "SELECT id::text AS id,
                COALESCE(NULLIF(btrim(username), ''), NULLIF(btrim(email), ''), id::text) AS label
         FROM pool_accounts
         WHERE id::text = $1 OR username = $1 OR email = $1
         LIMIT 1",
    )
    .bind(approver)
    .fetch_optional(&mut *tx)
    .await?;
    // Known pool-account aliases collapse to the stable account id so one
    // operator cannot approve twice through a different alias. An id with no
    // local account is still recorded verbatim: the internal token is the
    // trust boundary for external/custodian approvers.
    let (canonical, label, account_id) = match account {
        Some(account) => {
            let id: String = account.try_get("id")?;
            let label: String = account.try_get("label")?;
            (id.clone(), Some(label), Some(Uuid::parse_str(&id).ok()))
        }
        None => (approver.to_owned(), None, None),
    };

    let Some(mut intent) = load_intent_tx(&mut tx, intent_id).await? else {
        tx.rollback().await?;
        return Err(PayoutError::NotFound("intent_not_found"));
    };
    match intent.status.as_str() {
        "planned" | "approved" => {}
        "cancelled" => {
            tx.rollback().await?;
            return Err(PayoutError::Conflict("intent_cancelled"));
        }
        "paid" => {
            tx.rollback().await?;
            return Err(PayoutError::Conflict("intent_paid"));
        }
        "instruction_ready" => {
            tx.rollback().await?;
            return Err(PayoutError::Conflict("intent_instruction_ready"));
        }
        _ => {
            tx.rollback().await?;
            return Err(PayoutError::Conflict("intent_not_approvable"));
        }
    }

    match crate::funding::load_tx(&mut tx, intent.epoch)
        .await
        .and_then(|funding| funding.require_funded())
    {
        Ok(()) => {}
        Err(error) => {
            tx.rollback().await?;
            return Err(error);
        }
    }

    let inserted = sqlx::query(
        "INSERT INTO payout_approvals (
            intent_id, approver, approver_account_id, approver_label
         ) VALUES ($1, $2, $3::uuid, $4)
         ON CONFLICT (intent_id, approver) DO NOTHING
         RETURNING id",
    )
    .bind(intent_id)
    .bind(&canonical)
    .bind(account_id)
    .bind(&label)
    .fetch_optional(&mut *tx)
    .await?;
    if inserted.is_none() {
        tx.rollback().await?;
        return Err(PayoutError::Conflict("duplicate_approval"));
    }

    let approvals: i64 =
        sqlx::query_scalar("SELECT count(*) FROM payout_approvals WHERE intent_id = $1")
            .bind(intent_id)
            .fetch_one(&mut *tx)
            .await?;
    let new_status = next_approval_status(&intent.status, approvals);
    let status = new_status.unwrap_or(&intent.status).to_owned();

    sqlx::query(
        "UPDATE payout_intents
         SET approval_count = $2,
             status = $3,
             approved_at = CASE
                 WHEN $3 = 'approved' AND approved_at IS NULL THEN now()
                 ELSE approved_at
             END,
             updated_at = now()
         WHERE id = $1",
    )
    .bind(intent_id)
    .bind(approvals)
    .bind(&status)
    .execute(&mut *tx)
    .await?;

    intent.status = status;
    intent.approval_count = approvals;
    if new_status.is_some() {
        intent.approved_at = Some(Utc::now());
    }
    let views = load_approvals(&mut tx, intent_id).await?;
    tx.commit().await?;
    Ok(intent.into_view(views))
}

/// Cancel an intent with a reason. Already-cancelled intents are returned
/// unchanged (idempotent); paid intents cannot be cancelled.
pub async fn cancel(
    pool: &PgPool,
    intent_id: Uuid,
    reason: &str,
    actor: Option<&str>,
) -> Result<IntentView, PayoutError> {
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(PayoutError::InvalidRequest("missing_reason"));
    }
    if reason.len() > MAX_REASON_LEN {
        return Err(PayoutError::InvalidRequest("reason_too_long"));
    }
    let actor = actor
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(MAX_APPROVER_LEN).collect::<String>());

    let mut tx = pool.begin().await?;
    let Some(mut intent) = load_intent_tx(&mut tx, intent_id).await? else {
        tx.rollback().await?;
        return Err(PayoutError::NotFound("intent_not_found"));
    };
    match intent.status.as_str() {
        "paid" => {
            tx.rollback().await?;
            return Err(PayoutError::Conflict("intent_paid"));
        }
        "cancelled" => {
            let views = load_approvals(&mut tx, intent_id).await?;
            tx.commit().await?;
            return Ok(intent.into_view(views));
        }
        _ => {}
    }

    sqlx::query(
        "UPDATE payout_intents
         SET status = 'cancelled',
             cancelled_reason = $2,
             cancelled_by = $3,
             cancelled_at = now(),
             updated_at = now()
         WHERE id = $1",
    )
    .bind(intent_id)
    .bind(reason)
    .bind(&actor)
    .execute(&mut *tx)
    .await?;

    intent.status = "cancelled".to_owned();
    intent.cancelled_reason = Some(reason.to_owned());
    intent.cancelled_by = actor;
    intent.cancelled_at = Some(Utc::now());
    let views = load_approvals(&mut tx, intent_id).await?;
    tx.commit().await?;
    Ok(intent.into_view(views))
}
