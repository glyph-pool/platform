//! Epoch payout planning.
//!
//! The plan is derived only from the append-only ledger: every
//! `L:MINER:UNPAID:<worker>` account for the closed epoch is read, floored to
//! whole QU, and mapped through the trusted `payout_recipients` table. A
//! recipient is never accepted from the request. Planning is idempotent on
//! `(epoch, worker_id)`; a changed recipient mapping is reported as an
//! exclusion instead of creating a second intent.

use serde::Serialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{parse_qu_i128, sum_qu, PayoutError};

const LIABILITY_PREFIX: &str = "L:MINER:UNPAID:";

#[derive(Debug, Clone, Serialize)]
pub struct PlanEntry {
    pub id: Option<Uuid>,
    pub worker_id: Uuid,
    pub worker_code: String,
    pub recipient: String,
    pub tenant: Option<String>,
    pub amount_qu: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanExclusion {
    pub account: String,
    pub worker_code: Option<String>,
    pub worker_id: Option<Uuid>,
    pub amount_qu: String,
    pub reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_intent_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_recipient: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanReport {
    pub status: &'static str,
    pub epoch: i64,
    pub dry_run: bool,
    pub ledger_accounts: usize,
    pub created: usize,
    pub existing: usize,
    pub excluded: Vec<PlanExclusion>,
    pub planned_qu: String,
    pub entries: Vec<PlanEntry>,
}

struct LiabilityRow {
    account: String,
    amount_qu: String,
    worker_uuid: Option<Uuid>,
    worker_code: Option<String>,
    recipient: Option<String>,
    tenant: Option<String>,
    mapping_active: Option<bool>,
}

/// Build (and unless `dry_run`, persist) the payout plan for one closed epoch.
///
/// The whole operation runs in one transaction under a per-epoch advisory
/// lock, so concurrent plans serialize and a retry cannot create a duplicate
/// intent.
pub async fn plan_epoch(
    pool: &PgPool,
    epoch: i64,
    dry_run: bool,
) -> Result<PlanReport, PayoutError> {
    if epoch <= 0 {
        return Err(PayoutError::InvalidRequest("invalid_epoch"));
    }
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(epoch)
        .execute(&mut *tx)
        .await?;

    let cycle_status: Option<String> =
        sqlx::query_scalar("SELECT status FROM epoch_cycles WHERE epoch = $1")
            .bind(epoch)
            .fetch_optional(&mut *tx)
            .await?;
    if cycle_status.as_deref() != Some("closed") {
        return Err(PayoutError::Conflict("epoch_not_closed"));
    }
    // A closed cycle is necessary but not sufficient: the receipt observations
    // must be final and the received revenue must cover the operations cost
    // and the ledger liability. Anything else fails closed before an intent is
    // written.
    crate::funding::load_tx(&mut tx, epoch)
        .await?
        .require_funded()?;

    let rows = sqlx::query(
        "SELECT p.account,
                floor(COALESCE(sum(-p.amount), 0))::numeric(38, 0)::text AS amount_qu,
                w.id AS worker_uuid,
                w.worker_id AS worker_code,
                pr.recipient AS recipient,
                pr.tenant AS tenant,
                pr.active AS mapping_active
         FROM ledger_postings p
         JOIN ledger_transactions t ON t.id = p.transaction_id
         LEFT JOIN workers w
                ON p.account = 'L:MINER:UNPAID:' || w.worker_id
                OR p.account = 'L:MINER:UNPAID:' || w.id::text
         LEFT JOIN payout_recipients pr ON pr.worker_id = w.id
         WHERE t.epoch = $1 AND p.account LIKE 'L:MINER:UNPAID:%'
         GROUP BY p.account, w.id, w.worker_id, pr.recipient, pr.tenant, pr.active
         ORDER BY p.account",
    )
    .bind(epoch)
    .fetch_all(&mut *tx)
    .await?;
    let ledger_accounts = rows.len();

    let mut entries = Vec::with_capacity(ledger_accounts);
    let mut excluded = Vec::new();
    let mut created = 0usize;
    let mut existing = 0usize;

    for row in rows {
        let liability = LiabilityRow {
            account: row.try_get("account")?,
            amount_qu: row.try_get("amount_qu")?,
            worker_uuid: row.try_get("worker_uuid")?,
            worker_code: row.try_get("worker_code")?,
            recipient: row.try_get("recipient")?,
            tenant: row.try_get("tenant")?,
            mapping_active: row.try_get("mapping_active")?,
        };

        let Some(amount) = parse_qu_i128(&liability.amount_qu) else {
            return Err(PayoutError::Internal(format!(
                "liability_not_integer:{}",
                liability.account
            )));
        };
        if amount <= 0 {
            excluded.push(PlanExclusion {
                account: liability.account,
                worker_code: liability.worker_code,
                worker_id: liability.worker_uuid,
                amount_qu: liability.amount_qu,
                reason: "zero_or_negative_liability",
                existing_intent_id: None,
                existing_recipient: None,
            });
            continue;
        }

        let Some(worker_uuid) = liability.worker_uuid else {
            excluded.push(PlanExclusion {
                account: liability.account,
                worker_code: liability.worker_code,
                worker_id: None,
                amount_qu: liability.amount_qu,
                reason: "worker_unknown",
                existing_intent_id: None,
                existing_recipient: None,
            });
            continue;
        };
        let worker_code = liability.worker_code.unwrap_or_else(|| {
            liability
                .account
                .strip_prefix(LIABILITY_PREFIX)
                .unwrap_or(&liability.account)
                .to_owned()
        });
        let recipient = match liability.recipient.as_deref().map(str::trim) {
            Some(recipient) if !recipient.is_empty() => recipient.to_owned(),
            _ => {
                excluded.push(PlanExclusion {
                    account: liability.account,
                    worker_code: Some(worker_code),
                    worker_id: Some(worker_uuid),
                    amount_qu: liability.amount_qu,
                    reason: "recipient_mapping_missing",
                    existing_intent_id: None,
                    existing_recipient: None,
                });
                continue;
            }
        };
        if liability.mapping_active == Some(false) {
            excluded.push(PlanExclusion {
                account: liability.account,
                worker_code: Some(worker_code),
                worker_id: Some(worker_uuid),
                amount_qu: liability.amount_qu,
                reason: "recipient_inactive",
                existing_intent_id: None,
                existing_recipient: None,
            });
            continue;
        }

        let prior = sqlx::query(
            "SELECT id, recipient, status, amount_qu::text AS amount_qu
             FROM payout_intents
             WHERE epoch = $1 AND worker_id = $2
             FOR UPDATE",
        )
        .bind(epoch)
        .bind(worker_uuid)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(prior) = prior {
            let prior_id: Uuid = prior.try_get("id")?;
            let prior_recipient: String = prior.try_get("recipient")?;
            let prior_status: String = prior.try_get("status")?;
            let prior_amount: String = prior.try_get("amount_qu")?;
            existing += 1;
            if prior_recipient != recipient {
                // The mapping changed after the first plan. Never write a
                // second intent for the same worker and epoch.
                excluded.push(PlanExclusion {
                    account: liability.account,
                    worker_code: Some(worker_code.clone()),
                    worker_id: Some(worker_uuid),
                    amount_qu: liability.amount_qu.clone(),
                    reason: "recipient_changed_after_plan",
                    existing_intent_id: Some(prior_id),
                    existing_recipient: Some(prior_recipient.clone()),
                });
                entries.push(PlanEntry {
                    id: Some(prior_id),
                    worker_id: worker_uuid,
                    worker_code,
                    recipient: prior_recipient,
                    tenant: liability.tenant,
                    amount_qu: prior_amount,
                    status: prior_status,
                });
                continue;
            }
            if prior_amount != liability.amount_qu {
                // The ledger is append-only, so this means a manual edit or a
                // partial close. Surface it instead of silently repricing.
                excluded.push(PlanExclusion {
                    account: liability.account,
                    worker_code: Some(worker_code.clone()),
                    worker_id: Some(worker_uuid),
                    amount_qu: liability.amount_qu,
                    reason: "existing_amount_mismatch",
                    existing_intent_id: Some(prior_id),
                    existing_recipient: Some(prior_recipient),
                });
            }
            entries.push(PlanEntry {
                id: Some(prior_id),
                worker_id: worker_uuid,
                worker_code,
                recipient,
                tenant: liability.tenant,
                amount_qu: prior_amount,
                status: prior_status,
            });
            continue;
        }

        if dry_run {
            created += 1;
            entries.push(PlanEntry {
                id: None,
                worker_id: worker_uuid,
                worker_code,
                recipient,
                tenant: liability.tenant,
                amount_qu: liability.amount_qu,
                status: "planned".to_owned(),
            });
            continue;
        }

        let inserted = sqlx::query(
            "INSERT INTO payout_intents (
                epoch, worker_id, worker_code, recipient, tenant, amount_qu, status
             ) VALUES ($1, $2, $3, $4, $5, $6::numeric, 'planned')
             ON CONFLICT DO NOTHING
             RETURNING id, status",
        )
        .bind(epoch)
        .bind(worker_uuid)
        .bind(&worker_code)
        .bind(&recipient)
        .bind(&liability.tenant)
        .bind(&liability.amount_qu)
        .fetch_optional(&mut *tx)
        .await?;

        match inserted {
            Some(inserted) => {
                created += 1;
                entries.push(PlanEntry {
                    id: Some(inserted.try_get("id")?),
                    worker_id: worker_uuid,
                    worker_code,
                    recipient,
                    tenant: liability.tenant,
                    amount_qu: liability.amount_qu,
                    status: inserted.try_get("status")?,
                });
            }
            None => {
                // A conflicting row appeared despite the advisory lock (for
                // example a manual insert). Re-read it and treat it as
                // existing; never write a duplicate.
                let prior = sqlx::query(
                    "SELECT id, recipient, status, amount_qu::text AS amount_qu
                     FROM payout_intents
                     WHERE epoch = $1 AND worker_id = $2",
                )
                .bind(epoch)
                .bind(worker_uuid)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| {
                    PayoutError::Internal("payout_intent_conflict_without_row".to_owned())
                })?;
                let prior_recipient: String = prior.try_get("recipient")?;
                existing += 1;
                if prior_recipient != recipient {
                    excluded.push(PlanExclusion {
                        account: liability.account,
                        worker_code: Some(worker_code.clone()),
                        worker_id: Some(worker_uuid),
                        amount_qu: liability.amount_qu.clone(),
                        reason: "recipient_changed_after_plan",
                        existing_intent_id: Some(prior.try_get("id")?),
                        existing_recipient: Some(prior_recipient.clone()),
                    });
                    entries.push(PlanEntry {
                        id: Some(prior.try_get("id")?),
                        worker_id: worker_uuid,
                        worker_code,
                        recipient: prior_recipient,
                        tenant: liability.tenant,
                        amount_qu: prior.try_get("amount_qu")?,
                        status: prior.try_get("status")?,
                    });
                    continue;
                }
                entries.push(PlanEntry {
                    id: Some(prior.try_get("id")?),
                    worker_id: worker_uuid,
                    worker_code,
                    recipient,
                    tenant: liability.tenant,
                    amount_qu: prior.try_get("amount_qu")?,
                    status: prior.try_get("status")?,
                });
            }
        }
    }

    let planned_qu = sum_qu(entries.iter().map(|entry| entry.amount_qu.as_str()))?;
    let report = PlanReport {
        status: if dry_run { "dry_run" } else { "planned" },
        epoch,
        dry_run,
        ledger_accounts,
        created,
        existing,
        excluded,
        planned_qu: planned_qu.to_string(),
        entries,
    };

    if dry_run {
        tx.rollback().await?;
    } else {
        tx.commit().await?;
    }
    Ok(report)
}
