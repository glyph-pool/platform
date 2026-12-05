//! Payout reconciliation.
//!
//! Compares payout intents, ledger liabilities, revenue observations and the
//! legacy `payouts` table, then stores an immutable, hashed report. It never
//! edits on-chain truth, never treats a legacy row as authoritative and never
//! rebroadcasts a transfer. Duplicate suspicions are reported, not corrected.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{parse_qu_i128, sha256_hex, sum_qu, PayoutError};

const REPORT_SCHEMA: &str = "glyph-pool-payout-reconciliation-v1";
const REPORT_VERSION: u32 = 1;
const MAX_ACTOR_LEN: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct UnmatchedReceipt {
    pub epoch: i64,
    pub amount_qu: String,
    pub gross_qu: Option<String>,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnmatchedPayout {
    pub epoch: i64,
    pub recipient: String,
    pub amount_qu: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateSuspicion {
    pub epoch: i64,
    pub kind: &'static str,
    pub detail: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EpochReconcile {
    pub epoch: i64,
    pub closed: bool,
    pub intents_qu: String,
    pub committed_qu: String,
    pub paid_qu: String,
    pub cancelled_qu: String,
    pub liability_qu: String,
    pub variance_qu: String,
    pub revenue_qu: String,
    /// Final/attested revenue after the donation table.
    pub received_qu: String,
    pub gross_qu: Option<String>,
    pub operations_cost_qu: String,
    pub distributable_qu: String,
    /// Received revenue after the provider + pool operations cost.
    pub funded_qu: String,
    /// `max(0, max(liability, distributable) - funded)`.
    pub shortfall_qu: String,
    /// `max(0, committed - funded)`.
    pub unfunded_commitment_qu: String,
    pub funding_ok: bool,
    /// Ceiling of committed intents divided by the batch recipient cap.
    pub batch_count: i64,
    pub nonces_saved: i64,
    pub nonce_efficiency_ppm: i64,
    pub legacy_payout_qu: String,
    pub unmatched_receipt_qu: String,
    pub duplicate_suspicion: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReconcileTotals {
    pub intents_qu: String,
    pub committed_qu: String,
    pub paid_qu: String,
    pub cancelled_qu: String,
    pub liability_qu: String,
    pub variance_qu: String,
    pub revenue_qu: String,
    pub received_qu: String,
    pub operations_cost_qu: String,
    pub distributable_qu: String,
    pub funded_qu: String,
    pub shortfall_qu: String,
    pub unfunded_commitment_qu: String,
    pub legacy_payouts_qu: String,
    pub unmatched_receipt_qu: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReconcileReport {
    pub schema: &'static str,
    pub report_version: u32,
    pub generated_at: DateTime<Utc>,
    pub epoch: Option<i64>,
    pub status: String,
    pub closed_epochs: Vec<i64>,
    pub totals: ReconcileTotals,
    pub epochs: Vec<EpochReconcile>,
    pub unmatched_receipts: Vec<UnmatchedReceipt>,
    pub unmatched_payouts: Vec<UnmatchedPayout>,
    pub duplicate_suspicions: Vec<DuplicateSuspicion>,
    pub report_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredReconciliation {
    pub id: Uuid,
    #[serde(flatten)]
    pub report: ReconcileReport,
}

struct CycleRow {
    closed: bool,
    gross_qu: Option<String>,
    provider_fee_qu: String,
    pool_fee_qu: String,
    distributable_qu: String,
}

/// Reconcile one epoch, or every epoch present in the payout/revenue tables.
///
/// A report is always stored, even when variance is zero, so the audit trail
/// is complete. The returned and stored `report_sha256` is computed over the
/// report with the hash field removed, making it safe to countersign.
pub async fn reconcile(
    pool: &PgPool,
    requested_epoch: Option<i64>,
    created_by: &str,
) -> Result<StoredReconciliation, PayoutError> {
    if matches!(requested_epoch, Some(epoch) if epoch <= 0) {
        return Err(PayoutError::InvalidRequest("invalid_epoch"));
    }
    let created_by: String = {
        let trimmed = created_by.trim();
        if trimmed.is_empty() {
            "internal-token".to_owned()
        } else {
            trimmed.chars().take(MAX_ACTOR_LEN).collect()
        }
    };

    let epochs = match requested_epoch {
        Some(epoch) => vec![epoch],
        None => {
            let rows = sqlx::query(
                "SELECT epoch FROM (
                    SELECT epoch FROM payout_intents
                    UNION SELECT epoch FROM revenue_observations
                    UNION SELECT epoch FROM payouts
                    UNION SELECT epoch FROM epoch_cycles WHERE status = 'closed'
                 ) AS epochs
                 ORDER BY epoch",
            )
            .fetch_all(pool)
            .await?;
            rows.into_iter()
                .map(|row| row.try_get::<i64, _>("epoch"))
                .collect::<Result<Vec<_>, _>>()?
        }
    };

    let mut intents: BTreeMap<i64, BTreeMap<String, i128>> = BTreeMap::new();
    let mut intent_counts: BTreeMap<i64, BTreeMap<String, i64>> = BTreeMap::new();
    let intent_rows = sqlx::query(
        "SELECT epoch, status, count(*) AS count,
                COALESCE(sum(amount_qu), 0)::numeric(38, 0)::text AS amount_qu
         FROM payout_intents
         WHERE epoch = ANY($1)
         GROUP BY epoch, status",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in intent_rows {
        let epoch: i64 = row.try_get("epoch")?;
        let status: String = row.try_get("status")?;
        let amount: String = row.try_get("amount_qu")?;
        let parsed = parse_qu_i128(&amount)
            .ok_or_else(|| PayoutError::Internal(format!("intent_amount_not_integer:{epoch}")))?;
        intents
            .entry(epoch)
            .or_default()
            .insert(status.clone(), parsed);
        intent_counts
            .entry(epoch)
            .or_default()
            .insert(status, row.try_get("count")?);
    }

    let mut liabilities: BTreeMap<i64, i128> = BTreeMap::new();
    let liability_rows = sqlx::query(
        "SELECT t.epoch,
                floor(COALESCE(sum(-p.amount), 0))::numeric(38, 0)::text AS amount_qu
         FROM ledger_postings p
         JOIN ledger_transactions t ON t.id = p.transaction_id
         WHERE p.account LIKE 'L:MINER:UNPAID:%' AND t.epoch = ANY($1)
         GROUP BY t.epoch",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in liability_rows {
        liabilities.insert(row.try_get("epoch")?, parse_amount(&row, "amount_qu")?);
    }

    let mut revenues: BTreeMap<i64, i128> = BTreeMap::new();
    let mut received: BTreeMap<i64, i128> = BTreeMap::new();
    let mut confirmed: BTreeMap<i64, i64> = BTreeMap::new();
    let mut unconfirmed: BTreeMap<i64, i64> = BTreeMap::new();
    let revenue_rows = sqlx::query(
        "SELECT epoch,
                COALESCE(sum(amount_qu), 0)::numeric(38, 0)::text AS amount_qu,
                COALESCE(sum(amount_qu) FILTER (
                    WHERE confidence IN ('final', 'attested')
                      AND donation_applied IS TRUE
                ), 0)::numeric(38, 0)::text AS received_qu,
                count(*) FILTER (
                    WHERE confidence IN ('final', 'attested')
                      AND donation_applied IS TRUE
                ) AS confirmed,
                count(*) FILTER (
                    WHERE confidence NOT IN ('final', 'attested')
                       OR donation_applied IS NOT TRUE
                ) AS unconfirmed
         FROM revenue_observations
         WHERE epoch = ANY($1)
         GROUP BY epoch",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in revenue_rows {
        let epoch: i64 = row.try_get("epoch")?;
        revenues.insert(epoch, parse_amount(&row, "amount_qu")?);
        received.insert(epoch, parse_amount(&row, "received_qu")?);
        confirmed.insert(epoch, row.try_get("confirmed")?);
        unconfirmed.insert(epoch, row.try_get("unconfirmed")?);
    }

    let mut cycles: BTreeMap<i64, CycleRow> = BTreeMap::new();
    let cycle_rows = sqlx::query(
        "SELECT epoch, status, gross_qu::text AS gross_qu,
                provider_fee_qu::text AS provider_fee_qu,
                pool_fee_qu::text AS pool_fee_qu,
                distributable_qu::text AS distributable_qu
         FROM epoch_cycles
         WHERE epoch = ANY($1)",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in cycle_rows {
        let status: String = row.try_get("status")?;
        cycles.insert(
            row.try_get("epoch")?,
            CycleRow {
                closed: status == "closed",
                gross_qu: Some(row.try_get("gross_qu")?),
                provider_fee_qu: row.try_get("provider_fee_qu")?,
                pool_fee_qu: row.try_get("pool_fee_qu")?,
                distributable_qu: row.try_get("distributable_qu")?,
            },
        );
    }

    let mut legacy: BTreeMap<i64, i128> = BTreeMap::new();
    let legacy_rows = sqlx::query(
        "SELECT epoch,
                floor(COALESCE(sum(amount), 0))::numeric(38, 0)::text AS amount_qu
         FROM payouts
         WHERE epoch = ANY($1)
         GROUP BY epoch",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in legacy_rows {
        legacy.insert(row.try_get("epoch")?, parse_amount(&row, "amount_qu")?);
    }

    let mut suspicions: Vec<DuplicateSuspicion> = Vec::new();
    // A transaction hash is global, so group across the requested epochs and
    // surface the earliest one.
    let duplicate_hashes = sqlx::query(
        "SELECT min(epoch) AS epoch, tx_hash, count(*) AS count
         FROM payout_intents
         WHERE tx_hash IS NOT NULL AND btrim(tx_hash) <> '' AND epoch = ANY($1)
         GROUP BY tx_hash
         HAVING count(*) > 1",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in duplicate_hashes {
        suspicions.push(DuplicateSuspicion {
            epoch: row.try_get("epoch")?,
            kind: "intent_tx_hash_reused",
            detail: row.try_get::<String, _>("tx_hash")?,
            count: row.try_get("count")?,
        });
    }

    let duplicate_payout_hashes = sqlx::query(
        "SELECT min(epoch) AS epoch, tx_hash, count(*) AS count
         FROM payouts
         WHERE tx_hash IS NOT NULL AND btrim(tx_hash) <> '' AND epoch = ANY($1)
         GROUP BY tx_hash
         HAVING count(*) > 1",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in duplicate_payout_hashes {
        suspicions.push(DuplicateSuspicion {
            epoch: row.try_get("epoch")?,
            kind: "legacy_tx_hash_reused",
            detail: row.try_get::<String, _>("tx_hash")?,
            count: row.try_get("count")?,
        });
    }

    let paid_without_hash = sqlx::query(
        "SELECT epoch, count(*) AS count
         FROM payout_intents
         WHERE status = 'paid'
           AND (tx_hash IS NULL OR btrim(tx_hash) = '')
           AND epoch = ANY($1)
         GROUP BY epoch",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in paid_without_hash {
        suspicions.push(DuplicateSuspicion {
            epoch: row.try_get("epoch")?,
            kind: "paid_without_tx_hash",
            detail: "paid intent has no receipt hash".to_owned(),
            count: row.try_get("count")?,
        });
    }

    let shared_recipients = sqlx::query(
        "SELECT epoch, recipient, amount_qu::text AS amount_qu, count(*) AS count
         FROM payout_intents
         WHERE epoch = ANY($1)
         GROUP BY epoch, recipient, amount_qu
         HAVING count(*) > 1",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in shared_recipients {
        let amount: String = row.try_get("amount_qu")?;
        let recipient: String = row.try_get("recipient")?;
        suspicions.push(DuplicateSuspicion {
            epoch: row.try_get("epoch")?,
            kind: "shared_recipient_same_amount",
            detail: format!("{recipient} amount_qu={amount}"),
            count: row.try_get("count")?,
        });
    }

    let mut unmatched_payouts: Vec<UnmatchedPayout> = Vec::new();
    let legacy_without_intent = sqlx::query(
        "SELECT p.epoch, p.recipient,
                floor(p.amount)::numeric(38, 0)::text AS amount_qu,
                count(*) AS count
         FROM payouts p
         WHERE p.epoch = ANY($1)
           AND NOT EXISTS (
               SELECT 1 FROM payout_intents i
               WHERE i.epoch = p.epoch
                 AND i.recipient = p.recipient
                 AND i.amount_qu = floor(p.amount)
           )
         GROUP BY p.epoch, p.recipient, floor(p.amount)",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in legacy_without_intent {
        unmatched_payouts.push(UnmatchedPayout {
            epoch: row.try_get("epoch")?,
            recipient: row.try_get("recipient")?,
            amount_qu: row.try_get("amount_qu")?,
            count: row.try_get("count")?,
        });
    }

    let cross_matches = sqlx::query(
        "SELECT i.epoch, i.recipient, i.amount_qu::text AS amount_qu, count(*) AS count
         FROM payout_intents i
         WHERE i.epoch = ANY($1)
           AND EXISTS (
               SELECT 1 FROM payouts p
               WHERE p.epoch = i.epoch
                 AND p.recipient = i.recipient
                 AND floor(p.amount) = i.amount_qu
           )
         GROUP BY i.epoch, i.recipient, i.amount_qu",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in cross_matches {
        let amount: String = row.try_get("amount_qu")?;
        let recipient: String = row.try_get("recipient")?;
        suspicions.push(DuplicateSuspicion {
            epoch: row.try_get("epoch")?,
            kind: "intent_matches_legacy_payout",
            detail: format!("{recipient} amount_qu={amount}"),
            count: row.try_get("count")?,
        });
    }

    let duplicate_intent_nonces = sqlx::query(
        "SELECT epoch, instruction->>'nonce' AS nonce, count(*) AS count
         FROM payout_intents
         WHERE instruction IS NOT NULL
           AND instruction->>'nonce' IS NOT NULL
           AND epoch = ANY($1)
         GROUP BY epoch, instruction->>'nonce'
         HAVING count(*) > 1",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in duplicate_intent_nonces {
        suspicions.push(DuplicateSuspicion {
            epoch: row.try_get("epoch")?,
            kind: "intent_nonce_reused",
            detail: row.try_get::<String, _>("nonce")?,
            count: row.try_get("count")?,
        });
    }

    let instruction_without_hash = sqlx::query(
        "SELECT epoch, count(*) AS count
         FROM payout_intents
         WHERE status = 'instruction_ready'
           AND (instruction_sha256 IS NULL OR btrim(instruction_sha256) = '')
           AND epoch = ANY($1)
         GROUP BY epoch",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in instruction_without_hash {
        suspicions.push(DuplicateSuspicion {
            epoch: row.try_get("epoch")?,
            kind: "instruction_ready_without_hash",
            detail: "instruction_ready intent has no frozen hash".to_owned(),
            count: row.try_get("count")?,
        });
    }

    let duplicate_batch_nonces = sqlx::query(
        "SELECT epoch, nonce, count(*) AS count
         FROM payout_batches
         WHERE epoch = ANY($1)
         GROUP BY epoch, nonce
         HAVING count(*) > 1",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in duplicate_batch_nonces {
        suspicions.push(DuplicateSuspicion {
            epoch: row.try_get("epoch")?,
            kind: "batch_nonce_reused",
            detail: row.try_get::<String, _>("nonce")?,
            count: row.try_get("count")?,
        });
    }

    let mut batch_amounts: BTreeMap<i64, i128> = BTreeMap::new();
    let batch_amount_rows = sqlx::query(
        "SELECT b.epoch,
                COALESCE(sum(bi.amount_qu), 0)::numeric(38, 0)::text AS amount_qu
         FROM payout_batches b
         LEFT JOIN payout_batch_items bi ON bi.batch_id = b.id
         WHERE b.epoch = ANY($1)
         GROUP BY b.epoch",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in batch_amount_rows {
        batch_amounts.insert(row.try_get("epoch")?, parse_amount(&row, "amount_qu")?);
    }

    let mut batch_counts: BTreeMap<i64, i64> = BTreeMap::new();
    let batch_count_rows = sqlx::query(
        "SELECT epoch, count(*) AS count
         FROM payout_batches
         WHERE epoch = ANY($1)
         GROUP BY epoch",
    )
    .bind(&epochs)
    .fetch_all(pool)
    .await?;
    for row in batch_count_rows {
        batch_counts.insert(row.try_get("epoch")?, row.try_get("count")?);
    }

    let mut committed_by_epoch: BTreeMap<i64, i128> = BTreeMap::new();
    let mut committed_count_by_epoch: BTreeMap<i64, i64> = BTreeMap::new();
    for epoch in &epochs {
        let states = intents.get(epoch);
        let counts = intent_counts.get(epoch);
        committed_by_epoch.insert(
            *epoch,
            state_amount(states, "approved")
                + state_amount(states, "instruction_ready")
                + state_amount(states, "paid"),
        );
        committed_count_by_epoch.insert(
            *epoch,
            state_count(counts, "approved")
                + state_count(counts, "instruction_ready")
                + state_count(counts, "paid"),
        );
    }

    for (epoch, amount) in &batch_amounts {
        let committed = committed_by_epoch.get(epoch).copied().unwrap_or(0);
        if *amount != committed {
            suspicions.push(DuplicateSuspicion {
                epoch: *epoch,
                kind: "batch_committed_mismatch",
                detail: format!("batched_qu={amount} committed_qu={committed}"),
                count: 1,
            });
        }
    }
    for (epoch, count) in &batch_counts {
        let committed = committed_count_by_epoch.get(epoch).copied().unwrap_or(0);
        let expected = expected_batch_count(committed);
        if *count != expected {
            suspicions.push(DuplicateSuspicion {
                epoch: *epoch,
                kind: "batch_count_mismatch",
                detail: format!("stored={count} expected={expected}"),
                count: 1,
            });
        }
    }

    let mut epoch_reports = Vec::with_capacity(epochs.len());
    let mut unmatched_receipts = Vec::new();
    let mut duplicate_epochs: BTreeSet<i64> = BTreeSet::new();
    for suspicion in &suspicions {
        duplicate_epochs.insert(suspicion.epoch);
    }

    for epoch in &epochs {
        let states = intents.get(epoch);
        let planned = state_amount(states, "planned")
            + state_amount(states, "pending")
            + state_amount(states, "approved")
            + state_amount(states, "instruction_ready")
            + state_amount(states, "paid");
        let committed = committed_by_epoch.get(epoch).copied().unwrap_or(0);
        let paid = state_amount(states, "paid");
        let cancelled = state_amount(states, "cancelled");
        let liability = liabilities.get(epoch).copied().unwrap_or(0);
        let variance = planned - liability;
        let revenue = revenues.get(epoch).copied().unwrap_or(0);
        let received_qu = received.get(epoch).copied().unwrap_or(0);
        let confirmed_count = confirmed.get(epoch).copied().unwrap_or(0);
        let unconfirmed_count = unconfirmed.get(epoch).copied().unwrap_or(0);
        let legacy_total = legacy.get(epoch).copied().unwrap_or(0);
        let cycle = cycles.get(epoch);
        let closed = cycle.map(|cycle| cycle.closed).unwrap_or(false);
        let gross = cycle.and_then(|cycle| cycle.gross_qu.clone());
        let (operations_cost, distributable) = match cycle {
            Some(cycle) => (
                parse_qu_i128(&cycle.provider_fee_qu)
                    .ok_or_else(|| PayoutError::Internal("cycle_fee_not_integer".to_owned()))?
                    + parse_qu_i128(&cycle.pool_fee_qu)
                        .ok_or_else(|| PayoutError::Internal("cycle_fee_not_integer".to_owned()))?,
                parse_qu_i128(&cycle.distributable_qu)
                    .ok_or_else(|| PayoutError::Internal("distributable_not_integer".to_owned()))?,
            ),
            None => (0, 0),
        };
        let funded = if closed {
            (received_qu - operations_cost).max(0)
        } else {
            0
        };
        let (shortfall, unfunded_commitment, funding_ok) = if closed {
            let shortfall = liability.max(distributable).saturating_sub(funded);
            let unfunded_commitment = committed.saturating_sub(funded);
            (
                shortfall.max(0),
                unfunded_commitment.max(0),
                shortfall <= 0
                    && unfunded_commitment <= 0
                    && unconfirmed_count == 0
                    && confirmed_count > 0,
            )
        } else {
            (0, 0, false)
        };
        let committed_count = committed_count_by_epoch.get(epoch).copied().unwrap_or(0);
        let batch_count = expected_batch_count(committed_count);
        let nonces_saved = (committed_count - batch_count).max(0);
        let nonce_efficiency_ppm = if committed_count > 0 {
            batch_count.saturating_mul(1_000_000) / committed_count
        } else {
            0
        };

        let (unmatched_receipt, reason) = if !closed && revenue != 0 {
            (revenue, Some("epoch_not_closed"))
        } else if closed {
            match gross.as_deref().and_then(parse_qu_i128) {
                Some(gross) if gross != revenue && revenue > gross => {
                    (revenue - gross, Some("revenue_exceeds_close"))
                }
                Some(gross) if gross != revenue => (revenue - gross, Some("close_exceeds_revenue")),
                _ if unconfirmed_count > 0 => (revenue - received_qu, Some("revenue_not_final")),
                _ => (0, None),
            }
        } else {
            (0, None)
        };
        if let Some(reason) = reason {
            unmatched_receipts.push(UnmatchedReceipt {
                epoch: *epoch,
                amount_qu: unmatched_receipt.to_string(),
                gross_qu: gross.clone(),
                reason,
            });
        }

        epoch_reports.push(EpochReconcile {
            epoch: *epoch,
            closed,
            intents_qu: planned.to_string(),
            committed_qu: committed.to_string(),
            paid_qu: paid.to_string(),
            cancelled_qu: cancelled.to_string(),
            liability_qu: liability.to_string(),
            variance_qu: variance.to_string(),
            revenue_qu: revenue.to_string(),
            received_qu: received_qu.to_string(),
            gross_qu: gross,
            operations_cost_qu: operations_cost.to_string(),
            distributable_qu: distributable.to_string(),
            funded_qu: funded.to_string(),
            shortfall_qu: shortfall.to_string(),
            unfunded_commitment_qu: unfunded_commitment.to_string(),
            funding_ok,
            batch_count,
            nonces_saved,
            nonce_efficiency_ppm,
            legacy_payout_qu: legacy_total.to_string(),
            unmatched_receipt_qu: unmatched_receipt.to_string(),
            duplicate_suspicion: duplicate_epochs.contains(epoch),
        });
    }

    let closed_epochs: Vec<i64> = epoch_reports
        .iter()
        .filter(|report| report.closed)
        .map(|report| report.epoch)
        .collect();
    let totals = ReconcileTotals {
        intents_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.intents_qu.as_str()),
        )?
        .to_string(),
        committed_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.committed_qu.as_str()),
        )?
        .to_string(),
        paid_qu: sum_qu(epoch_reports.iter().map(|report| report.paid_qu.as_str()))?.to_string(),
        cancelled_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.cancelled_qu.as_str()),
        )?
        .to_string(),
        liability_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.liability_qu.as_str()),
        )?
        .to_string(),
        variance_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.variance_qu.as_str()),
        )?
        .to_string(),
        revenue_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.revenue_qu.as_str()),
        )?
        .to_string(),
        received_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.received_qu.as_str()),
        )?
        .to_string(),
        operations_cost_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.operations_cost_qu.as_str()),
        )?
        .to_string(),
        distributable_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.distributable_qu.as_str()),
        )?
        .to_string(),
        funded_qu: sum_qu(epoch_reports.iter().map(|report| report.funded_qu.as_str()))?
            .to_string(),
        shortfall_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.shortfall_qu.as_str()),
        )?
        .to_string(),
        unfunded_commitment_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.unfunded_commitment_qu.as_str()),
        )?
        .to_string(),
        legacy_payouts_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.legacy_payout_qu.as_str()),
        )?
        .to_string(),
        unmatched_receipt_qu: sum_qu(
            epoch_reports
                .iter()
                .map(|report| report.unmatched_receipt_qu.as_str()),
        )?
        .to_string(),
    };

    let variance_nonzero = epoch_reports
        .iter()
        .any(|report| report.variance_qu.parse::<i128>().unwrap_or(0) != 0);
    let shortfall_nonzero = epoch_reports.iter().any(|report| {
        report.closed
            && (report.shortfall_qu.parse::<i128>().unwrap_or(0) != 0
                || report.unfunded_commitment_qu.parse::<i128>().unwrap_or(0) != 0
                || !report.funding_ok)
    });
    let status = if shortfall_nonzero {
        "shortfall"
    } else if !suspicions.is_empty() {
        "duplicate_suspected"
    } else if variance_nonzero {
        "variance"
    } else if !unmatched_receipts.is_empty() || !unmatched_payouts.is_empty() {
        "unmatched_receipts"
    } else {
        "zero_variance"
    };

    let mut report = ReconcileReport {
        schema: REPORT_SCHEMA,
        report_version: REPORT_VERSION,
        generated_at: Utc::now(),
        epoch: requested_epoch,
        status: status.to_owned(),
        closed_epochs,
        totals,
        epochs: epoch_reports,
        unmatched_receipts,
        unmatched_payouts,
        duplicate_suspicions: suspicions,
        report_sha256: String::new(),
    };
    report.report_sha256 = hash_report(&report)?;

    let value = serde_json::to_value(&report)
        .map_err(|_| PayoutError::Internal("reconciliation_encode".to_owned()))?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO payout_reconciliation_reports (
            epoch, status, report, report_sha256, created_by
         ) VALUES ($1, $2, $3, $4, $5)
         RETURNING id",
    )
    .bind(requested_epoch)
    .bind(&report.status)
    .bind(value)
    .bind(&report.report_sha256)
    .bind(&created_by)
    .fetch_one(pool)
    .await?;

    Ok(StoredReconciliation { id, report })
}

fn state_amount(states: Option<&BTreeMap<String, i128>>, state: &str) -> i128 {
    states
        .and_then(|states| states.get(state))
        .copied()
        .unwrap_or(0)
}

fn state_count(counts: Option<&BTreeMap<String, i64>>, state: &str) -> i64 {
    counts
        .and_then(|counts| counts.get(state))
        .copied()
        .unwrap_or(0)
}

/// Batch transfers cover at most 25 recipients, so one nonce replaces one
/// nonce per intent.
fn expected_batch_count(committed_intents: i64) -> i64 {
    if committed_intents <= 0 {
        0
    } else {
        (committed_intents + (crate::MAX_BATCH_RECIPIENTS as i64) - 1)
            / crate::MAX_BATCH_RECIPIENTS as i64
    }
}

fn parse_amount(row: &sqlx::postgres::PgRow, column: &str) -> Result<i128, PayoutError> {
    let text: String = row.try_get(column)?;
    parse_qu_i128(&text)
        .ok_or_else(|| PayoutError::Internal(format!("non_integer_amount:{column}")))
}

fn hash_report(report: &ReconcileReport) -> Result<String, PayoutError> {
    let mut value = serde_json::to_value(report)
        .map_err(|_| PayoutError::Internal("reconciliation_encode".to_owned()))?;
    if let Some(map) = value.as_object_mut() {
        map.remove("report_sha256");
    }
    let bytes = serde_json::to_vec(&value)
        .map_err(|_| PayoutError::Internal("reconciliation_encode".to_owned()))?;
    Ok(sha256_hex(&bytes))
}
