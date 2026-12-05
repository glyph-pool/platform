//! Receipt and funding gate for payouts.
//!
//! A payout may only be planned, approved, instruction-frozen or batched for a
//! closed epoch whose revenue observations are final/attested, already net of
//! the Qubic donation table, and large enough to cover the provider + pool
//! operations cost and the ledger liability. Any shortfall fails closed; this
//! module never repairs a ledger or an on-chain fact.

use sqlx::{PgConnection, Postgres, Row, Transaction};

use crate::{parse_qu_i128, PayoutError};

/// Aggregate receipt and funding evidence for one epoch.
#[derive(Debug, Clone)]
pub(crate) struct FundingSnapshot {
    pub cycle_closed: bool,
    pub confirmed_observations: i64,
    /// Rows that are provisional or not yet after the donation table.
    pub unconfirmed_observations: i64,
    pub distributable_qu: i128,
    /// Ledger `L:MINER:UNPAID:*` balance for the epoch.
    pub liability_qu: i128,
    /// Received revenue available to miners, after operations cost.
    pub funded_qu: i128,
    /// `max(0, max(liability, distributable) - funded)`.
    pub shortfall_qu: i128,
}

impl FundingSnapshot {
    /// Fail closed unless the epoch is closed, receipts are final, and the
    /// received revenue covers both the cycle distributable and the ledger
    /// liability.
    pub(crate) fn require_funded(&self) -> Result<(), PayoutError> {
        if !self.cycle_closed {
            return Err(PayoutError::Conflict("epoch_not_closed"));
        }
        if self.unconfirmed_observations > 0 {
            return Err(PayoutError::Conflict("revenue_not_final"));
        }
        if self.confirmed_observations == 0 {
            return Err(PayoutError::Conflict("revenue_not_received"));
        }
        if self.shortfall_qu > 0
            || self.liability_qu > self.funded_qu
            || self.distributable_qu > self.funded_qu
        {
            return Err(PayoutError::Conflict("insufficient_received_revenue"));
        }
        Ok(())
    }
}

pub(crate) async fn load_tx(
    tx: &mut Transaction<'_, Postgres>,
    epoch: i64,
) -> Result<FundingSnapshot, PayoutError> {
    load_conn(&mut *tx, epoch).await
}

async fn load_conn(
    connection: &mut PgConnection,
    epoch: i64,
) -> Result<FundingSnapshot, PayoutError> {
    let revenue = sqlx::query(
        "SELECT
            COALESCE(sum(amount_qu) FILTER (
                WHERE confidence IN ('final', 'attested')
                  AND donation_applied IS TRUE
            ), 0)::numeric(38, 0)::text AS received_qu,
            count(*) FILTER (
                WHERE confidence IN ('final', 'attested')
                  AND donation_applied IS TRUE
            ) AS confirmed_observations,
            count(*) FILTER (
                WHERE confidence NOT IN ('final', 'attested')
                   OR donation_applied IS NOT TRUE
            ) AS unconfirmed_observations
         FROM revenue_observations
         WHERE epoch = $1",
    )
    .bind(epoch)
    .fetch_one(&mut *connection)
    .await?;
    let received_qu = parse_column_i128(&revenue, "received_qu")?;
    let confirmed_observations: i64 = revenue.try_get("confirmed_observations")?;
    let unconfirmed_observations: i64 = revenue.try_get("unconfirmed_observations")?;

    let cycle = sqlx::query(
        "SELECT status,
                provider_fee_qu::text AS provider_fee_qu,
                pool_fee_qu::text AS pool_fee_qu,
                distributable_qu::text AS distributable_qu
         FROM epoch_cycles
         WHERE epoch = $1",
    )
    .bind(epoch)
    .fetch_optional(&mut *connection)
    .await?;

    let (cycle_closed, operations_cost_qu, distributable_qu) = match cycle {
        Some(row) => {
            let status: String = row.try_get("status")?;
            let provider = parse_column_i128(&row, "provider_fee_qu")?;
            let pool = parse_column_i128(&row, "pool_fee_qu")?;
            let distributable = parse_column_i128(&row, "distributable_qu")?;
            (status == "closed", provider + pool, distributable)
        }
        None => (false, 0, 0),
    };

    let liability_text: String = sqlx::query_scalar(
        "SELECT floor(COALESCE(sum(-p.amount), 0))::numeric(38, 0)::text
         FROM ledger_postings p
         JOIN ledger_transactions t ON t.id = p.transaction_id
         WHERE p.account LIKE 'L:MINER:UNPAID:%' AND t.epoch = $1",
    )
    .bind(epoch)
    .fetch_one(&mut *connection)
    .await?;
    let liability_qu = parse_qu_i128(&liability_text)
        .ok_or_else(|| PayoutError::Internal("liability_not_integer".to_owned()))?;

    let funded_qu = (received_qu - operations_cost_qu).max(0);
    let target_qu = liability_qu.max(distributable_qu);
    let shortfall_qu = (target_qu - funded_qu).max(0);

    Ok(FundingSnapshot {
        cycle_closed,
        confirmed_observations,
        unconfirmed_observations,
        distributable_qu,
        liability_qu,
        funded_qu,
        shortfall_qu,
    })
}

fn parse_column_i128(row: &sqlx::postgres::PgRow, column: &str) -> Result<i128, PayoutError> {
    let text: String = row.try_get(column)?;
    parse_qu_i128(&text)
        .ok_or_else(|| PayoutError::Internal(format!("non_integer_amount:{column}")))
}
