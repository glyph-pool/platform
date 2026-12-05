//! Deterministic multi-recipient payout batching.
//!
//! A batch is a plain unsigned JSON instruction covering at most 25 recipients
//! (the QUTIL contract batch payload cap). It contains no signature, key or
//! provider write. Batch nonces are derived from `(epoch, batch_index)` so a
//! retry produces the same bytes and the same SHA-256; the signer still has to
//! re-sign after any tick change. Batching reduces the number of source-wallet
//! nonces from one per intent to one per 25 recipients, which is the practical
//! throughput limit for a single wallet.

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::{funding, instruction::current_tick, parse_qu_i128, sha256_hex, sum_qu, PayoutError};

/// The QUTIL contract batch permits at most 25 recipients per transaction.
pub const MAX_BATCH_RECIPIENTS: usize = 25;
/// Schema discriminator included in the hashed batch body.
pub const BATCH_SCHEMA: &str = "glyph-pool-payout-batch-instruction-v1";
/// Batch format version.
pub const BATCH_VERSION: u32 = 1;
const BATCH_NONCE_SCHEMA: &str = "glyph-pool-payout-batch-nonce-v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchRecipient {
    pub intent_id: Uuid,
    pub worker_id: String,
    pub recipient: String,
    pub amount_qu: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchInstruction {
    pub schema: String,
    pub version: u32,
    pub kind: String,
    pub epoch: i64,
    pub batch_index: u32,
    pub tick_hint: i64,
    pub nonce: String,
    pub reference: String,
    pub fee_qu: String,
    pub total_qu: String,
    pub recipient_count: u32,
    pub recipients: Vec<BatchRecipient>,
    pub instruction_sha256: String,
}

#[derive(Serialize)]
struct BatchBody<'a> {
    schema: &'static str,
    version: u32,
    kind: &'static str,
    epoch: i64,
    batch_index: u32,
    tick_hint: i64,
    nonce: &'a str,
    reference: &'a str,
    fee_qu: &'a str,
    total_qu: &'a str,
    recipient_count: u32,
    recipients: Vec<&'a BatchRecipient>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchPlanEntry {
    pub batch_index: u32,
    pub nonce: String,
    pub reference: String,
    pub recipient_count: u32,
    pub total_qu: String,
    pub fee_qu: String,
    pub instruction_sha256: String,
    pub intent_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BatchPlanReport {
    pub status: &'static str,
    pub epoch: i64,
    pub dry_run: bool,
    pub committed_intents: usize,
    pub batches: usize,
    /// One nonce per intent would be needed without batching.
    pub single_transfer_nonces: usize,
    /// One nonce per batch is needed with batching.
    pub batch_nonces: usize,
    pub nonces_saved: usize,
    /// `batch_nonces / single_transfer_nonces` in parts per million.
    pub nonce_efficiency_ppm: u64,
    pub total_qu: String,
    pub total_fee_qu: String,
    pub entries: Vec<BatchPlanEntry>,
}

fn nonce_for(epoch: i64, batch_index: u32) -> String {
    let digest = sha256_hex(format!("{BATCH_NONCE_SCHEMA}|{epoch}|{batch_index}").as_bytes());
    digest[..32].to_owned()
}

fn reference_for(epoch: i64, batch_index: u32) -> String {
    format!("glyph-pool:payout-batch:{epoch}:{batch_index}")
}

/// Build one deterministic unsigned batch instruction.
pub fn build_batch_instruction(
    epoch: i64,
    batch_index: u32,
    tick_hint: i64,
    fee_qu: &str,
    recipients: Vec<BatchRecipient>,
) -> Result<BatchInstruction, PayoutError> {
    if recipients.is_empty() || recipients.len() > MAX_BATCH_RECIPIENTS {
        return Err(PayoutError::InvalidRequest("batch_size_out_of_range"));
    }
    for item in &recipients {
        let amount = parse_qu_i128(&item.amount_qu)
            .ok_or(PayoutError::InvalidRequest("batch_amount_not_integer"))?;
        if amount <= 0 {
            return Err(PayoutError::InvalidRequest("batch_non_positive_amount"));
        }
    }
    let total_qu = sum_qu(recipients.iter().map(|item| item.amount_qu.as_str()))?;
    if total_qu < 0 {
        return Err(PayoutError::InvalidRequest("batch_negative_total"));
    }
    let nonce = nonce_for(epoch, batch_index);
    let reference = reference_for(epoch, batch_index);
    let total_text = total_qu.to_string();
    let recipient_count = u32::try_from(recipients.len())
        .map_err(|_| PayoutError::Internal("batch_size_overflow".to_owned()))?;
    let body = BatchBody {
        schema: BATCH_SCHEMA,
        version: BATCH_VERSION,
        kind: "qu_send_many",
        epoch,
        batch_index,
        tick_hint,
        nonce: &nonce,
        reference: &reference,
        fee_qu,
        total_qu: &total_text,
        recipient_count,
        recipients: recipients.iter().collect(),
    };
    let value = serde_json::to_value(&body)
        .map_err(|_| PayoutError::Internal("batch_encode".to_owned()))?;
    let encoded =
        serde_json::to_vec(&value).map_err(|_| PayoutError::Internal("batch_encode".to_owned()))?;
    let instruction_sha256 = sha256_hex(&encoded);
    Ok(BatchInstruction {
        schema: BATCH_SCHEMA.to_owned(),
        version: BATCH_VERSION,
        kind: "qu_send_many".to_owned(),
        epoch,
        batch_index,
        tick_hint,
        nonce,
        reference,
        fee_qu: fee_qu.to_owned(),
        total_qu: total_text,
        recipient_count,
        recipients,
        instruction_sha256,
    })
}

/// Build (and unless `dry_run`, persist) the deterministic batch plan for one
/// closed epoch. The plan covers `approved` and `instruction_ready` intents;
/// an already-paid intent is not put in a new transfer. A changed payload for
/// an existing `(epoch, batch_index)` fails closed instead of reusing a nonce.
pub async fn plan_batches(
    pool: &PgPool,
    epoch: i64,
    dry_run: bool,
    fee_qu: i128,
) -> Result<BatchPlanReport, PayoutError> {
    if epoch <= 0 {
        return Err(PayoutError::InvalidRequest("invalid_epoch"));
    }
    if fee_qu < 0 {
        return Err(PayoutError::InvalidRequest("invalid_batch_fee"));
    }
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(epoch)
        .execute(&mut *tx)
        .await?;

    funding::load_tx(&mut tx, epoch).await?.require_funded()?;

    let tick_hint = current_tick(&mut tx).await?;
    let rows = sqlx::query(
        "SELECT id,
                COALESCE(NULLIF(btrim(worker_code), ''), worker_id::text, id::text) AS worker_id,
                recipient,
                amount_qu::numeric(38, 0)::text AS amount_qu
         FROM payout_intents
         WHERE epoch = $1
           AND status IN ('approved', 'instruction_ready')
         ORDER BY recipient, id",
    )
    .bind(epoch)
    .fetch_all(&mut *tx)
    .await?;

    let mut recipients = Vec::with_capacity(rows.len());
    for row in rows {
        let amount_qu: String = row.try_get("amount_qu")?;
        let parsed = parse_qu_i128(&amount_qu)
            .ok_or_else(|| PayoutError::Internal("intent_amount_not_integer".to_owned()))?;
        if parsed <= 0 {
            continue;
        }
        recipients.push(BatchRecipient {
            intent_id: row.try_get("id")?,
            worker_id: row.try_get("worker_id")?,
            recipient: row.try_get("recipient")?,
            amount_qu,
        });
    }

    let fee_text = fee_qu.to_string();
    let mut entries = Vec::new();
    let mut total_qu = 0i128;
    let mut total_fee_qu = 0i128;
    for (index, chunk) in recipients.chunks(MAX_BATCH_RECIPIENTS).enumerate() {
        let batch_index = u32::try_from(index)
            .map_err(|_| PayoutError::Internal("batch_index_overflow".to_owned()))?;
        let instruction =
            build_batch_instruction(epoch, batch_index, tick_hint, &fee_text, chunk.to_vec())?;
        total_qu += parse_qu_i128(&instruction.total_qu)
            .ok_or_else(|| PayoutError::Internal("batch_total_not_integer".to_owned()))?;
        total_fee_qu = total_fee_qu
            .checked_add(fee_qu)
            .ok_or_else(|| PayoutError::Internal("batch_fee_overflow".to_owned()))?;

        if !dry_run {
            persist_batch(&mut tx, &instruction).await?;
        }

        entries.push(BatchPlanEntry {
            batch_index,
            nonce: instruction.nonce,
            reference: instruction.reference,
            recipient_count: instruction.recipient_count,
            total_qu: instruction.total_qu,
            fee_qu: instruction.fee_qu,
            instruction_sha256: instruction.instruction_sha256,
            intent_ids: instruction
                .recipients
                .iter()
                .map(|item| item.intent_id)
                .collect(),
        });
    }

    if !dry_run {
        let stale: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM payout_batches WHERE epoch = $1 AND batch_index >= $2",
        )
        .bind(epoch)
        .bind(i64::try_from(entries.len()).unwrap_or(i64::MAX))
        .fetch_one(&mut *tx)
        .await?;
        if stale != 0 {
            return Err(PayoutError::Conflict("batch_plan_changed"));
        }
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }

    let single_transfer_nonces = recipients.len();
    let batch_nonces = entries.len();
    let nonce_efficiency_ppm = if single_transfer_nonces == 0 {
        0
    } else {
        u64::try_from(
            (batch_nonces as u128)
                .saturating_mul(1_000_000)
                .checked_div(single_transfer_nonces as u128)
                .unwrap_or(0),
        )
        .unwrap_or(u64::MAX)
    };

    Ok(BatchPlanReport {
        status: if dry_run { "dry_run" } else { "planned" },
        epoch,
        dry_run,
        committed_intents: recipients.len(),
        batches: entries.len(),
        single_transfer_nonces,
        batch_nonces,
        nonces_saved: single_transfer_nonces.saturating_sub(batch_nonces),
        nonce_efficiency_ppm,
        total_qu: total_qu.to_string(),
        total_fee_qu: total_fee_qu.to_string(),
        entries,
    })
}

async fn persist_batch(
    tx: &mut Transaction<'_, Postgres>,
    instruction: &BatchInstruction,
) -> Result<(), PayoutError> {
    let value = serde_json::to_value(instruction)
        .map_err(|_| PayoutError::Internal("batch_encode".to_owned()))?;
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO payout_batches (
            epoch, batch_index, nonce, reference, instruction_sha256,
            instruction, recipient_count, total_qu, fee_qu, status
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::numeric, $9::numeric, 'planned')
         ON CONFLICT (epoch, batch_index) DO NOTHING
         RETURNING id",
    )
    .bind(instruction.epoch)
    .bind(i64::from(instruction.batch_index))
    .bind(&instruction.nonce)
    .bind(&instruction.reference)
    .bind(&instruction.instruction_sha256)
    .bind(value)
    .bind(i64::from(instruction.recipient_count))
    .bind(&instruction.total_qu)
    .bind(&instruction.fee_qu)
    .fetch_optional(&mut **tx)
    .await?;

    let batch_id = match inserted {
        Some(id) => id,
        None => {
            let stored = sqlx::query(
                "SELECT id, instruction_sha256
                 FROM payout_batches
                 WHERE epoch = $1 AND batch_index = $2",
            )
            .bind(instruction.epoch)
            .bind(i64::from(instruction.batch_index))
            .fetch_one(&mut **tx)
            .await?;
            let stored_sha: String = stored.try_get("instruction_sha256")?;
            if stored_sha != instruction.instruction_sha256 {
                return Err(PayoutError::Conflict("batch_plan_changed"));
            }
            stored.try_get("id")?
        }
    };

    for item in &instruction.recipients {
        sqlx::query(
            "INSERT INTO payout_batch_items (batch_id, intent_id, recipient, amount_qu)
             VALUES ($1, $2, $3, $4::numeric)
             ON CONFLICT (intent_id) DO NOTHING",
        )
        .bind(batch_id)
        .bind(item.intent_id)
        .bind(&item.recipient)
        .bind(&item.amount_qu)
        .execute(&mut **tx)
        .await?;
        let linked: Uuid =
            sqlx::query_scalar("SELECT batch_id FROM payout_batch_items WHERE intent_id = $1")
                .bind(item.intent_id)
                .fetch_one(&mut **tx)
                .await?;
        if linked != batch_id {
            return Err(PayoutError::Conflict("intent_already_batched"));
        }
    }
    Ok(())
}
