//! Deterministic unsigned transfer instructions.
//!
//! An instruction is a plain JSON document that fixes the recipient, amount,
//! tick hint, nonce and reference for one intent, plus a SHA-256 over the
//! canonical document. It contains nothing secret and no signature field; an
//! HSM or custodian signs it out of band. The first request freezes the
//! document (including the tick hint), so repeated reads return the same
//! bytes and hash.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::approval::load_intent_tx;
use crate::{sha256_hex, PayoutError};

/// Schema discriminator included in the hashed body.
pub const INSTRUCTION_SCHEMA: &str = "glyph-pool-payout-instruction-v1";
/// Instruction format version.
pub const INSTRUCTION_VERSION: u32 = 1;
const NONCE_SCHEMA: &str = "glyph-pool-payout-nonce-v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Instruction {
    pub schema: String,
    pub version: u32,
    pub kind: String,
    pub epoch: i64,
    pub intent_id: Uuid,
    pub worker_id: String,
    pub recipient: String,
    pub amount_qu: String,
    pub denomination: String,
    pub tick_hint: i64,
    pub nonce: String,
    pub reference: String,
    pub instruction_sha256: String,
}

#[derive(Serialize)]
struct InstructionBody<'a> {
    schema: &'static str,
    version: u32,
    kind: &'static str,
    epoch: i64,
    intent_id: Uuid,
    worker_id: &'a str,
    recipient: &'a str,
    amount_qu: &'a str,
    denomination: &'static str,
    tick_hint: i64,
    nonce: &'a str,
    reference: &'a str,
}

fn nonce_for(intent_id: Uuid) -> String {
    let digest = sha256_hex(format!("{NONCE_SCHEMA}|{intent_id}").as_bytes());
    digest[..32].to_owned()
}

fn reference_for(epoch: i64, intent_id: Uuid) -> String {
    format!("glyph-pool:payout:{epoch}:{intent_id}")
}

/// Build the deterministic unsigned instruction. The hash covers the exact
/// JSON body (including the schema discriminator) and excludes the hash field
/// itself.
pub fn build_instruction(
    epoch: i64,
    intent_id: Uuid,
    worker_id: &str,
    recipient: &str,
    amount_qu: &str,
    tick_hint: i64,
) -> Instruction {
    let nonce = nonce_for(intent_id);
    let reference = reference_for(epoch, intent_id);
    let body = InstructionBody {
        schema: INSTRUCTION_SCHEMA,
        version: INSTRUCTION_VERSION,
        kind: "qu_transfer",
        epoch,
        intent_id,
        worker_id,
        recipient,
        amount_qu,
        denomination: "QU",
        tick_hint,
        nonce: &nonce,
        reference: &reference,
    };
    // Hash the JSON value form, so a verifier can re-encode the returned
    // document after removing `instruction_sha256` and get the same digest.
    let value = serde_json::to_value(&body).unwrap_or(Value::Null);
    let encoded = serde_json::to_vec(&value).unwrap_or_default();
    let instruction_sha256 = sha256_hex(&encoded);
    Instruction {
        schema: INSTRUCTION_SCHEMA.to_owned(),
        version: INSTRUCTION_VERSION,
        kind: "qu_transfer".to_owned(),
        epoch,
        intent_id,
        worker_id: worker_id.to_owned(),
        recipient: recipient.to_owned(),
        amount_qu: amount_qu.to_owned(),
        denomination: "QU".to_owned(),
        tick_hint,
        nonce,
        reference,
        instruction_sha256,
    }
}

pub(crate) async fn current_tick(tx: &mut Transaction<'_, Postgres>) -> Result<i64, PayoutError> {
    let tick: Option<i64> = sqlx::query_scalar(
        "SELECT COALESCE(
             (SELECT tick FROM indexer_state WHERE singleton),
             (SELECT tick FROM epoch_contexts ORDER BY epoch DESC LIMIT 1)
         )",
    )
    .fetch_one(&mut **tx)
    .await?;
    match tick {
        Some(tick) if tick > 0 => Ok(tick),
        _ => Err(PayoutError::Conflict("tick_unavailable")),
    }
}

/// Freeze the instruction for an approved intent and mark it
/// `instruction_ready`. Repeated calls return the stored document unchanged.
pub async fn issue_instruction(pool: &PgPool, intent_id: Uuid) -> Result<Instruction, PayoutError> {
    let mut tx = pool.begin().await?;
    let Some(intent) = load_intent_tx(&mut tx, intent_id).await? else {
        tx.rollback().await?;
        return Err(PayoutError::NotFound("intent_not_found"));
    };

    match intent.status.as_str() {
        "instruction_ready" => {
            let stored = intent
                .instruction
                .ok_or_else(|| PayoutError::Internal("instruction_missing".to_owned()))?;
            let instruction: Instruction = serde_json::from_value(stored)
                .map_err(|_| PayoutError::Internal("instruction_corrupt".to_owned()))?;
            tx.commit().await?;
            Ok(instruction)
        }
        "approved" => {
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
            let worker_id = if intent.worker_code.trim().is_empty() {
                intent
                    .worker_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| format!("intent:{}", intent.id))
            } else {
                intent.worker_code.clone()
            };
            let tick_hint = current_tick(&mut tx).await?;
            let instruction = build_instruction(
                intent.epoch,
                intent.id,
                &worker_id,
                &intent.recipient,
                &intent.amount_qu,
                tick_hint,
            );
            let value = serde_json::to_value(&instruction)
                .map_err(|_| PayoutError::Internal("instruction_encode".to_owned()))?;
            sqlx::query(
                "UPDATE payout_intents
                 SET status = 'instruction_ready',
                     instruction = $2,
                     instruction_sha256 = $3,
                     instruction_tick = $4,
                     instruction_ready_at = now(),
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(intent_id)
            .bind(value)
            .bind(&instruction.instruction_sha256)
            .bind(instruction.tick_hint)
            .execute(&mut *tx)
            .await?;
            tracing::info!(
                intent_id = %intent_id,
                epoch = intent.epoch,
                tick_hint = instruction.tick_hint,
                instruction_sha256 = %instruction.instruction_sha256,
                frozen_at = %Utc::now(),
                "payout instruction frozen for custody handoff"
            );
            tx.commit().await?;
            Ok(instruction)
        }
        "cancelled" => {
            tx.rollback().await?;
            Err(PayoutError::Conflict("intent_cancelled"))
        }
        "paid" => {
            tx.rollback().await?;
            Err(PayoutError::Conflict("intent_paid"))
        }
        _ => {
            tx.rollback().await?;
            Err(PayoutError::Conflict("intent_not_approved"))
        }
    }
}
