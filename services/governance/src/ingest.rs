//! Read-only ingestion of the GQMPROP (6) and CCF (8) governance contracts.
//!
//! A run reads the live epoch/tick, lists each contract's proposal indices,
//! then reads each proposal and its voting results. Every write is a local
//! Postgres upsert keyed by the stable `contract:index:tick` proposal id.
//! Nothing here can cast a vote or submit a transaction.

use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::MAX_INDICES_PER_CONTRACT;
use crate::decode::{
    hex_encode, parse_indices, parse_proposal, parse_results, proposal_title, ProposalData,
    VotingResults,
};
use crate::glyph::{GlyphError, LiveStatus};
use crate::glyph::{CCF_CONTRACT, GQMPROP_CONTRACT};
use crate::state::GovernanceState;

const MAX_STORED_ERRORS: usize = 5;

#[derive(Debug, Error)]
pub enum IngestError {
    #[error("database is not configured")]
    DatabaseNotConfigured,
    #[error("glyph: {0}")]
    Glyph(#[from] GlyphError),
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestReport {
    /// Proposal rows upserted.
    pub stored: usize,
    /// Result rows upserted.
    pub results: usize,
    /// Proposal indices that could not be decoded or read.
    pub failed: usize,
    /// Bounded, sanitized reasons for `failed`.
    pub errors: Vec<String>,
}

impl IngestReport {
    fn issue(&mut self, message: String) {
        self.failed += 1;
        if self.errors.len() < MAX_STORED_ERRORS {
            self.errors.push(sanitize_message(&message));
        }
    }

    pub fn last_error(&self) -> Option<String> {
        if self.errors.is_empty() {
            None
        } else {
            Some(self.errors.join("; "))
        }
    }
}

struct StoredProposal<'a> {
    proposal_id: String,
    contract: &'a str,
    index: u16,
    title: String,
    proposal: &'a ProposalData,
    status: &'static str,
    live: LiveStatus,
    results: Option<&'a VotingResults>,
}

impl GovernanceState {
    /// Trigger one ingest guarded by the process-wide lock. Runs are
    /// idempotent, so an operator retry is safe.
    pub async fn refresh(&self) -> Result<IngestReport, IngestError> {
        let _guard = self.ingest_lock.lock().await;
        let started = Utc::now();
        self.write_snapshot().last_refresh_at = Some(started);
        let result = self.ingest_once().await;
        let mut snapshot = self.write_snapshot();
        match &result {
            Ok(report) => {
                snapshot.last_success_at = Some(started);
                snapshot.last_error = report.last_error();
                snapshot.last_run_stored = report.stored as i64;
                snapshot.last_run_results = report.results as i64;
                snapshot.last_run_failed = report.failed as i64;
            }
            Err(error) => {
                snapshot.last_error = Some(sanitize_message(&error.to_string()));
            }
        }
        result
    }

    /// One ingest. Visible for tests and the background loop.
    pub async fn ingest_once(&self) -> Result<IngestReport, IngestError> {
        let Some(pool) = self.pool.as_ref() else {
            return Err(IngestError::DatabaseNotConfigured);
        };
        let live = self.glyph.live_status().await?;
        let mut report = IngestReport::default();
        let mut transaction = pool.begin().await?;

        for (contract_text, contract_index) in [("6", GQMPROP_CONTRACT), ("8", CCF_CONTRACT)] {
            let indices = match self.glyph.contract_query(contract_index, 1, &[]).await {
                Ok(raw) => match parse_indices(&raw) {
                    Ok(indices) => indices,
                    Err(error) => {
                        report.issue(format!("contract {contract_text} index list: {error}"));
                        continue;
                    }
                },
                Err(error) => {
                    report.issue(format!("contract {contract_text} index list: {error}"));
                    continue;
                }
            };
            for index in indices.into_iter().take(MAX_INDICES_PER_CONTRACT) {
                if let Err(message) = self
                    .ingest_index(
                        &mut transaction,
                        &mut report,
                        contract_text,
                        contract_index,
                        index,
                        live,
                    )
                    .await
                {
                    report.issue(format!("contract {contract_text} index {index}: {message}"));
                }
            }
        }

        transaction.commit().await?;
        Ok(report)
    }

    async fn ingest_index(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        report: &mut IngestReport,
        contract_text: &str,
        contract_index: u16,
        index: u16,
        live: LiveStatus,
    ) -> Result<(), String> {
        let proposal_raw = self
            .glyph
            .contract_query(contract_index, 2, &proposal_input(contract_index, index))
            .await
            .map_err(|error| error.to_string())?;
        let proposal = parse_proposal(&proposal_raw).map_err(|error| error.to_string())?;

        let results = match self
            .glyph
            .contract_query(contract_index, 4, &index.to_le_bytes())
            .await
        {
            Ok(raw) => match parse_results(&raw) {
                Ok(results) if results.index != index => {
                    report.issue(format!(
                        "contract {contract_text} index {index}: result index {} does not match",
                        results.index
                    ));
                    None
                }
                Ok(results) if results.tick != proposal.tick => {
                    report.issue(format!(
                        "contract {contract_text} index {index}: result tick {} does not match proposal tick {}",
                        results.tick, proposal.tick
                    ));
                    None
                }
                Ok(results) => Some(results),
                Err(error) => {
                    report.issue(format!(
                        "contract {contract_text} index {index} results: {error}"
                    ));
                    None
                }
            },
            Err(error) => {
                report.issue(format!(
                    "contract {contract_text} index {index} results: {error}"
                ));
                None
            }
        };

        let final_result = results.as_ref().is_some_and(VotingResults::is_final);
        let status = proposal_status(live, proposal.epoch, proposal.tick, final_result);
        let stored = StoredProposal {
            proposal_id: format!("{contract_text}:{index}:{}", proposal.tick),
            contract: contract_text,
            index,
            title: proposal_title(&proposal.url, contract_text, index),
            proposal: &proposal,
            status,
            live,
            results: results.as_ref(),
        };

        upsert_proposal(transaction, &stored)
            .await
            .map_err(|error| error.to_string())?;
        report.stored += 1;

        if let Some(results) = stored.results {
            upsert_results(transaction, &stored, results)
                .await
                .map_err(|error| error.to_string())?;
            report.results += 1;
        }
        Ok(())
    }
}

/// A proposal is open only while its epoch is the live epoch (or its tick is
/// inside the current epoch window) and no final result is present.
fn proposal_status(
    live: LiveStatus,
    proposal_epoch: u16,
    proposal_tick: u32,
    final_result: bool,
) -> &'static str {
    let in_current_epoch =
        proposal_epoch as i64 == live.epoch || live.contains_tick(proposal_tick as i64);
    if in_current_epoch && !final_result {
        "open"
    } else {
        "closed"
    }
}

/// `GetProposal` input differs per contract: GQMPROP takes a single
/// little-endian `u16` index, while CCF prefixes it with a 32-byte subscription
/// destination (zero when only the proposal is wanted).
fn proposal_input(contract: u16, index: u16) -> Vec<u8> {
    let mut input = Vec::with_capacity(if contract == CCF_CONTRACT { 34 } else { 2 });
    if contract == CCF_CONTRACT {
        input.resize(32, 0);
    }
    input.extend_from_slice(&index.to_le_bytes());
    input
}

async fn upsert_proposal(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    stored: &StoredProposal<'_>,
) -> Result<(), sqlx::Error> {
    let raw_hex = hex_encode(&stored.proposal.raw);
    let payload_sha256 = sha256_hex(&stored.proposal.raw);
    sqlx::query(
        "INSERT INTO proposals (
             proposal_id, title, description, status, epoch, kind, contract,
             proposal_type, raw_payload, payload_sha256, proposer,
             proposal_index, proposal_tick
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (proposal_id) DO UPDATE SET
             title = EXCLUDED.title,
             description = EXCLUDED.description,
             status = EXCLUDED.status,
             epoch = EXCLUDED.epoch,
             kind = EXCLUDED.kind,
             contract = EXCLUDED.contract,
             proposal_type = EXCLUDED.proposal_type,
             raw_payload = EXCLUDED.raw_payload,
             payload_sha256 = EXCLUDED.payload_sha256,
             proposer = EXCLUDED.proposer,
             proposal_index = EXCLUDED.proposal_index,
             proposal_tick = EXCLUDED.proposal_tick",
    )
    .bind(&stored.proposal_id)
    .bind(&stored.title)
    .bind(&stored.proposal.url)
    .bind(stored.status)
    .bind(stored.live.epoch)
    .bind(kind_for(stored.contract))
    .bind(stored.contract)
    .bind(stored.proposal.proposal_type_text())
    .bind(raw_hex)
    .bind(payload_sha256)
    .bind(&stored.proposal.proposer_hex)
    .bind(i64::from(stored.index))
    .bind(i64::from(stored.proposal.tick))
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

async fn upsert_results(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    stored: &StoredProposal<'_>,
    results: &VotingResults,
) -> Result<(), sqlx::Error> {
    let raw_hex = hex_encode(&results.raw);
    let raw_sha256 = sha256_hex(&results.raw);
    let counts = serde_json::json!(results.option_counts);
    sqlx::query(
        "INSERT INTO governance_results (
             proposal_id, contract, proposal_index, proposal_tick, option_count,
             total_votes_authorized, total_votes_casted, option_counts,
             raw, raw_sha256, fetched_at, updated_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now(), now())
         ON CONFLICT (proposal_id) DO UPDATE SET
             contract = EXCLUDED.contract,
             proposal_index = EXCLUDED.proposal_index,
             proposal_tick = EXCLUDED.proposal_tick,
             option_count = EXCLUDED.option_count,
             total_votes_authorized = EXCLUDED.total_votes_authorized,
             total_votes_casted = EXCLUDED.total_votes_casted,
             option_counts = EXCLUDED.option_counts,
             raw = EXCLUDED.raw,
             raw_sha256 = EXCLUDED.raw_sha256,
             fetched_at = now(),
             updated_at = now()",
    )
    .bind(&stored.proposal_id)
    .bind(stored.contract)
    .bind(i64::from(stored.index))
    .bind(i64::from(results.tick))
    .bind(i32::from(results.option_count))
    .bind(i64::from(results.total_votes_authorized))
    .bind(i64::from(results.total_votes_casted))
    .bind(counts)
    .bind(raw_hex)
    .bind(raw_sha256)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

fn kind_for(contract: &str) -> &'static str {
    match contract {
        "6" => "gqmpoprop",
        _ => "ccf",
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

/// Bounded single-line message for the public status document.
pub fn sanitize_message(value: &str) -> String {
    let mut message: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(240)
        .collect();
    message = message.split_whitespace().collect::<Vec<_>>().join(" ");
    if message.is_empty() {
        "<empty>".to_owned()
    } else {
        message
    }
}

/// Background loop. Disabled when `refresh_interval` is `None`; failures never
/// affect readiness because the loop is detached from the HTTP server.
pub fn spawn_background(state: GovernanceState) {
    if state.pool.is_none() {
        return;
    }
    let Some(interval) = state.config.refresh_interval else {
        return;
    };
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval.max(Duration::from_secs(1))).await;
            if let Err(error) = state.refresh().await {
                tracing::warn!(%error, "governance refresh failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live(epoch: i64, start: i64, length: i64) -> LiveStatus {
        LiveStatus {
            epoch,
            tick: start + length / 2,
            epoch_start_tick: Some(start),
            epoch_ticks: Some(length),
        }
    }

    #[test]
    fn status_is_open_only_in_the_current_epoch_without_a_final_result() {
        let current = live(242, 92_700_000, 200_700);
        assert_eq!(proposal_status(current, 242, 92_800_000, false), "open");
        assert_eq!(proposal_status(current, 242, 92_800_000, true), "closed");
        assert_eq!(proposal_status(current, 241, 92_600_000, false), "closed");
        // End of the current epoch window is exclusive.
        assert_eq!(
            proposal_status(current, 241, 92_700_000 + 200_700, false),
            "closed"
        );
    }

    #[test]
    fn status_uses_epoch_when_the_tick_window_is_unknown() {
        let unknown = LiveStatus {
            epoch: 242,
            tick: 0,
            epoch_start_tick: None,
            epoch_ticks: None,
        };
        assert_eq!(proposal_status(unknown, 242, 1, false), "open");
        assert_eq!(proposal_status(unknown, 241, 1, false), "closed");
    }
}
