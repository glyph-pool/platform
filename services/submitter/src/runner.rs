//! One submitter pass: drain receipts, then submit new or retryable work.

use std::{collections::HashSet, time::Duration};

use glyph_pool_provider::{ProviderClient, ProviderError, Solution};
use glyph_pool_provider_write::{AntVerdictBody, ProviderWriter, SolutionSubmission, WriteError};
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use thiserror::Error;
use tokio::task::JoinSet;
use tokio::time::sleep;
use uuid::Uuid;

use crate::{
    config::SubmitterMode,
    db::{self, Pollable, Retryable, SubmissionCounts},
    SubmitterState,
};

const POLLABLE_LIMIT: i64 = 50;
const MAX_ATTEMPTS: i64 = 3;
const POLL_MAX_ATTEMPTS: usize = 3;
const POLL_INTERVAL: Duration = Duration::from_millis(150);

#[derive(Debug, Error)]
pub enum RunError {
    #[error("submitter is disabled")]
    Disabled,
    #[error("database is not configured")]
    DatabaseNotConfigured,
    #[error("provider is not configured")]
    ProviderNotConfigured,
    #[error("submitter database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("submitter task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RunOutcome {
    pub submitted: usize,
    pub retried: usize,
    pub polled: usize,
    pub skipped: usize,
    pub breaker_open: bool,
    pub breaker_reason: Option<String>,
    pub counts: SubmissionCounts,
}

pub async fn run(state: &SubmitterState) -> Result<RunOutcome, RunError> {
    let mode = state.config().mode;
    if !mode.is_enabled() {
        return Err(RunError::Disabled);
    }
    let pool = state.pool().ok_or(RunError::DatabaseNotConfigured)?;
    let writer = state.writer().ok_or(RunError::ProviderNotConfigured)?;
    let reader = state.reader().ok_or(RunError::ProviderNotConfigured)?;

    let _guard = state.lock_run().await;
    let mut outcome = RunOutcome::default();
    let mut failures = FailureBudget::new(state.config().breaker_threshold);
    let poll_concurrency = state.config().poll_concurrency.max(1);
    let max_inflight = if mode == SubmitterMode::Canary {
        1
    } else {
        state.config().max_inflight.max(1)
    };
    let batch = if mode == SubmitterMode::Canary {
        state.config().canary.max_per_run().max(1)
    } else {
        state.config().batch.max(1)
    };

    // Drain in-flight receipts even if the breaker is open. Terminal rows are
    // never selected, so the fixed budget follows live work instead of old
    // `expired`/`retracted` attempts.
    let mut breaker_reason = poll_batch(
        state,
        pool,
        reader,
        db::select_pollable(pool, POLLABLE_LIMIT).await?,
        poll_concurrency,
        &mut failures,
        &mut outcome,
    )
    .await?;

    let breaker = db::load_state(pool).await?;
    if breaker_reason.is_some() || breaker.open {
        if let Some(reason) = breaker_reason {
            trip(state, pool, reason).await?;
        }
        finish(pool, &mut outcome).await?;
        return Ok(outcome);
    }

    let identity_filter: Option<Vec<String>> = if mode == SubmitterMode::Canary {
        Some(state.config().canary.identities().to_vec())
    } else {
        None
    };
    let canary_max = state.config().canary.max_per_run() as i64;
    let canary_full = if mode == SubmitterMode::Canary {
        db::inflight_count(pool, identity_filter.as_deref(), MAX_ATTEMPTS).await? >= canary_max
    } else {
        false
    };
    let limit = if mode == SubmitterMode::Canary {
        if canary_full {
            0
        } else {
            canary_max
        }
    } else {
        batch as i64
    };

    // Fail closed before submitting anything if an accepted candidate lacks a
    // verifier agreement signal. A candidate insert is the idempotency gate,
    // so a second run cannot POST the same candidate.
    let candidates =
        db::select_candidates(pool, identity_filter.as_deref(), MAX_ATTEMPTS, limit).await?;
    for candidate in &candidates {
        if let Some(reason) = verifier_problem(candidate.verifier.as_ref()) {
            trip(state, pool, reason).await?;
            finish(pool, &mut outcome).await?;
            return Ok(outcome);
        }
    }

    let mut jobs = Vec::with_capacity(candidates.len());
    // Identities touched in this pass: a retry must never race a new attempt
    // for the same identity (one solution per identity per tick).
    let mut touched = HashSet::new();
    for candidate in candidates {
        if mode == SubmitterMode::Canary && !state.config().canary.allows(&candidate.identity) {
            outcome.skipped += 1;
            continue;
        }
        let Some(nonce) = normalize_nonce(candidate.nonce_hex.as_deref()) else {
            outcome.skipped += 1;
            continue;
        };
        let Some((parent_tick, parent_index)) =
            parent_ref(candidate.parent_tick, candidate.parent_index)
        else {
            outcome.skipped += 1;
            continue;
        };
        if !is_fresh(
            candidate.anchor_tick,
            candidate.context_tick,
            candidate.freshness_window,
        ) || !score_is_submittable(candidate.score)
            || !valid_identity(&candidate.identity)
        {
            outcome.skipped += 1;
            continue;
        }

        let submission = SolutionSubmission {
            epoch: candidate.epoch,
            identity: candidate.identity.clone(),
            parent_tick,
            parent_index,
            anchor_tick: candidate.anchor_tick,
            claimed_score: candidate.score,
            nonce: nonce.clone(),
        };
        let Some(id) =
            db::insert_submission(pool, &candidate, parent_tick, parent_index, &nonce, mode)
                .await?
        else {
            // Another pass already owns this candidate.
            outcome.skipped += 1;
            continue;
        };
        touched.insert(candidate.identity.clone());
        jobs.push(SubmissionJob {
            id,
            body: submission,
        });
    }

    let mut receipts = Vec::new();
    if !jobs.is_empty() {
        let effect = submit_jobs(state, pool, writer, jobs, max_inflight, &mut failures).await?;
        outcome.submitted += effect.posted;
        receipts = effect.receipts;
        breaker_reason = effect.breaker;
    }

    // Retries are existing attempts (identical body), so they are allowed even
    // when the canary's concurrent-new-submission cap is full.
    if breaker_reason.is_none() {
        let retry_limit = if mode == SubmitterMode::Canary {
            // Half-open keeps exactly one attempt in flight: a pending
            // receipt blocks another identity's retry as well.
            if canary_full {
                0
            } else {
                canary_max
            }
        } else {
            batch as i64
        };
        if retry_limit > 0 {
            let retries =
                db::select_retryable(pool, identity_filter.as_deref(), MAX_ATTEMPTS, retry_limit)
                    .await?;
            let mut retry_jobs = Vec::with_capacity(retries.len());
            for retry in retries {
                if touched.contains(&retry.identity) {
                    outcome.skipped += 1;
                    continue;
                }
                if mode == SubmitterMode::Canary && !state.config().canary.allows(&retry.identity) {
                    outcome.skipped += 1;
                    continue;
                }
                touched.insert(retry.identity.clone());
                retry_jobs.push(SubmissionJob {
                    id: retry.id,
                    body: retry_body(&retry),
                });
            }
            if !retry_jobs.is_empty() {
                let effect =
                    submit_jobs(state, pool, writer, retry_jobs, max_inflight, &mut failures)
                        .await?;
                outcome.retried += effect.posted;
                receipts.extend(effect.receipts);
                breaker_reason = effect.breaker;
            }
        }
    }

    // Receipts are drained even after a write breaker trips: nothing new is
    // posted, but already-accepted work still lands.
    if let Some(reason) = poll_batch(
        state,
        pool,
        reader,
        receipts,
        poll_concurrency,
        &mut failures,
        &mut outcome,
    )
    .await?
    {
        if breaker_reason.is_none() {
            breaker_reason = Some(reason);
        }
    }

    if let Some(reason) = breaker_reason {
        trip(state, pool, reason).await?;
    }
    finish(pool, &mut outcome).await?;
    Ok(outcome)
}

struct SubmissionJob {
    id: Uuid,
    body: SolutionSubmission,
}

struct SubmitBatch {
    posted: usize,
    breaker: Option<&'static str>,
    receipts: Vec<Pollable>,
}

/// POST a bounded batch of already-claimed attempts. At most `max_inflight`
/// writes are open at once; after a breaker reason appears no new write is
/// started, but in-flight writes are drained so their replies are recorded.
async fn submit_jobs(
    state: &SubmitterState,
    pool: &PgPool,
    writer: &ProviderWriter,
    jobs: Vec<SubmissionJob>,
    max_inflight: usize,
    failures: &mut FailureBudget,
) -> Result<SubmitBatch, RunError> {
    let mut effect = SubmitBatch {
        posted: 0,
        breaker: None,
        receipts: Vec::new(),
    };
    let mut jobs = jobs.into_iter();
    let mut set = JoinSet::new();
    let mut stop_launch = false;
    loop {
        if !stop_launch {
            while set.len() < max_inflight.max(1) {
                let Some(job) = jobs.next() else { break };
                let writer = writer.clone();
                set.spawn(async move { (job.id, writer.submit(&job.body).await) });
            }
        }
        let Some(joined) = set.join_next().await else {
            break;
        };
        let (id, result) = joined?;
        effect.posted += 1;
        state.count_submitted(1);
        match result {
            Ok(verdict) => {
                let (applied, breaker) = map_verdict(&verdict);
                db::record_submit_result(pool, id, &applied).await?;
                if breaker.is_some() && effect.breaker.is_none() {
                    effect.breaker = breaker;
                }
                let dedup = applied.dedup_id.clone().unwrap_or_default();
                let needs_poll = !matches!(verdict.status.as_str(), "rejected" | "expired")
                    && !dedup.is_empty()
                    && applied.status != "retracted";
                if needs_poll {
                    effect.receipts.push(Pollable {
                        id,
                        dedup_id: dedup,
                    });
                }
            }
            Err(error) => {
                let (status, breaker) = classify_write_error(&error, failures);
                db::record_submit_error(pool, id, status, &error.to_string()).await?;
                if breaker.is_some() && effect.breaker.is_none() {
                    effect.breaker = breaker;
                }
            }
        }
        if effect.breaker.is_some() {
            stop_launch = true;
        }
    }
    Ok(effect)
}

struct PollBatchResult {
    requests: usize,
    breaker: Option<&'static str>,
    transient: bool,
}

/// Poll receipts with bounded concurrency and merge the breaker signal into
/// the run-wide failure budget in completion order.
async fn poll_batch(
    state: &SubmitterState,
    pool: &PgPool,
    reader: &ProviderClient,
    items: Vec<Pollable>,
    concurrency: usize,
    failures: &mut FailureBudget,
    outcome: &mut RunOutcome,
) -> Result<Option<&'static str>, RunError> {
    let concurrency = concurrency.max(1);
    let mut items = items.into_iter();
    let mut set = JoinSet::new();
    let mut breaker = None;
    loop {
        while set.len() < concurrency {
            let Some(item) = items.next() else { break };
            let pool = pool.clone();
            let reader = reader.clone();
            set.spawn(async move { poll_until(&pool, &reader, item).await });
        }
        let Some(joined) = set.join_next().await else {
            break;
        };
        let result = joined??;
        outcome.polled += result.requests;
        state.count_polled(result.requests as u64);
        if let Some(reason) = result.breaker {
            if breaker.is_none() {
                breaker = Some(reason);
            }
        } else if result.transient && breaker.is_none() && failures.transient() {
            breaker = Some("upstream_5xx");
        }
    }
    Ok(breaker)
}

fn classify_write_error(
    error: &WriteError,
    failures: &mut FailureBudget,
) -> (&'static str, Option<&'static str>) {
    match error {
        WriteError::Unauthorized | WriteError::Forbidden => ("retryable", Some("auth_failed")),
        WriteError::Conflict { .. } => {
            if failures.conflict() {
                ("conflict", Some("epoch_409_storm"))
            } else {
                ("conflict", None)
            }
        }
        WriteError::Status { status, .. } if *status == 429 => {
            if failures.transient() {
                ("retryable", Some("upstream_rate_limited"))
            } else {
                ("retryable", None)
            }
        }
        WriteError::Status { status, .. } if *status >= 500 => {
            if failures.transient() {
                ("retryable", Some("upstream_5xx"))
            } else {
                ("retryable", None)
            }
        }
        WriteError::Transport(_) => {
            if failures.transient() {
                ("retryable", Some("upstream_timeout"))
            } else {
                ("retryable", None)
            }
        }
        WriteError::Decode(_) => ("retryable", None),
        WriteError::Status { .. } | WriteError::Config(_) => ("rejected", None),
    }
}

async fn poll_until(
    pool: &PgPool,
    reader: &ProviderClient,
    item: Pollable,
) -> Result<PollBatchResult, sqlx::Error> {
    // Bounded per pass; a later pass continues polling the same dedup id.
    let mut requests = 0;
    for attempt in 0..POLL_MAX_ATTEMPTS {
        if attempt > 0 {
            sleep(POLL_INTERVAL).await;
        }
        match reader.solution(&item.dedup_id).await {
            Ok(fetched) => {
                requests += 1;
                let (applied, breaker) = map_solution(&fetched.value);
                db::record_poll_result(pool, item.id, &applied).await?;
                if let Some(reason) = breaker {
                    return Ok(PollBatchResult {
                        requests,
                        breaker: Some(reason),
                        transient: false,
                    });
                }
                if is_poll_terminal(&applied.status) {
                    return Ok(PollBatchResult {
                        requests,
                        breaker: None,
                        transient: false,
                    });
                }
            }
            Err(error) => {
                if error.is_unauthorized() || matches!(error, ProviderError::Forbidden(_)) {
                    return Ok(PollBatchResult {
                        requests,
                        breaker: Some("auth_failed"),
                        transient: false,
                    });
                }
                db::record_poll_error(pool, item.id, &error.to_string()).await?;
                return Ok(PollBatchResult {
                    requests,
                    breaker: None,
                    transient: error.is_transient(),
                });
            }
        }
    }
    Ok(PollBatchResult {
        requests,
        breaker: None,
        transient: false,
    })
}

fn map_verdict(verdict: &AntVerdictBody) -> (db::AppliedVerdict, Option<&'static str>) {
    let mut applied = db::AppliedVerdict {
        dedup_id: Some(verdict.dedup_id.clone()).filter(|value| !value.is_empty()),
        status: "submitted".to_owned(),
        verdict: Some(verdict.verdict.clone()),
        verdict_code: Some(verdict.verdict_code),
        received_tick: Some(verdict.received_tick),
        hosted: Some(verdict.hosted),
        onchain: None,
        last_error: None,
    };
    let mut breaker = None;
    match verdict.status.as_str() {
        "accepted" | "pending" => {}
        "expired" => applied.status = "expired".to_owned(),
        "rejected" => match verdict.verdict.as_str() {
            "duplicate" => {}
            "publish_failed" => {
                applied.status = "retracted".to_owned();
                breaker = Some("deposit_loss");
            }
            "parent_gone" | "publish_rejected" => {
                applied.status = "rejected".to_owned();
                breaker = Some("retraction");
            }
            "expired" => applied.status = "expired".to_owned(),
            _ => applied.status = "rejected".to_owned(),
        },
        _ => {}
    }
    (applied, breaker)
}

fn map_solution(solution: &Solution) -> (db::AppliedVerdict, Option<&'static str>) {
    let onchain = solution.onchain.as_ref().map(|onchain| {
        json!({
            "tick": onchain.tick,
            "index": onchain.index,
            "depth": onchain.depth
        })
    });
    let mut applied = db::AppliedVerdict {
        dedup_id: Some(solution.dedup_id.clone()).filter(|value| !value.is_empty()),
        status: "submitted".to_owned(),
        verdict: Some(solution.status.clone()),
        verdict_code: None,
        received_tick: None,
        hosted: None,
        onchain,
        last_error: None,
    };
    let mut breaker = None;
    match solution.status.as_str() {
        "queued" => {
            applied.verdict = Some("pending".to_owned());
            applied.verdict_code = Some(-1);
        }
        "scored" => {
            if solution.onchain.is_some() {
                applied.status = "accepted".to_owned();
                applied.verdict = Some("accepted".to_owned());
                applied.verdict_code = Some(0);
            } else {
                applied.verdict = Some("scored_pending_onchain".to_owned());
            }
        }
        "rejected" => {
            let reason = solution.reject_reason.as_deref().unwrap_or("rejected");
            applied.verdict = Some(reason.to_owned());
            match reason {
                "publish_failed" => {
                    applied.status = "retracted".to_owned();
                    applied.verdict_code = Some(11);
                    breaker = Some("deposit_loss");
                }
                "parent_gone" => {
                    applied.status = "rejected".to_owned();
                    applied.verdict_code = Some(12);
                    breaker = Some("retraction");
                }
                "publish_rejected" => {
                    applied.status = "rejected".to_owned();
                    applied.verdict_code = Some(13);
                    breaker = Some("retraction");
                }
                "expired" => {
                    applied.status = "expired".to_owned();
                    applied.verdict_code = Some(8);
                }
                _ => applied.status = "rejected".to_owned(),
            }
        }
        "expired" => {
            applied.status = "expired".to_owned();
            applied.verdict_code = Some(8);
        }
        _ => {}
    }
    (applied, breaker)
}

fn is_poll_terminal(status: &str) -> bool {
    matches!(status, "accepted" | "rejected" | "expired" | "retracted")
}

fn verifier_problem(verifier: Option<&Value>) -> Option<&'static str> {
    let Some(value) = verifier else {
        return Some("verifier_signal_absent");
    };
    let Some(object) = value.as_object() else {
        return Some("verifier_signal_absent");
    };
    let status = object.get("status").and_then(Value::as_str);
    let verdict = object.get("verdict").and_then(Value::as_str);
    let admissible = object.get("admissible").and_then(Value::as_bool);
    let disagreement = object.get("disagreement").and_then(Value::as_bool);
    if disagreement == Some(true) {
        return Some("verifier_disagreement");
    }
    if admissible == Some(false) {
        return Some("verifier_disagreement");
    }
    if let Some(status) = status {
        if status.eq_ignore_ascii_case("rejected") {
            return Some("verifier_disagreement");
        }
        return None;
    }
    if let Some(verdict) = verdict {
        if verdict.eq_ignore_ascii_case("rejected") {
            return Some("verifier_disagreement");
        }
        return None;
    }
    if admissible.is_some() {
        return None;
    }
    Some("verifier_signal_absent")
}

fn normalize_nonce(value: Option<&str>) -> Option<String> {
    let value = value?.trim().to_ascii_lowercase();
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(value)
    } else {
        None
    }
}

fn valid_identity(value: &str) -> bool {
    value.len() == 60
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn parent_ref(tick: Option<i64>, index: Option<i64>) -> Option<(i64, i64)> {
    const ROOT_INDEX: i64 = 0xFFFF_FFFF;
    let tick = tick.unwrap_or(0);
    if !(0..=ROOT_INDEX).contains(&tick) {
        return None;
    }
    let index = match (tick, index) {
        (0, None) => ROOT_INDEX,
        (0, Some(index)) if index <= 0 => ROOT_INDEX,
        (_, None) => return None,
        (_, Some(index)) if !(0..=ROOT_INDEX).contains(&index) => return None,
        (_, Some(index)) => index,
    };
    Some((tick, index))
}

fn is_fresh(anchor_tick: i64, context_tick: i64, freshness_window: i64) -> bool {
    anchor_tick > 0
        && context_tick >= anchor_tick
        && freshness_window > 0
        && context_tick - anchor_tick <= freshness_window
}

/// `claimedScore` is an error count, so 0 (a frame with no wrong trits) is a
/// legal claim — the provider schema sets `minimum: 0`. Only a negative value
/// is impossible.
fn score_is_submittable(score: i64) -> bool {
    score >= 0
}

fn retry_body(retry: &Retryable) -> SolutionSubmission {
    SolutionSubmission {
        epoch: retry.epoch,
        identity: retry.identity.clone(),
        parent_tick: retry.parent_tick,
        parent_index: retry.parent_index,
        anchor_tick: retry.anchor_tick,
        claimed_score: retry.claimed_score,
        nonce: retry.nonce.clone(),
    }
}

async fn trip(state: &SubmitterState, pool: &PgPool, reason: &str) -> Result<(), sqlx::Error> {
    db::open_breaker(pool, reason).await?;
    state.count_breaker_trip();
    Ok(())
}

async fn finish(pool: &PgPool, outcome: &mut RunOutcome) -> Result<(), sqlx::Error> {
    let state = db::load_state(pool).await?;
    outcome.breaker_open = state.open;
    outcome.breaker_reason = state.reason;
    outcome.counts = db::counts(pool).await?;
    Ok(())
}

struct FailureBudget {
    threshold: u32,
    transient: u32,
    conflicts: u32,
}

impl FailureBudget {
    fn new(threshold: u32) -> Self {
        Self {
            threshold: threshold.max(1),
            transient: 0,
            conflicts: 0,
        }
    }

    fn transient(&mut self) -> bool {
        self.transient += 1;
        self.transient >= self.threshold
    }

    fn conflict(&mut self) -> bool {
        self.conflicts += 1;
        self.conflicts >= self.threshold
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use glyph_pool_provider::SolutionOnchain;

    fn verdict(status: &str, verdict: &str) -> AntVerdictBody {
        AntVerdictBody {
            mode: "live".into(),
            dedup_id: "ant-1".into(),
            status: status.into(),
            verdict: verdict.into(),
            verdict_code: 0,
            epoch: 242,
            received_tick: 1,
            hosted: true,
        }
    }

    #[test]
    fn rejected_retractions_open_or_terminalize() {
        let (applied, breaker) = map_verdict(&verdict("rejected", "publish_failed"));
        assert_eq!(applied.status, "retracted");
        assert_eq!(breaker, Some("deposit_loss"));

        let (applied, breaker) = map_verdict(&verdict("rejected", "parent_gone"));
        assert_eq!(applied.status, "rejected");
        assert_eq!(breaker, Some("retraction"));

        let (applied, breaker) = map_verdict(&verdict("rejected", "publish_rejected"));
        assert_eq!(applied.status, "rejected");
        assert_eq!(breaker, Some("retraction"));

        let (applied, breaker) = map_verdict(&verdict("rejected", "duplicate"));
        assert_eq!(applied.status, "submitted");
        assert_eq!(breaker, None);

        let (applied, breaker) = map_verdict(&verdict("expired", "expired"));
        assert_eq!(applied.status, "expired");
        assert_eq!(breaker, None);
    }

    #[test]
    fn solution_requires_onchain_before_accepting() {
        let mut solution = Solution {
            dedup_id: "ant-1".into(),
            epoch: 242,
            identity: "A".repeat(60),
            source: "ant-bus".into(),
            seed: "0".repeat(64),
            nonce: "1".repeat(64),
            status: "scored".into(),
            staged_at: "now".into(),
            onchain: None,
            computed_score: None,
            computed_shift: None,
            reject_reason: None,
            scored_at: None,
            scored_by: None,
            posted_by: None,
        };
        let (applied, _) = map_solution(&solution);
        assert_eq!(applied.status, "submitted");
        solution.onchain = Some(SolutionOnchain {
            tick: 1,
            index: 2,
            depth: 3,
        });
        let (applied, _) = map_solution(&solution);
        assert_eq!(applied.status, "accepted");
        assert!(applied.onchain.is_some());
    }

    #[test]
    fn verifier_signal_must_be_present_and_agree() {
        assert_eq!(verifier_problem(None), Some("verifier_signal_absent"));
        assert_eq!(
            verifier_problem(Some(&json!({}))),
            Some("verifier_signal_absent")
        );
        assert_eq!(
            verifier_problem(Some(&json!({"status": "accepted", "admissible": true}))),
            None
        );
        assert_eq!(
            verifier_problem(Some(&json!({"status": "accepted", "disagreement": true}))),
            Some("verifier_disagreement")
        );
        assert_eq!(
            verifier_problem(Some(&json!({"status": "rejected"}))),
            Some("verifier_disagreement")
        );
    }

    #[test]
    fn parent_ref_normalizes_the_root() {
        assert_eq!(parent_ref(None, None), Some((0, 0xFFFF_FFFF)));
        assert_eq!(parent_ref(Some(0), Some(0)), Some((0, 0xFFFF_FFFF)));
        assert_eq!(parent_ref(Some(10), Some(2)), Some((10, 2)));
        assert_eq!(parent_ref(Some(10), None), None);
        assert_eq!(parent_ref(Some(-1), Some(2)), None);
    }

    #[test]
    fn failure_budget_opens_at_threshold() {
        let mut budget = FailureBudget::new(2);
        assert!(!budget.transient());
        assert!(budget.transient());
        let mut budget = FailureBudget::new(2);
        assert!(!budget.conflict());
        assert!(budget.conflict());
    }

    #[test]
    fn zero_error_is_a_legal_claimed_score() {
        assert!(score_is_submittable(0));
        assert!(score_is_submittable(4067));
        assert!(!score_is_submittable(-1));
    }

    #[test]
    fn freshness_matches_the_provider_window() {
        assert!(is_fresh(100, 100, 15_000));
        assert!(is_fresh(100, 15_100, 15_000));
        assert!(!is_fresh(100, 15_101, 15_000));
        // The indexed context may lag the anchor; skipping is the safe side.
        assert!(!is_fresh(101, 100, 15_000));
        assert!(!is_fresh(100, 100, 0));
        assert!(!is_fresh(0, 100, 15_000));
    }

    #[test]
    fn write_statuses_follow_the_provider_contract() {
        let mut failures = FailureBudget::new(3);
        // 422 is schema/anchor validation: refused before durable publish.
        assert_eq!(
            classify_write_error(
                &WriteError::Status {
                    status: 422,
                    detail: "body.anchorTick: outside the freshness window".into(),
                },
                &mut failures,
            ),
            ("rejected", None)
        );
        // 429/5xx are transient; the identical body is re-POSTed.
        assert_eq!(
            classify_write_error(
                &WriteError::Status {
                    status: 429,
                    detail: String::new(),
                },
                &mut failures,
            ),
            ("retryable", None)
        );
        assert_eq!(
            classify_write_error(
                &WriteError::Status {
                    status: 503,
                    detail: String::new(),
                },
                &mut failures,
            ),
            ("retryable", None)
        );
        assert_eq!(
            classify_write_error(&WriteError::Unauthorized, &mut failures),
            ("retryable", Some("auth_failed"))
        );
    }
}
