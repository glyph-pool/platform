//! Claim handlers and the worker loop.
//!
//! The loop owns the delivery decision for submit work: it calls
//! [`Store::begin_delivery`] before invoking a handler and only permits a POST
//! when that call returns [`DeliveryStart::Started`]. Every other answer goes
//! to `reconcile`, so a crashed attempt cannot be duplicated by a fresh claim.

use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use serde_json::json;

use crate::model::{Claim, DeliveryStart, Queue};
use crate::{QueueError, Store};

/// Result of handling a claimed job.
#[derive(Debug, Clone)]
pub enum HandleOutcome {
    Done { receipt_key: Option<String> },
    Retry { error: String, retryable: bool },
    Defer { error: String, delay: Duration },
}

/// Result of reconciling an unresolved delivery. `Defer` leaves the lease in
/// place; the next claim (after expiry) reconciles again instead of POSTing.
#[derive(Debug, Clone)]
pub enum ReconcileOutcome {
    Posted { receipt_key: Option<String> },
    NotPosted,
    Defer { delay: Duration },
}

/// Adapter implemented by the verify, submit and receipt workers.
///
/// `handle` must only perform the upstream action when the loop already
/// answered `Started` (submit) or for non-submit queues. `reconcile` must never
/// POST; it looks up the existing upstream record.
pub trait Handler: Send + Sync {
    fn handle(&self, claim: &Claim) -> impl Future<Output = HandleOutcome> + Send;

    fn reconcile(&self, claim: &Claim) -> impl Future<Output = ReconcileOutcome> + Send;
}

/// Worker loop settings.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub queue: Queue,
    pub owner: String,
    pub batch: i64,
    pub lease: Duration,
    pub heartbeat: Duration,
    pub aging: Duration,
    pub idle: Duration,
}

impl WorkerConfig {
    fn validate(&self) -> Result<(), QueueError> {
        if self.owner.trim().is_empty() {
            return Err(QueueError::InvalidRequest("empty_owner"));
        }
        if !(1..=256).contains(&self.batch) {
            return Err(QueueError::InvalidRequest("invalid_limit"));
        }
        if self.heartbeat.is_zero() || self.heartbeat >= self.lease {
            return Err(QueueError::InvalidRequest(
                "heartbeat_must_be_shorter_than_lease",
            ));
        }
        Ok(())
    }
}

/// Counters for one `run_once` pass.
#[derive(Debug, Clone, Default)]
pub struct RunReport {
    pub claimed: usize,
    pub acked: usize,
    pub failed: usize,
    pub deferred: usize,
    pub reconciled: usize,
    pub stale: u64,
}

/// Claim and process one batch. A database error ends the pass; a stale lease
/// or a handler-level failure is counted and the next job continues.
pub async fn run_once<H: Handler>(
    store: &Store,
    handler: &H,
    config: &WorkerConfig,
) -> Result<RunReport, QueueError> {
    config.validate()?;
    let claims = store
        .claim(
            config.queue,
            &config.owner,
            config.lease,
            config.batch,
            config.aging,
        )
        .await?;
    let mut report = RunReport {
        claimed: claims.len(),
        ..RunReport::default()
    };
    for claim in &claims {
        process_claim(store, handler, config, claim, &mut report).await?;
    }
    Ok(report)
}

/// Run until `stop` is set. Sleeps `idle` after an empty pass.
pub async fn run_forever<H: Handler>(
    store: &Store,
    handler: &H,
    config: &WorkerConfig,
    stop: Arc<AtomicBool>,
) -> Result<(), QueueError> {
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let report = run_once(store, handler, config).await?;
        if report.claimed == 0 {
            tokio::time::sleep(config.idle).await;
        } else {
            tokio::task::yield_now().await;
        }
    }
}

async fn process_claim<H: Handler>(
    store: &Store,
    handler: &H,
    config: &WorkerConfig,
    claim: &Claim,
    report: &mut RunReport,
) -> Result<(), QueueError> {
    if claim.queue != Queue::Submit {
        let (outcome, stale) =
            await_with_heartbeat(handler.handle(claim), store, claim, config.heartbeat).await?;
        report.stale += stale;
        return finish_handle(store, claim, outcome, report).await;
    }

    match store
        .begin_delivery(claim.job_id, claim.token, None)
        .await?
    {
        DeliveryStart::Started => {
            let (outcome, stale) =
                await_with_heartbeat(handler.handle(claim), store, claim, config.heartbeat).await?;
            report.stale += stale;
            match outcome {
                HandleOutcome::Done { receipt_key } => {
                    store
                        .resolve_delivery(claim.job_id, claim.token, true, None)
                        .await?;
                    apply_ack(store, claim, receipt_key, report).await
                }
                HandleOutcome::Retry { error, retryable } => {
                    store
                        .resolve_delivery(
                            claim.job_id,
                            claim.token,
                            false,
                            Some(json!({ "error": error })),
                        )
                        .await?;
                    apply_fail(store, claim, &error, retryable, report).await
                }
                HandleOutcome::Defer { .. } => {
                    // The POST may have landed. Leave the delivery unresolved
                    // and let the lease expire; the next claim reconciles.
                    report.deferred += 1;
                    Ok(())
                }
            }
        }
        DeliveryStart::InFlight | DeliveryStart::Reconcile | DeliveryStart::Posted => {
            let (outcome, stale) =
                await_with_heartbeat(handler.reconcile(claim), store, claim, config.heartbeat)
                    .await?;
            report.stale += stale;
            report.reconciled += 1;
            match outcome {
                ReconcileOutcome::Posted { receipt_key } => {
                    store
                        .resolve_delivery(claim.job_id, claim.token, true, None)
                        .await?;
                    apply_ack(store, claim, receipt_key, report).await
                }
                ReconcileOutcome::NotPosted => {
                    store
                        .resolve_delivery(
                            claim.job_id,
                            claim.token,
                            false,
                            Some(json!({ "error": "reconcile_not_posted" })),
                        )
                        .await?;
                    apply_fail(store, claim, "reconcile_not_posted", true, report).await
                }
                ReconcileOutcome::Defer { .. } => {
                    report.deferred += 1;
                    Ok(())
                }
            }
        }
    }
}

async fn finish_handle(
    store: &Store,
    claim: &Claim,
    outcome: HandleOutcome,
    report: &mut RunReport,
) -> Result<(), QueueError> {
    match outcome {
        HandleOutcome::Done { receipt_key } => apply_ack(store, claim, receipt_key, report).await,
        HandleOutcome::Retry { error, retryable } => {
            apply_fail(store, claim, &error, retryable, report).await
        }
        HandleOutcome::Defer { error, delay } => {
            apply_defer(store, claim, &error, delay, report).await
        }
    }
}

async fn apply_ack(
    store: &Store,
    claim: &Claim,
    receipt_key: Option<String>,
    report: &mut RunReport,
) -> Result<(), QueueError> {
    match store.ack(claim.job_id, claim.token, receipt_key).await {
        Ok(()) => {
            report.acked += 1;
            Ok(())
        }
        Err(QueueError::StaleLease) => {
            report.stale += 1;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

async fn apply_fail(
    store: &Store,
    claim: &Claim,
    error: &str,
    retryable: bool,
    report: &mut RunReport,
) -> Result<(), QueueError> {
    match store
        .fail(claim.job_id, claim.token, error, retryable)
        .await
    {
        Ok(_) => {
            report.failed += 1;
            Ok(())
        }
        Err(QueueError::StaleLease) => {
            report.stale += 1;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

async fn apply_defer(
    store: &Store,
    claim: &Claim,
    error: &str,
    delay: Duration,
    report: &mut RunReport,
) -> Result<(), QueueError> {
    match store.defer(claim.job_id, claim.token, error, delay).await {
        Ok(_) => {
            report.deferred += 1;
            Ok(())
        }
        Err(QueueError::StaleLease) => {
            report.stale += 1;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

async fn await_with_heartbeat<T>(
    future: impl Future<Output = T>,
    store: &Store,
    claim: &Claim,
    interval: Duration,
) -> Result<(T, u64), QueueError> {
    tokio::pin!(future);
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut stale = 0u64;
    loop {
        tokio::select! {
            output = &mut future => return Ok((output, stale)),
            _ = ticker.tick() => {
                match store.heartbeat(claim.job_id, claim.token, interval).await {
                    Ok(()) => {}
                    Err(QueueError::StaleLease) => stale += 1,
                    Err(error) => return Err(error),
                }
            }
        }
    }
}
