//! Pool coordinator: a read-only aggregator for control-plane health.
//!
//! The coordinator polls the gateway, indexer, scheduler and submitter plus a
//! small read-only Postgres inventory. It exposes `/v1/coordinator/status`
//! and Prometheus metrics, and it starts unready until it has a trustworthy
//! snapshot. Stale provider or database state fails closed: `/readyz` and the
//! status endpoint return `503` rather than presenting old numbers as live.
//!
//! It holds no provider token, seed or key, and it never submits a solution,
//! grants a lease, or writes to Postgres. There is deliberately no mutation
//! path: every existing control API either allocates work, submits, or settles
//! money, so autonomous action is not safe or reversible. The coordinator
//! emits recommendations for the runbook instead.

mod config;
mod inventory;
mod sources;

pub use config::CoordinatorConfig;
pub use inventory::{DbSnapshot, Inventory, PgInventory};
pub use sources::{Fetched, SourceReport};

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    time::Instant,
};

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Json, Response},
    routing::get,
    Router,
};
use chrono::{DateTime, Utc};
use glyph_pool_common::{Counter, Gauge, Metrics};
use serde::Serialize;
use serde_json::json;
use tokio::time::MissedTickBehavior;

use sources::{
    fetch, GatewaySummary, IndexerStatus, SchedulerStatus, SubmissionCounts, SubmitterStatus,
};

/// Pool snapshot as reported by the gateway.
#[derive(Debug, Clone, Serialize)]
pub struct PoolView {
    pub mode: String,
    pub epoch: u64,
    pub tick: u64,
    pub stale: bool,
    pub age_secs: Option<i64>,
    pub counters_source: String,
    pub workers_online: u64,
    pub leases_active: u64,
    pub candidates_verified: u64,
    pub seats: SeatsView,
}

#[derive(Debug, Clone, Serialize)]
pub struct SeatsView {
    pub target: u64,
    pub active: Option<u64>,
    pub known: bool,
}

/// Provider index freshness and inventory.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderView {
    pub reachable: bool,
    pub ready: bool,
    pub stale: bool,
    pub epoch: i64,
    pub tick: i64,
    pub last_success_at: Option<String>,
    pub age_secs: Option<i64>,
    pub assignments: i64,
    pub live: i64,
    pub should_mine_for: i64,
    pub qualified: i64,
    pub seats_known: bool,
    pub last_error: Option<String>,
}

/// Scheduler reachability and drain state.
#[derive(Debug, Clone, Serialize)]
pub struct SchedulerView {
    pub reachable: bool,
    pub draining: bool,
}

/// Database freshness behind the indexed mirror.
#[derive(Debug, Clone, Serialize)]
pub struct DatabaseView {
    pub reachable: bool,
    pub epoch: Option<i64>,
    pub tick: Option<i64>,
    pub last_success_at: Option<String>,
    pub age_secs: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkersView {
    pub active: Option<i64>,
    pub stale: Option<i64>,
    pub disabled: Option<i64>,
    pub gateway_online: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LeasesView {
    pub active: Option<i64>,
    pub oldest_age_secs: Option<i64>,
    pub expired_open: Option<i64>,
}

/// Submitter health and cumulative provider-submission accounting.
#[derive(Debug, Clone, Serialize)]
pub struct SubmissionsView {
    pub source_ok: bool,
    pub breaker_open: Option<bool>,
    pub mode: Option<String>,
    pub breaker_reason: Option<String>,
    pub total: Option<i64>,
    pub pending: Option<i64>,
    pub accepted: Option<i64>,
    pub rejected: Option<i64>,
    pub expired: Option<i64>,
    pub retracted: Option<i64>,
    pub retryable: Option<i64>,
    pub accepted_per_minute: Option<f64>,
    pub rejected_per_minute: Option<f64>,
    pub reject_ratio: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Recommendation {
    pub severity: &'static str,
    pub code: &'static str,
    pub message: String,
}

/// The coordinator's action surface is intentionally empty.
#[derive(Debug, Clone, Serialize)]
pub struct ActionsView {
    pub mode: &'static str,
    pub allowed: Vec<String>,
    pub applied: Vec<String>,
    pub reason: &'static str,
}

/// One fully assessed observation, served by `/v1/coordinator/status`.
#[derive(Debug, Clone, Serialize)]
pub struct CoordinatorStatus {
    pub status: &'static str,
    pub service: &'static str,
    pub ready: bool,
    pub observed_at: DateTime<Utc>,
    pub poll_seq: u64,
    pub pool: PoolView,
    pub provider: ProviderView,
    pub scheduler: SchedulerView,
    pub database: DatabaseView,
    pub free_identities: Option<i64>,
    pub workers: WorkersView,
    pub leases: LeasesView,
    pub submissions: SubmissionsView,
    pub sources: Vec<SourceReport>,
    pub recommendations: Vec<Recommendation>,
    pub actions: ActionsView,
}

#[derive(Debug, Clone)]
struct RateBaseline {
    observed_at: DateTime<Utc>,
    accepted: i64,
    rejected: i64,
}

struct Observations {
    observed_at: DateTime<Utc>,
    poll_seq: u64,
    stale_after_secs: i64,
    gateway: Fetched<GatewaySummary>,
    indexer: Fetched<IndexerStatus>,
    scheduler: Fetched<SchedulerStatus>,
    submitter: Fetched<SubmitterStatus>,
    inventory: Result<DbSnapshot, String>,
    inventory_latency_ms: u64,
    rate_baseline: Option<RateBaseline>,
}

struct Assessment {
    status: CoordinatorStatus,
    baseline: Option<RateBaseline>,
}

/// Shared coordinator handle. Cheap to clone into the poll loop and router.
#[derive(Clone)]
pub struct Coordinator {
    inner: Arc<Inner>,
}

struct Inner {
    config: CoordinatorConfig,
    inventory: Arc<dyn Inventory>,
    http: reqwest::Client,
    metrics: Metrics,
    handles: Handles,
    snapshot: RwLock<Option<CoordinatorStatus>>,
    baseline: Mutex<Option<RateBaseline>>,
    poll_seq: AtomicU64,
}

impl Coordinator {
    pub fn new(config: CoordinatorConfig, inventory: Arc<dyn Inventory>, metrics: Metrics) -> Self {
        let http = reqwest::Client::builder()
            .timeout(config.http_timeout)
            .build()
            .expect("build coordinator HTTP client");
        let handles = Handles::new(&metrics);
        Self {
            inner: Arc::new(Inner {
                config,
                inventory,
                http,
                metrics,
                handles,
                snapshot: RwLock::new(None),
                baseline: Mutex::new(None),
                poll_seq: AtomicU64::new(0),
            }),
        }
    }

    pub fn config(&self) -> &CoordinatorConfig {
        &self.inner.config
    }

    /// True only when the last assessment had fresh DB, provider and gateway
    /// state. Before the first poll this is false.
    pub fn is_ready(&self) -> bool {
        self.inner.metrics.is_ready()
    }

    /// Latest assessment, if a poll has completed.
    pub fn status(&self) -> Option<CoordinatorStatus> {
        self.inner
            .snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Poll once and publish the result. Never panics on source failure.
    pub async fn poll_once(&self) -> CoordinatorStatus {
        let observed_at = Utc::now();
        let poll_seq = self.inner.poll_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let config = &self.inner.config;
        let (gateway, indexer, scheduler, submitter, inventory) = tokio::join!(
            fetch::<GatewaySummary>(
                &self.inner.http,
                "gateway",
                config.gateway_url.as_deref(),
                "/v1/pool/summary",
            ),
            fetch::<IndexerStatus>(
                &self.inner.http,
                "indexer",
                config.indexer_url.as_deref(),
                "/v1/indexer/status",
            ),
            fetch::<SchedulerStatus>(
                &self.inner.http,
                "scheduler",
                config.scheduler_url.as_deref(),
                "/v1/scheduler/status",
            ),
            fetch::<SubmitterStatus>(
                &self.inner.http,
                "submitter",
                config.submitter_url.as_deref(),
                "/v1/submitter/status",
            ),
            async {
                let started = Instant::now();
                let result = self.inner.inventory.load(config.worker_stale_after).await;
                let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                (result, latency_ms)
            }
        );
        let (inventory, inventory_latency_ms) = inventory;
        let rate_baseline = self
            .inner
            .baseline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let assessment = assess(Observations {
            observed_at,
            poll_seq,
            stale_after_secs: i64::try_from(config.stale_after.as_secs()).unwrap_or(i64::MAX),
            gateway,
            indexer,
            scheduler,
            submitter,
            inventory,
            inventory_latency_ms,
            rate_baseline,
        });

        *self
            .inner
            .baseline
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = assessment.baseline.clone();
        self.inner.handles.publish(&assessment.status);
        self.inner.metrics.set_ready(assessment.status.ready);
        *self
            .inner
            .snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(assessment.status.clone());
        assessment.status
    }

    /// Poll forever at the configured interval. The first tick is immediate.
    pub async fn run(self) {
        let mut ticker = tokio::time::interval(self.inner.config.interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut last_phase: Option<&'static str> = None;
        loop {
            ticker.tick().await;
            let status = self.poll_once().await;
            if last_phase != Some(status.status) {
                tracing::info!(
                    phase = status.status,
                    ready = status.ready,
                    "coordinator snapshot assessed"
                );
                last_phase = Some(status.status);
            }
        }
    }
}

/// Build the coordinator router. Standard health routes are added by
/// [`glyph_pool_common::serve_with_metrics_managed`].
pub fn router(state: Coordinator) -> Router {
    Router::new()
        .route("/v1/coordinator/status", get(status_handler))
        .with_state(state)
}

async fn status_handler(State(state): State<Coordinator>) -> Response {
    match state.status() {
        Some(snapshot) => {
            let code = if snapshot.ready {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            (code, Json(snapshot)).into_response()
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "starting",
                "service": "coordinator",
                "ready": false,
            })),
        )
            .into_response(),
    }
}

fn assess(observations: Observations) -> Assessment {
    let now = observations.observed_at;
    let stale = observations.stale_after_secs.max(1);
    let db = observations.inventory.as_ref().ok();
    let gateway = observations.gateway.value.as_ref();
    let indexer = observations.indexer.value.as_ref();
    let scheduler = observations.scheduler.value.as_ref();
    let submitter = observations.submitter.value.as_ref();

    let db_age = db
        .and_then(|snapshot| snapshot.last_success_at)
        .map(|at| (now - at).num_seconds());
    let db_fresh = db_age.is_some_and(|age| age <= stale && age >= -stale);

    let indexer_age = indexer
        .and_then(|status| status.last_success_at.as_deref())
        .and_then(parse_time)
        .map(|at| (now - at).num_seconds());
    let indexer_fresh = observations.indexer.is_ok()
        && indexer.is_some_and(|status| {
            status.ready
                && !status.stale
                && indexer_age.is_some_and(|age| age <= stale && age >= -stale)
        });

    let gateway_live = observations.gateway.is_ok()
        && gateway.is_some_and(|summary| {
            summary.mode == "live"
                && !summary.stale
                && summary
                    .age_secs
                    .is_some_and(|age| age <= stale && age >= -stale)
        });

    let epochs_match = match (db, gateway, indexer) {
        (Some(db), Some(gateway), Some(indexer)) => {
            i64::try_from(gateway.epoch).ok() == Some(db.epoch) && indexer.epoch == db.epoch
        }
        _ => false,
    };
    let ready = db_fresh && indexer_fresh && gateway_live && epochs_match;

    let scheduler_ok = observations.scheduler.is_ok();
    let draining = scheduler.is_some_and(|status| status.draining);
    let submitter_ok = observations.submitter.is_ok();
    let breaker_open = submitter.map(|status| status.open);
    let counts = submitter.map(|status| &status.submissions);
    let (accepted_per_minute, rejected_per_minute, baseline) =
        rates(now, observations.rate_baseline.as_ref(), counts);
    let reject_ratio = counts.and_then(|counts| {
        let decided = counts.accepted + counts.rejected;
        (decided > 0).then(|| counts.rejected as f64 / decided as f64)
    });

    let phase = if !ready {
        if db.is_some() && observations.gateway.report.ok && observations.indexer.report.ok {
            "stale"
        } else {
            "unavailable"
        }
    } else if !scheduler_ok
        || !submitter_ok
        || draining
        || breaker_open == Some(true)
        || db.is_some_and(|snapshot| snapshot.expired_open > 0)
    {
        "degraded"
    } else {
        "ok"
    };

    let pool = match gateway {
        Some(summary) => PoolView {
            mode: summary.mode.clone(),
            epoch: summary.epoch,
            tick: summary.tick,
            stale: summary.stale,
            age_secs: summary.age_secs,
            counters_source: summary.counters_source.clone(),
            workers_online: summary.workers_online,
            leases_active: summary.leases_active,
            candidates_verified: summary.candidates_verified,
            seats: SeatsView {
                target: summary.seats.target,
                active: summary.seats.active,
                known: summary.seats.known,
            },
        },
        None => PoolView {
            mode: "unavailable".to_owned(),
            epoch: 0,
            tick: 0,
            stale: true,
            age_secs: None,
            counters_source: "unavailable".to_owned(),
            workers_online: 0,
            leases_active: 0,
            candidates_verified: 0,
            seats: SeatsView {
                target: 0,
                active: None,
                known: false,
            },
        },
    };

    let provider = match indexer {
        Some(status) => ProviderView {
            reachable: observations.indexer.report.ok,
            ready: status.ready,
            stale: status.stale,
            epoch: status.epoch,
            tick: status.tick,
            last_success_at: status.last_success_at.clone(),
            age_secs: indexer_age,
            assignments: status.assignments,
            live: status.live,
            should_mine_for: status.should_mine_for,
            qualified: status.qualified,
            seats_known: status.seats_known,
            last_error: status.last_error.clone(),
        },
        None => ProviderView {
            reachable: observations.indexer.report.ok,
            ready: false,
            stale: true,
            epoch: 0,
            tick: 0,
            last_success_at: None,
            age_secs: None,
            assignments: 0,
            live: 0,
            should_mine_for: 0,
            qualified: 0,
            seats_known: false,
            last_error: None,
        },
    };

    let scheduler_view = SchedulerView {
        reachable: observations.scheduler.report.ok,
        draining,
    };

    let database = DatabaseView {
        reachable: db.is_some(),
        epoch: db.map(|snapshot| snapshot.epoch),
        tick: db.map(|snapshot| snapshot.tick),
        last_success_at: db
            .and_then(|snapshot| snapshot.last_success_at)
            .map(|at| at.to_rfc3339()),
        age_secs: db_age,
        error: observations.inventory.as_ref().err().cloned(),
    };

    let workers = WorkersView {
        active: db.map(|snapshot| snapshot.workers_active),
        stale: db.map(|snapshot| snapshot.workers_stale),
        disabled: db.map(|snapshot| snapshot.workers_disabled),
        gateway_online: gateway.map(|summary| summary.workers_online),
    };
    let leases = LeasesView {
        active: db.map(|snapshot| snapshot.leases_active),
        oldest_age_secs: db.map(|snapshot| snapshot.oldest_lease_age_secs),
        expired_open: db.map(|snapshot| snapshot.expired_open),
    };
    let submissions = SubmissionsView {
        source_ok: submitter_ok,
        breaker_open,
        mode: submitter.map(|status| status.mode.clone()),
        breaker_reason: submitter.and_then(|status| status.reason.clone()),
        total: counts.map(|counts| counts.total),
        pending: counts.map(|counts| counts.pending),
        accepted: counts.map(|counts| counts.accepted),
        rejected: counts.map(|counts| counts.rejected),
        expired: counts.map(|counts| counts.expired),
        retracted: counts.map(|counts| counts.retracted),
        retryable: counts.map(|counts| counts.retryable),
        accepted_per_minute,
        rejected_per_minute,
        reject_ratio,
    };

    let mut recommendations = Vec::new();
    let mut recommend = |severity: &'static str, code: &'static str, message: &'static str| {
        recommendations.push(Recommendation {
            severity,
            code,
            message: message.to_owned(),
        });
    };
    if !db_fresh {
        let (severity, code, message) = if db.is_some() {
            (
                "critical",
                "database_stale",
                "the indexed snapshot is older than the coordinator freshness window",
            )
        } else {
            (
                "critical",
                "database_unavailable",
                "the read-only inventory query failed",
            )
        };
        recommend(severity, code, message);
    }
    if !indexer_fresh {
        recommend(
            "critical",
            "provider_stale",
            "the provider index is not ready, is stale, or has no successful snapshot",
        );
    }
    if !gateway_live {
        recommend(
            "critical",
            "gateway_not_live",
            "the gateway pool summary is not live and fresh",
        );
    }
    if !epochs_match && db.is_some() && gateway.is_some() && indexer.is_some() {
        recommend(
            "critical",
            "epoch_mismatch",
            "gateway, indexer and database disagree on the current epoch",
        );
    }
    if !scheduler_ok {
        recommend(
            "warning",
            "scheduler_unreachable",
            "the scheduler status endpoint did not respond",
        );
    }
    if draining {
        recommend(
            "info",
            "scheduler_draining",
            "the scheduler is draining and is not expected to grant new leases",
        );
    }
    if !submitter_ok {
        recommend(
            "warning",
            "submitter_unreachable",
            "the submitter status endpoint did not respond",
        );
    }
    if breaker_open == Some(true) {
        recommend(
            "critical",
            "submitter_breaker_open",
            "the submitter circuit breaker is open and provider submissions are paused",
        );
    }
    if db.is_some_and(|snapshot| snapshot.expired_open > 0) {
        recommend(
            "warning",
            "expired_leases_open",
            "open leases have passed their expiry tick",
        );
    }
    if db.is_some_and(|snapshot| snapshot.workers_stale > 0) {
        recommend(
            "warning",
            "workers_stale",
            "active workers have heartbeats older than the liveness window",
        );
    }
    if db.is_some_and(|snapshot| {
        snapshot.free_identities == 0 && snapshot.should_mine_for > 0 && snapshot.leases_active > 0
    }) {
        recommend(
            "warning",
            "no_free_identities",
            "every pool-eligible identity already has an in-flight lease",
        );
    }
    if reject_ratio.is_some_and(|ratio| ratio > 0.5)
        && counts.is_some_and(|counts| counts.accepted + counts.rejected >= 10)
    {
        recommend(
            "warning",
            "submission_reject_ratio_high",
            "more than half of decided provider submissions were rejected",
        );
    }

    let sources = vec![
        observations.gateway.report.clone(),
        observations.indexer.report.clone(),
        observations.scheduler.report.clone(),
        observations.submitter.report.clone(),
        SourceReport {
            name: "database",
            configured: true,
            ok: db.is_some(),
            latency_ms: observations.inventory_latency_ms,
            error: observations.inventory.as_ref().err().cloned(),
        },
    ];

    Assessment {
        status: CoordinatorStatus {
            status: phase,
            service: "coordinator",
            ready,
            observed_at: now,
            poll_seq: observations.poll_seq,
            pool,
            provider,
            scheduler: scheduler_view,
            database,
            free_identities: db.map(|snapshot| snapshot.free_identities),
            workers,
            leases,
            submissions,
            sources,
            recommendations,
            actions: ActionsView {
                mode: "observe_only",
                allowed: Vec::new(),
                applied: Vec::new(),
                reason: "existing mutation APIs allocate work, submit solutions, or settle money; none is safe and reversible for an autonomous observer",
            },
        },
        baseline,
    }
}

fn rates(
    now: DateTime<Utc>,
    previous: Option<&RateBaseline>,
    current: Option<&SubmissionCounts>,
) -> (Option<f64>, Option<f64>, Option<RateBaseline>) {
    let Some(current) = current else {
        return (None, None, None);
    };
    let next = RateBaseline {
        observed_at: now,
        accepted: current.accepted,
        rejected: current.rejected,
    };
    let Some(previous) = previous else {
        return (None, None, Some(next));
    };
    let minutes = (now - previous.observed_at).num_milliseconds() as f64 / 60_000.0;
    if minutes <= 0.0 {
        return (None, None, Some(next));
    }
    let accepted = current.accepted - previous.accepted;
    let rejected = current.rejected - previous.rejected;
    if accepted < 0 || rejected < 0 {
        // The submitter counters were reset; start a new baseline instead of
        // publishing a negative rate.
        return (None, None, Some(next));
    }
    (
        Some(accepted as f64 / minutes),
        Some(rejected as f64 / minutes),
        Some(next),
    )
}

fn parse_time(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|at| at.with_timezone(&Utc))
}

struct Handles {
    polls: Counter,
    poll_errors: Counter,
    gateway_up: Gauge,
    indexer_up: Gauge,
    scheduler_up: Gauge,
    submitter_up: Gauge,
    database_up: Gauge,
    sources_up: Gauge,
    sources_total: Gauge,
    phase: Gauge,
    epoch: Gauge,
    tick: Gauge,
    database_age_seconds: Gauge,
    indexer_age_seconds: Gauge,
    gateway_stale: Gauge,
    indexer_stale: Gauge,
    scheduler_draining: Gauge,
    free_identities: Gauge,
    workers_active: Gauge,
    workers_stale: Gauge,
    workers_disabled: Gauge,
    leases_active: Gauge,
    oldest_lease_age_seconds: Gauge,
    expired_leases_open: Gauge,
    submissions_accepted: Gauge,
    submissions_rejected: Gauge,
    submissions_pending: Gauge,
    submissions_accepted_per_minute: Gauge,
    submissions_rejected_per_minute: Gauge,
    submission_reject_ratio_x1000: Gauge,
}

impl Handles {
    fn new(metrics: &Metrics) -> Self {
        Self {
            polls: metrics.counter("coordinator_polls"),
            poll_errors: metrics.counter("coordinator_poll_errors"),
            gateway_up: metrics.gauge("coordinator_gateway_up"),
            indexer_up: metrics.gauge("coordinator_indexer_up"),
            scheduler_up: metrics.gauge("coordinator_scheduler_up"),
            submitter_up: metrics.gauge("coordinator_submitter_up"),
            database_up: metrics.gauge("coordinator_database_up"),
            sources_up: metrics.gauge("coordinator_sources_up"),
            sources_total: metrics.gauge("coordinator_sources_total"),
            phase: metrics.gauge("coordinator_phase"),
            epoch: metrics.gauge("coordinator_epoch"),
            tick: metrics.gauge("coordinator_tick"),
            database_age_seconds: metrics.gauge("coordinator_database_age_seconds"),
            indexer_age_seconds: metrics.gauge("coordinator_indexer_age_seconds"),
            gateway_stale: metrics.gauge("coordinator_gateway_stale"),
            indexer_stale: metrics.gauge("coordinator_indexer_stale"),
            scheduler_draining: metrics.gauge("coordinator_scheduler_draining"),
            free_identities: metrics.gauge("coordinator_free_identities"),
            workers_active: metrics.gauge("coordinator_workers_active"),
            workers_stale: metrics.gauge("coordinator_workers_stale"),
            workers_disabled: metrics.gauge("coordinator_workers_disabled"),
            leases_active: metrics.gauge("coordinator_leases_active"),
            oldest_lease_age_seconds: metrics.gauge("coordinator_oldest_lease_age_seconds"),
            expired_leases_open: metrics.gauge("coordinator_expired_leases_open"),
            submissions_accepted: metrics.gauge("coordinator_submissions_accepted"),
            submissions_rejected: metrics.gauge("coordinator_submissions_rejected"),
            submissions_pending: metrics.gauge("coordinator_submissions_pending"),
            submissions_accepted_per_minute: metrics
                .gauge("coordinator_submissions_accepted_per_minute"),
            submissions_rejected_per_minute: metrics
                .gauge("coordinator_submissions_rejected_per_minute"),
            submission_reject_ratio_x1000: metrics
                .gauge("coordinator_submission_reject_ratio_x1000"),
        }
    }

    fn publish(&self, status: &CoordinatorStatus) {
        self.polls.inc();
        if !status.ready {
            self.poll_errors.inc();
        }
        self.gateway_up.set(bool_gauge(
            source(&status.sources, "gateway").is_some_and(|source| source.ok),
        ));
        self.indexer_up.set(bool_gauge(
            source(&status.sources, "indexer").is_some_and(|source| source.ok),
        ));
        self.scheduler_up.set(bool_gauge(
            source(&status.sources, "scheduler").is_some_and(|source| source.ok),
        ));
        self.submitter_up.set(bool_gauge(
            source(&status.sources, "submitter").is_some_and(|source| source.ok),
        ));
        self.database_up.set(bool_gauge(
            source(&status.sources, "database").is_some_and(|source| source.ok),
        ));
        self.sources_up
            .set(status.sources.iter().filter(|source| source.ok).count() as u64);
        self.sources_total.set(
            status
                .sources
                .iter()
                .filter(|source| source.configured)
                .count() as u64,
        );
        self.phase.set(phase_code(status.status));
        let epoch = if status.provider.epoch != 0 {
            status.provider.epoch
        } else {
            status.database.epoch.unwrap_or(0)
        };
        let tick = if status.provider.tick != 0 {
            status.provider.tick
        } else {
            status.database.tick.unwrap_or(0)
        };
        self.epoch.set(epoch.max(0) as u64);
        self.tick.set(tick.max(0) as u64);
        self.database_age_seconds
            .set(age_gauge(status.database.age_secs));
        self.indexer_age_seconds
            .set(age_gauge(status.provider.age_secs));
        self.gateway_stale.set(bool_gauge(status.pool.stale));
        self.indexer_stale.set(bool_gauge(status.provider.stale));
        self.scheduler_draining
            .set(bool_gauge(status.scheduler.draining));
        self.free_identities
            .set(option_gauge(status.free_identities));
        self.workers_active.set(option_gauge(status.workers.active));
        self.workers_stale.set(option_gauge(status.workers.stale));
        self.workers_disabled
            .set(option_gauge(status.workers.disabled));
        self.leases_active.set(option_gauge(status.leases.active));
        self.oldest_lease_age_seconds
            .set(option_gauge(status.leases.oldest_age_secs));
        self.expired_leases_open
            .set(option_gauge(status.leases.expired_open));
        self.submissions_accepted
            .set(option_gauge(status.submissions.accepted));
        self.submissions_rejected
            .set(option_gauge(status.submissions.rejected));
        self.submissions_pending
            .set(option_gauge(status.submissions.pending));
        self.submissions_accepted_per_minute
            .set(f64_gauge(status.submissions.accepted_per_minute));
        self.submissions_rejected_per_minute
            .set(f64_gauge(status.submissions.rejected_per_minute));
        self.submission_reject_ratio_x1000.set(f64_gauge(
            status.submissions.reject_ratio.map(|ratio| ratio * 1000.0),
        ));
    }
}

fn source<'a>(sources: &'a [SourceReport], name: &str) -> Option<&'a SourceReport> {
    sources.iter().find(|source| source.name == name)
}

fn phase_code(phase: &str) -> u64 {
    match phase {
        "ok" => 1,
        "degraded" => 2,
        "stale" => 3,
        "unavailable" => 4,
        _ => 0,
    }
}

fn bool_gauge(value: bool) -> u64 {
    u64::from(value)
}

fn option_gauge(value: Option<i64>) -> u64 {
    value
        .and_then(|value| u64::try_from(value.max(0)).ok())
        .unwrap_or(0)
}

fn age_gauge(age: Option<i64>) -> u64 {
    age.and_then(|age| u64::try_from(age.max(0)).ok())
        .unwrap_or(0)
}

fn f64_gauge(value: Option<f64>) -> u64 {
    value
        .filter(|value| value.is_finite() && *value >= 0.0)
        .map(|value| value.round().min(u64::MAX as f64) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use glyph_pool_protocol::{Fees, PoolSummary, Seats};

    fn gateway(now: DateTime<Utc>, live: bool) -> Fetched<GatewaySummary> {
        let summary = PoolSummary {
            mode: if live { "live" } else { "demo" }.to_owned(),
            epoch: 242,
            tick: 92_900_000,
            stale: !live,
            last_success_at: Some(now.to_rfc3339()),
            age_secs: Some(5),
            counters_source: "database".to_owned(),
            workers_online: 3,
            leases_active: 4,
            candidates_verified: 7,
            seats: Seats {
                target: 180,
                active: Some(120),
                known: true,
            },
            fees: Fees {
                pool_percent: 2.0,
                provider_percent: 6.0,
            },
        };
        Fetched {
            report: SourceReport::ok("gateway", 3),
            value: Some(summary),
        }
    }

    fn indexer(now: DateTime<Utc>, age_secs: i64) -> Fetched<IndexerStatus> {
        Fetched {
            report: SourceReport::ok("indexer", 2),
            value: Some(IndexerStatus {
                epoch: 242,
                tick: 92_900_000,
                assignments: 180,
                live: 150,
                should_mine_for: 140,
                qualified: 120,
                seats_known: true,
                last_success_at: Some((now - chrono::Duration::seconds(age_secs)).to_rfc3339()),
                stale: age_secs > 180,
                ready: age_secs <= 180,
                last_error: None,
            }),
        }
    }

    fn scheduler(draining: bool) -> Fetched<SchedulerStatus> {
        Fetched {
            report: SourceReport::ok("scheduler", 1),
            value: Some(SchedulerStatus { draining }),
        }
    }

    fn submitter(open: bool) -> Fetched<SubmitterStatus> {
        Fetched {
            report: SourceReport::ok("submitter", 1),
            value: Some(SubmitterStatus {
                open,
                mode: "canary".to_owned(),
                reason: open.then(|| "verifier mismatch".to_owned()),
                submissions: SubmissionCounts {
                    total: 30,
                    pending: 1,
                    accepted: 20,
                    rejected: 9,
                    expired: 0,
                    retracted: 0,
                    retryable: 0,
                },
            }),
        }
    }

    fn inventory(now: DateTime<Utc>, age_secs: i64) -> Result<DbSnapshot, String> {
        Ok(DbSnapshot {
            epoch: 242,
            tick: 92_900_000,
            last_success_at: Some(now - chrono::Duration::seconds(age_secs)),
            assignments: 180,
            live: 150,
            should_mine_for: 140,
            qualified: 120,
            free_identities: 136,
            workers_active: 3,
            workers_stale: 0,
            workers_disabled: 0,
            leases_active: 4,
            oldest_lease_age_secs: 42,
            expired_open: 0,
        })
    }

    fn observations(now: DateTime<Utc>) -> Observations {
        Observations {
            observed_at: now,
            poll_seq: 1,
            stale_after_secs: 180,
            gateway: gateway(now, true),
            indexer: indexer(now, 5),
            scheduler: scheduler(false),
            submitter: submitter(false),
            inventory: inventory(now, 5),
            inventory_latency_ms: 2,
            rate_baseline: None,
        }
    }

    #[test]
    fn healthy_snapshot_is_ready() {
        let now = Utc::now();
        let assessment = assess(observations(now));
        assert!(assessment.status.ready);
        assert_eq!(assessment.status.status, "ok");
        assert_eq!(assessment.status.free_identities, Some(136));
        assert_eq!(assessment.status.workers.active, Some(3));
        assert_eq!(assessment.status.leases.oldest_age_secs, Some(42));
        assert!(assessment.status.recommendations.is_empty());
        assert!(assessment.status.actions.applied.is_empty());
    }

    #[test]
    fn stale_provider_fails_closed() {
        let now = Utc::now();
        let mut observations = observations(now);
        observations.indexer = indexer(now, 600);
        let assessment = assess(observations);
        assert!(!assessment.status.ready);
        assert_eq!(assessment.status.status, "stale");
        assert!(assessment
            .status
            .recommendations
            .iter()
            .any(|recommendation| recommendation.code == "provider_stale"));
    }

    #[test]
    fn stale_database_fails_closed() {
        let now = Utc::now();
        let mut observations = observations(now);
        observations.inventory = inventory(now, 600);
        let assessment = assess(observations);
        assert!(!assessment.status.ready);
        assert_eq!(assessment.status.status, "stale");
        assert!(assessment
            .status
            .recommendations
            .iter()
            .any(|recommendation| recommendation.code == "database_stale"));
    }

    #[test]
    fn database_error_fails_closed() {
        let now = Utc::now();
        let mut observations = observations(now);
        observations.inventory = Err("query_failed".to_owned());
        let assessment = assess(observations);
        assert!(!assessment.status.ready);
        assert_eq!(assessment.status.status, "unavailable");
        assert_eq!(
            assessment.status.database.error.as_deref(),
            Some("query_failed")
        );
    }

    #[test]
    fn epoch_disagreement_fails_closed() {
        let now = Utc::now();
        let mut observations = observations(now);
        if let Ok(snapshot) = observations.inventory.as_mut() {
            snapshot.epoch = 243;
        }
        let assessment = assess(observations);
        assert!(!assessment.status.ready);
        assert!(assessment
            .status
            .recommendations
            .iter()
            .any(|recommendation| recommendation.code == "epoch_mismatch"));
    }

    #[test]
    fn open_breaker_degrades_a_healthy_pool() {
        let now = Utc::now();
        let mut observations = observations(now);
        observations.submitter = submitter(true);
        let assessment = assess(observations);
        assert!(assessment.status.ready);
        assert_eq!(assessment.status.status, "degraded");
        assert_eq!(assessment.status.submissions.breaker_open, Some(true));
    }

    #[test]
    fn submission_rate_uses_the_previous_snapshot() {
        let now = Utc::now();
        let mut observations = observations(now);
        observations.rate_baseline = Some(RateBaseline {
            observed_at: now - chrono::Duration::seconds(60),
            accepted: 10,
            rejected: 4,
        });
        let assessment = assess(observations);
        assert_eq!(
            assessment.status.submissions.accepted_per_minute,
            Some(10.0)
        );
        assert_eq!(assessment.status.submissions.rejected_per_minute, Some(5.0));
        assert_eq!(assessment.status.submissions.reject_ratio, Some(9.0 / 29.0));
        let baseline = assessment.baseline.expect("baseline is retained");
        assert_eq!(baseline.accepted, 20);
        assert_eq!(baseline.rejected, 9);
    }
}
