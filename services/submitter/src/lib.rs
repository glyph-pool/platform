//! Submitter service: the only process that holds the provider write client.
//!
//! It drains in-flight receipts, submits accepted/admissible candidates that
//! have no durable attempt yet, and gates new work behind a persistent circuit
//! breaker and an optional identity canary. It never claims, releases or signs.

pub mod config;
mod db;
mod runner;

pub use config::{CanaryPolicy, ConfigError, SubmitterConfig, SubmitterMode};
pub use runner::{run, RunError, RunOutcome};

use std::sync::Arc;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use chrono::{DateTime, Utc};
use glyph_pool_common::{Counter, Metrics};
use glyph_pool_provider::ProviderClient;
use glyph_pool_provider_write::ProviderWriter;
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::Mutex;
use tracing::warn;

#[derive(Clone)]
pub struct SubmitterState {
    inner: Arc<Inner>,
}

struct Inner {
    config: SubmitterConfig,
    database: Option<PgPool>,
    writer: Option<ProviderWriter>,
    reader: Option<ProviderClient>,
    run_lock: Mutex<()>,
    submitted: Counter,
    polled: Counter,
    breaker_trips: Counter,
}

impl SubmitterState {
    pub fn new(config: SubmitterConfig, metrics: Metrics) -> Self {
        let submitted = metrics.counter("submitter_submitted");
        let polled = metrics.counter("submitter_polled");
        let breaker_trips = metrics.counter("submitter_breaker_trips");
        Self {
            inner: Arc::new(Inner {
                config,
                database: None,
                writer: None,
                reader: None,
                run_lock: Mutex::new(()),
                submitted,
                polled,
                breaker_trips,
            }),
        }
    }

    pub fn with_database(mut self, pool: PgPool) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("submitter state must be unique while building")
            .database = Some(pool);
        self
    }

    pub fn with_providers(mut self, writer: ProviderWriter, reader: ProviderClient) -> Self {
        let inner =
            Arc::get_mut(&mut self.inner).expect("submitter state must be unique while building");
        inner.writer = Some(writer);
        inner.reader = Some(reader);
        self
    }

    pub fn config(&self) -> &SubmitterConfig {
        &self.inner.config
    }

    pub fn background_ready(&self) -> bool {
        self.inner.config.mode.is_enabled()
            && self.inner.database.is_some()
            && self.inner.writer.is_some()
            && self.inner.reader.is_some()
    }

    pub(crate) fn pool(&self) -> Option<&PgPool> {
        self.inner.database.as_ref()
    }

    pub(crate) fn writer(&self) -> Option<&ProviderWriter> {
        self.inner.writer.as_ref()
    }

    pub(crate) fn reader(&self) -> Option<&ProviderClient> {
        self.inner.reader.as_ref()
    }

    pub(crate) async fn lock_run(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.inner.run_lock.lock().await
    }

    pub(crate) fn count_submitted(&self, n: u64) {
        self.inner.submitted.add(n);
    }

    pub(crate) fn count_polled(&self, n: u64) {
        self.inner.polled.add(n);
    }

    pub(crate) fn count_breaker_trip(&self) {
        self.inner.breaker_trips.inc();
    }

    /// Persist the configured mode. The breaker's open state is never touched.
    pub async fn initialize(&self) -> Result<(), sqlx::Error> {
        if let Some(pool) = self.pool() {
            db::initialize(pool, self.config().mode).await?;
        }
        Ok(())
    }
}

/// Run the submitter on a fixed cadence when enabled. The run lock makes a
/// background pass and an operator-triggered pass mutually exclusive.
pub fn spawn_background(state: SubmitterState) {
    if !state.background_ready() {
        return;
    }
    let seconds = std::env::var("SUBMITTER_INTERVAL_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .unwrap_or(30);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match run(&state).await {
                Ok(outcome) => tracing::debug!(
                    submitted = outcome.submitted,
                    retried = outcome.retried,
                    polled = outcome.polled,
                    breaker_open = outcome.breaker_open,
                    "submitter pass"
                ),
                Err(error) => tracing::warn!(%error, "submitter pass failed"),
            }
        }
    });
}

pub fn router(state: SubmitterState) -> Router {
    Router::new()
        .route("/v1/submitter/status", get(status))
        .route("/v1/submitter/run", post(run_handler))
        .route("/v1/submitter/reset", post(reset))
        .with_state(state)
}

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub status: &'static str,
    pub mode: &'static str,
    pub open: bool,
    pub reason: Option<String>,
    pub opened_at: Option<DateTime<Utc>>,
    pub database: bool,
    pub canary_identities: usize,
    pub canary_max: usize,
    pub submissions: db::SubmissionCounts,
}

async fn status(State(state): State<SubmitterState>) -> Response {
    let mode = state.config().mode.as_str();
    let Some(pool) = state.pool() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "unavailable",
                "mode": mode,
                "open": false,
                "reason": "database_not_configured",
                "database": false,
            })),
        )
            .into_response();
    };

    let state_row = match db::load_state(pool).await {
        Ok(row) => row,
        Err(error) => {
            warn!(%error, "submitter state unavailable");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "status": "unavailable",
                    "mode": mode,
                    "open": false,
                    "reason": "database_unavailable",
                    "database": true,
                })),
            )
                .into_response();
        }
    };
    let submissions = match db::counts(pool).await {
        Ok(counts) => counts,
        Err(error) => {
            warn!(%error, "submission counters unavailable");
            db::SubmissionCounts::default()
        }
    };

    Json(StatusResponse {
        status: "ok",
        mode,
        open: state_row.open,
        reason: state_row.reason,
        opened_at: state_row.opened_at,
        database: true,
        canary_identities: state.config().canary.identities().len(),
        canary_max: state.config().canary.max_per_run(),
        submissions,
    })
    .into_response()
}

async fn run_handler(State(state): State<SubmitterState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    if !state.config().mode.is_enabled() {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "submitter_disabled", "mode": "disabled"})),
        )
            .into_response();
    }
    if state.pool().is_none() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_not_configured");
    }
    if state.writer().is_none() || state.reader().is_none() {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider_not_configured");
    }

    match run(&state).await {
        Ok(outcome) => {
            let breaker = outcome.breaker_open;
            let status = if breaker {
                StatusCode::CONFLICT
            } else {
                StatusCode::OK
            };
            (
                status,
                Json(json!({
                    "status": if breaker { "breaker_open" } else { "ok" },
                    "mode": state.config().mode.as_str(),
                    "submitted": outcome.submitted,
                    "retried": outcome.retried,
                    "polled": outcome.polled,
                    "skipped": outcome.skipped,
                    "breaker_open": outcome.breaker_open,
                    "breaker_reason": outcome.breaker_reason,
                    "submissions": outcome.counts,
                })),
            )
                .into_response()
        }
        Err(RunError::Disabled) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "submitter_disabled"})),
        )
            .into_response(),
        Err(RunError::DatabaseNotConfigured | RunError::ProviderNotConfigured) => {
            api_error(StatusCode::SERVICE_UNAVAILABLE, "not_configured")
        }
        Err(RunError::Database(error)) => {
            warn!(%error, "submitter run failed");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "database_error")
        }
        Err(RunError::Task(error)) => {
            warn!(%error, "submitter task failed");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "submitter_task_failed")
        }
    }
}

async fn reset(State(state): State<SubmitterState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers) {
        return response;
    }
    let Some(pool) = state.pool() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "database_not_configured");
    };
    match db::reset_breaker(pool).await {
        Ok(()) => Json(json!({"status": "reset", "open": false})).into_response(),
        Err(error) => {
            warn!(%error, "submitter breaker reset failed");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "database_error")
        }
    }
}

fn authorize(state: &SubmitterState, headers: &HeaderMap) -> Result<(), Response> {
    let Some(expected) = state.config().token.as_ref() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "submitter_token_not_configured",
        ));
    };
    let Some(provided) = bearer_token(headers) else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "missing_bearer_token"));
    };
    if expected.matches(provided.as_bytes()) {
        Ok(())
    } else {
        Err(api_error(StatusCode::UNAUTHORIZED, "invalid_bearer_token"))
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get("authorization")?.to_str().ok()?;
    let mut parts = value.split_whitespace();
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    parts.next()
}

fn api_error(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}
