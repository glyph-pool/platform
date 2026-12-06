//! Coordinator configuration.

use std::{env, time::Duration};

/// Default poll period.
pub const DEFAULT_INTERVAL_SECS: u64 = 30;
/// Default window after which the coordinator stops trusting a snapshot.
pub const DEFAULT_STALENESS_SECS: u64 = 180;
/// Default per-request timeout for the read-only source polls.
pub const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 5;
/// Default age after which an `active` worker is reported as stale.
pub const DEFAULT_WORKER_STALE_SECS: u64 = 120;
/// Default lookback for the zero-submit alert.
pub const DEFAULT_ZERO_SUBMIT_SECS: u64 = 600;

/// Read-only coordinator inputs and timing.
#[derive(Debug, Clone)]
pub struct CoordinatorConfig {
    pub database_url: String,
    /// Pool summary from the gateway. Required for a trustworthy snapshot.
    pub gateway_url: Option<String>,
    /// Provider index status. Required for a trustworthy snapshot.
    pub indexer_url: Option<String>,
    /// Scheduler status (operational, not a freshness source).
    pub scheduler_url: Option<String>,
    /// Submitter status and breaker state (operational).
    pub submitter_url: Option<String>,
    pub interval: Duration,
    pub stale_after: Duration,
    pub http_timeout: Duration,
    pub worker_stale_after: Duration,
    /// No provider submission attempt inside this window is a bottleneck.
    pub zero_submit_window: Duration,
}

impl CoordinatorConfig {
    /// Configuration with no HTTP sources configured. Callers add URLs; an
    /// unconfigured source makes the coordinator unready (fail closed).
    pub fn new(database_url: impl Into<String>) -> Self {
        Self {
            database_url: database_url.into(),
            gateway_url: None,
            indexer_url: None,
            scheduler_url: None,
            submitter_url: None,
            interval: Duration::from_secs(DEFAULT_INTERVAL_SECS),
            stale_after: Duration::from_secs(DEFAULT_STALENESS_SECS),
            http_timeout: Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS),
            worker_stale_after: Duration::from_secs(DEFAULT_WORKER_STALE_SECS),
            zero_submit_window: Duration::from_secs(DEFAULT_ZERO_SUBMIT_SECS),
        }
    }

    /// Read `DATABASE_URL`, the four service URLs and the timing knobs.
    ///
    /// Missing service URLs are not fatal: the coordinator starts unready and
    /// reports the source as `not_configured` instead of guessing an endpoint.
    pub fn from_env() -> anyhow::Result<Self> {
        let database_url = env::var("DATABASE_URL")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow::anyhow!("DATABASE_URL is required for the coordinator"))?;
        let mut config = Self::new(database_url);
        config.gateway_url = env_url("GATEWAY_URL");
        config.indexer_url = env_url("INDEXER_URL");
        config.scheduler_url = env_url("SCHEDULER_URL");
        config.submitter_url = env_url("SUBMITTER_URL");
        config.interval = Duration::from_secs(
            env_u64("COORDINATOR_INTERVAL_SECS")?
                .unwrap_or(DEFAULT_INTERVAL_SECS)
                .max(1),
        );
        config.stale_after = Duration::from_secs(
            env_u64("COORDINATOR_STALENESS_SECS")?
                .unwrap_or(DEFAULT_STALENESS_SECS)
                .max(1),
        );
        config.http_timeout = Duration::from_secs(
            env_u64("COORDINATOR_HTTP_TIMEOUT_SECS")?
                .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS)
                .max(1),
        );
        config.worker_stale_after = Duration::from_secs(
            env_u64("COORDINATOR_WORKER_STALE_SECS")?
                .unwrap_or(DEFAULT_WORKER_STALE_SECS)
                .max(1),
        );
        config.zero_submit_window = Duration::from_secs(
            env_u64("COORDINATOR_ZERO_SUBMIT_SECS")?
                .unwrap_or(DEFAULT_ZERO_SUBMIT_SECS)
                .max(1),
        );
        Ok(config)
    }
}

fn env_url(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().trim_end_matches('/').to_owned())
        .filter(|value| !value.is_empty())
}

fn env_u64(name: &str) -> anyhow::Result<Option<u64>> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| anyhow::anyhow!("invalid {name} value {value:?}")),
        _ => Ok(None),
    }
}
