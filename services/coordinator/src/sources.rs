//! Typed, read-only polls of the other control-plane services.

use std::time::Instant;

use glyph_pool_protocol::PoolSummary;
use serde::{Deserialize, Serialize};

/// Outcome of one source poll. Errors are stable codes: no URL, body or
/// transport detail reaches the status endpoint.
#[derive(Debug, Clone, Serialize)]
pub struct SourceReport {
    pub name: &'static str,
    pub configured: bool,
    pub ok: bool,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SourceReport {
    pub fn ok(name: &'static str, latency_ms: u64) -> Self {
        Self {
            name,
            configured: true,
            ok: true,
            latency_ms,
            error: None,
        }
    }

    pub fn failed(name: &'static str, latency_ms: u64, error: impl Into<String>) -> Self {
        Self {
            name,
            configured: true,
            ok: false,
            latency_ms,
            error: Some(error.into()),
        }
    }

    pub fn not_configured(name: &'static str) -> Self {
        Self {
            name,
            configured: false,
            ok: false,
            latency_ms: 0,
            error: Some("not_configured".to_owned()),
        }
    }
}

/// A parsed source value plus its poll report.
#[derive(Debug, Clone)]
pub struct Fetched<T> {
    pub report: SourceReport,
    pub value: Option<T>,
}

impl<T> Fetched<T> {
    pub fn is_ok(&self) -> bool {
        self.report.ok && self.value.is_some()
    }
}

/// `GET {base}{path}`, parsed as `T`.
pub async fn fetch<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    name: &'static str,
    base_url: Option<&str>,
    path: &str,
) -> Fetched<T> {
    let started = Instant::now();
    let Some(base) = base_url else {
        return Fetched {
            report: SourceReport::not_configured(name),
            value: None,
        };
    };
    let url = format!("{}{}", base.trim_end_matches('/'), path);
    let response = match client.get(&url).send().await {
        Ok(response) => response,
        Err(error) => {
            let code = if error.is_timeout() {
                "timeout"
            } else if error.is_connect() {
                "connect"
            } else {
                "request_failed"
            };
            return Fetched {
                report: SourceReport::failed(name, elapsed_ms(started), code),
                value: None,
            };
        }
    };
    let latency_ms = elapsed_ms(started);
    if !response.status().is_success() {
        return Fetched {
            report: SourceReport::failed(
                name,
                latency_ms,
                format!("http_{}", response.status().as_u16()),
            ),
            value: None,
        };
    }
    match response.json::<T>().await {
        Ok(value) => Fetched {
            report: SourceReport::ok(name, latency_ms),
            value: Some(value),
        },
        Err(_) => Fetched {
            report: SourceReport::failed(name, latency_ms, "invalid_response"),
            value: None,
        },
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Subset of `GET /v1/indexer/status` the coordinator needs.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct IndexerStatus {
    #[serde(default)]
    pub epoch: i64,
    #[serde(default)]
    pub tick: i64,
    #[serde(default)]
    pub assignments: i64,
    #[serde(default)]
    pub live: i64,
    #[serde(default)]
    pub should_mine_for: i64,
    #[serde(default)]
    pub qualified: i64,
    #[serde(default)]
    pub seats_known: bool,
    #[serde(default)]
    pub last_success_at: Option<String>,
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// Subset of `GET /v1/scheduler/status` the coordinator needs.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct SchedulerStatus {
    #[serde(default)]
    pub draining: bool,
}

/// `GET /v1/submitter/status`.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct SubmitterStatus {
    #[serde(default)]
    pub open: bool,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub submissions: SubmissionCounts,
}

/// Cumulative provider-submission counts as reported by the submitter.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct SubmissionCounts {
    #[serde(default)]
    pub total: i64,
    #[serde(default)]
    pub pending: i64,
    #[serde(default)]
    pub accepted: i64,
    #[serde(default)]
    pub rejected: i64,
    #[serde(default)]
    pub expired: i64,
    #[serde(default)]
    pub retracted: i64,
    #[serde(default)]
    pub retryable: i64,
}

/// Pool summary type reused from the gateway contract.
pub(crate) type GatewaySummary = PoolSummary;
