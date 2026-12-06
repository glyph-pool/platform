//! Durable verify/submit/receipt queues.
//!
//! The queue owns durable state only: a Postgres row per unit of work, fenced
//! leases, per-identity submit ordering and the delivery gate that makes a
//! second provider POST impossible while an earlier attempt is unresolved.
//! It does not call the verifier, gateway, submitter or provider. Adapters
//! outside this crate claim work through [`Store`] or the HTTP surface, run
//! their existing code path, and finish the claim.
//!
//! Modes:
//! - `disabled` (default): enqueue and claim are rejected.
//! - `shadow`: producers may dual-write enqueues, but no worker claims.
//! - `enabled`: claims are served.

pub mod http;
pub mod model;
pub mod store;
pub mod worker;

pub use http::{app, Service};
pub use model::*;
pub use store::Store;
pub use worker::{
    run_forever, run_once, HandleOutcome, Handler, ReconcileOutcome, RunReport, WorkerConfig,
};

use std::env;

use thiserror::Error;

/// Runtime gate for the queue service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QueueMode {
    /// Reject enqueue and claim.
    #[default]
    Disabled,
    /// Accept enqueues but never claim. The synchronous path stays authoritative.
    Shadow,
    /// Serve claims.
    Enabled,
}

impl QueueMode {
    /// Parse the `QUEUE_MODE` value.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "disabled" | "off" | "false" => Some(Self::Disabled),
            "shadow" => Some(Self::Shadow),
            "enabled" | "on" | "true" => Some(Self::Enabled),
            _ => None,
        }
    }

    /// Read `QUEUE_MODE`, defaulting to `disabled`.
    pub fn from_env() -> Result<Self, ConfigError> {
        match env::var("QUEUE_MODE") {
            Ok(value) if !value.trim().is_empty() => {
                Self::parse(&value).ok_or(ConfigError::InvalidMode(value))
            }
            _ => Ok(Self::Disabled),
        }
    }

    /// Whether enqueues are accepted in this mode.
    pub fn may_enqueue(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    /// Whether claims are served in this mode.
    pub fn may_claim(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

impl std::fmt::Display for QueueMode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Disabled => "disabled",
            Self::Shadow => "shadow",
            Self::Enabled => "enabled",
        })
    }
}

/// Startup configuration error.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid QUEUE_MODE {0:?} (expected disabled, shadow or enabled)")]
    InvalidMode(String),
}

/// Store and protocol error. Callers map these to HTTP codes in [`http`].
#[derive(Debug, Error)]
pub enum QueueError {
    #[error("queue database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("queue row contains invalid data: {0}")]
    InvalidData(String),
    /// The token no longer matches, or its lease is no longer live.
    #[error("stale lease")]
    StaleLease,
    #[error("queue job not found")]
    NotFound,
    #[error("submit delivery has not started")]
    DeliveryNotStarted,
    #[error("submit delivery is unresolved")]
    UnresolvedDelivery,
    #[error("submit delivery is already posted")]
    AlreadyPosted,
    #[error("idempotency key does not match the existing delivery")]
    IdempotencyKeyMismatch,
    #[error("job is not on the submit queue")]
    NotSubmit,
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
}

impl QueueError {
    /// Whether this error means the caller lost the fence.
    pub fn is_stale(&self) -> bool {
        matches!(self, Self::StaleLease)
    }
}
