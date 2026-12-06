use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// The three durable pipeline queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Queue {
    Verify,
    Submit,
    Receipt,
}

impl Queue {
    /// All queues, in pipeline order.
    pub const ALL: [Self; 3] = [Self::Verify, Self::Submit, Self::Receipt];

    /// Stable database and HTTP spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verify => "verify",
            Self::Submit => "submit",
            Self::Receipt => "receipt",
        }
    }

    /// Parse the stored or wire spelling.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "verify" => Some(Self::Verify),
            "submit" => Some(Self::Submit),
            "receipt" => Some(Self::Receipt),
            _ => None,
        }
    }
}

impl fmt::Display for Queue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Durable job state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Pending,
    Leased,
    Done,
    Dead,
    Expired,
}

impl JobState {
    /// Stable database and HTTP spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Leased => "leased",
            Self::Done => "done",
            Self::Dead => "dead",
            Self::Expired => "expired",
        }
    }

    /// Parse the stored spelling.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "leased" => Some(Self::Leased),
            "done" => Some(Self::Done),
            "dead" => Some(Self::Dead),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

impl fmt::Display for JobState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Producer request. `subject_id` is stable per queue, so re-enqueueing the
/// same subject is idempotent.
#[derive(Debug, Clone, Deserialize)]
pub struct EnqueueRequest {
    pub queue: Queue,
    pub subject_id: String,
    pub identity: Option<String>,
    pub tick: Option<i64>,
    pub epoch: Option<i64>,
    pub priority: Option<i32>,
    pub max_attempts: Option<i32>,
    pub expires_at: Option<DateTime<Utc>>,
    pub payload: Option<Value>,
    /// Optional live-row cap for this queue. Duplicate enqueues never count.
    pub max_live: Option<i64>,
}

/// Result of an enqueue attempt.
#[derive(Debug, Clone)]
pub enum EnqueueOutcome {
    Created(Uuid),
    Duplicate { id: Uuid, state: JobState },
    Backpressure,
}

/// One fenced claim. Only the holder of `token` may finish the job.
#[derive(Debug, Clone, Serialize)]
pub struct Claim {
    pub job_id: Uuid,
    pub token: Uuid,
    pub fence: i64,
    pub queue: Queue,
    pub subject_id: String,
    pub identity: Option<String>,
    pub tick: Option<i64>,
    pub epoch: Option<i64>,
    pub attempts: i32,
    pub max_attempts: i32,
    pub payload: Value,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Result of `begin_delivery`. Only `Started` permits a provider POST.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStart {
    /// This claim owns the first (or a retryable) delivery attempt.
    Started,
    /// This claim already started the delivery; do not POST again.
    InFlight,
    /// An earlier claim left the delivery unresolved; reconcile, never POST.
    Reconcile,
    /// The delivery is already recorded as posted; reconcile/ack only.
    Posted,
}

impl DeliveryStart {
    /// Whether the caller may perform the provider POST.
    pub fn started(self) -> bool {
        matches!(self, Self::Started)
    }

    /// Stable wire spelling.
    pub fn state(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::InFlight => "in_flight",
            Self::Reconcile => "reconcile",
            Self::Posted => "posted",
        }
    }
}

/// Claim outcome counters, derived from the durable claim audit.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ClaimOutcomes {
    pub acked: i64,
    pub failed: i64,
    pub expired: i64,
}

/// One queue's depth and age snapshot, computed from Postgres on demand.
#[derive(Debug, Clone, Serialize)]
pub struct QueueStats {
    pub queue: Queue,
    pub pending: i64,
    pub leased: i64,
    pub done: i64,
    pub dead: i64,
    pub expired: i64,
    pub oldest_pending_age_secs: f64,
    pub oldest_leased_age_secs: f64,
    pub retries: i64,
    pub reclaims: i64,
    pub claims: ClaimOutcomes,
}
