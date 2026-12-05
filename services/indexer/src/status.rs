//! Public indexer status and the in-process snapshot behind it.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Response body of `GET /v1/indexer/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexerStatus {
    pub epoch: i64,
    pub tick: i64,
    pub initial_tick: i64,
    pub anchor_tick: Option<i64>,
    pub threshold: i64,
    pub advance_threshold: i64,
    pub population_threshold: i64,
    pub freshness_window: i64,
    pub assignments: i64,
    pub live: i64,
    pub should_mine_for: i64,
    pub qualified: i64,
    pub qualified_indexed: bool,
    pub seats_known: bool,
    pub tenant_float: Option<i64>,
    pub tenant: Option<String>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub stale: bool,
    pub ready: bool,
    pub last_error: Option<String>,
    pub source: String,
}

/// Response body of `GET /v1/indexer/inventory`.
///
/// Counts are read from the persisted index for the current epoch. Optional
/// provider feeds never decide readiness; their failures surface here as
/// stable codes instead of prose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IndexerInventory {
    pub epoch: i64,
    pub assignments: i64,
    pub live: i64,
    pub should_mine_for: i64,
    pub qualified: i64,
    pub balances_reported: i64,
    pub balances_missing: i64,
    pub total_balance_qu: i64,
    pub roots_indexed: i64,
    pub tree_nodes: i64,
    pub parent_anns: i64,
    pub computor_count: i64,
    pub batch_count: i64,
    pub last_errors: Vec<String>,
}

/// Mutable in-process view, guarded by a lock in the indexer.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub epoch: i64,
    pub tick: i64,
    pub initial_tick: i64,
    pub anchor_tick: Option<i64>,
    pub threshold: i64,
    pub advance_threshold: i64,
    pub population_threshold: i64,
    pub freshness_window: i64,
    pub assignments: i64,
    pub live: i64,
    pub should_mine_for: i64,
    pub qualified: i64,
    pub qualified_indexed: bool,
    pub seats_known: bool,
    pub tenant_float: Option<i64>,
    pub tenant: Option<String>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub source: String,
    /// True once a complete context + assignment snapshot has been persisted.
    pub complete: bool,
    pub context_etag: Option<String>,
    /// Number of batch summaries returned by the last successful poll.
    pub batch_count: i64,
    /// Stable codes for optional inventory feeds that failed last poll.
    pub inventory_errors: Vec<String>,
}

impl Snapshot {
    /// A snapshot is stale when no poll has succeeded inside the window.
    pub fn is_stale(&self, now: DateTime<Utc>, stale_after_secs: i64) -> bool {
        match self.last_success_at {
            Some(at) => (now - at).num_seconds() > stale_after_secs,
            None => true,
        }
    }

    pub fn status(&self, now: DateTime<Utc>, stale_after_secs: i64) -> IndexerStatus {
        let stale = self.is_stale(now, stale_after_secs);
        IndexerStatus {
            epoch: self.epoch,
            tick: self.tick,
            initial_tick: self.initial_tick,
            anchor_tick: self.anchor_tick,
            threshold: self.threshold,
            advance_threshold: self.advance_threshold,
            population_threshold: self.population_threshold,
            freshness_window: self.freshness_window,
            assignments: self.assignments,
            live: self.live,
            should_mine_for: self.should_mine_for,
            qualified: self.qualified,
            qualified_indexed: self.qualified_indexed,
            seats_known: self.seats_known,
            tenant_float: self.tenant_float,
            tenant: self.tenant.clone(),
            last_success_at: self.last_success_at,
            last_attempt_at: self.last_attempt_at,
            stale,
            ready: self.complete && !stale,
            last_error: self.last_error.clone(),
            source: if self.source.is_empty() {
                "none".to_owned()
            } else {
                self.source.clone()
            },
        }
    }
}
