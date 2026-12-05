//! Wire types for the provider reads the indexer needs.
//!
//! Field names mirror the provider contract exactly (`camelCase`). Unknown
//! fields are ignored by serde so additive provider changes do not break an
//! already-deployed indexer, as the provider contract promises.

use serde::{Deserialize, Serialize};

/// `GET /v1/ant/context` — epoch mining parameters (public).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Context {
    pub mode: String,
    pub network_epoch: i64,
    #[serde(default)]
    pub activates_at_epoch: i64,
    pub epoch: i64,
    pub tick: i64,
    /// Absent while the observer has not learned the epoch boundary yet.
    #[serde(default)]
    pub initial_tick: Option<i64>,
    pub threshold: i64,
    pub advance_threshold: i64,
    pub population_threshold: i64,
    pub freshness_window_ticks: i64,
    pub spectrum_digest: String,
    pub topology_hash: String,
    pub data_hash: String,
    #[serde(default)]
    pub solution_count: i64,
    #[serde(default)]
    pub free_ann_slots: i64,
    #[serde(default)]
    pub max_children_per_parent: i64,
    pub nonce_rules: NonceRules,
}

/// Canonical nonce rules for the epoch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NonceRules {
    pub mode_min: i64,
    pub mode_max: i64,
    pub l_mask: i64,
    pub algo_byte: i64,
    pub l_min: i64,
    pub l_max: i64,
    pub k_min: i64,
    pub k_max: i64,
}

/// `GET /v1/pool/assignments` — the hosted-id feed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolAssignments {
    pub epoch: i64,
    pub qualified_indexed: bool,
    pub mining_limit: i64,
    pub tenant: String,
    #[serde(default)]
    pub wallets: Option<Vec<String>>,
    #[serde(default)]
    pub seeds: Option<Vec<PoolSeed>>,
}

/// One hosted identity in the assignment feed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolSeed {
    pub id: String,
    pub alias: String,
    pub tenant: String,
    /// 60-character identity.
    pub identity: String,
    pub public_key: String,
    pub should_mine_for: bool,
    pub live: bool,
    pub priority: i64,
    pub qualified: bool,
    pub effective_bc_score: i64,
    #[serde(default)]
    pub node: Option<String>,
}

/// `GET /v1/tenant` — tenant float.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tenant {
    pub tenant: String,
    pub float: i64,
    pub source: String,
}

/// `GET /v1/ant/anchor` — a seed digest for the mutation walk.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Anchor {
    pub mode: String,
    pub epoch: i64,
    pub status: String,
    #[serde(default)]
    pub tick: Option<i64>,
    #[serde(default)]
    pub digest: Option<String>,
}

/// `GET /v1/ant/task-data` — the graded task series for an anchor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskData {
    pub mode: String,
    pub epoch: i64,
    pub tick: i64,
    pub anchor_tick: i64,
    pub valid: bool,
    #[serde(default)]
    pub base_hour: Option<i64>,
    #[serde(default)]
    pub shift_limit: Option<i64>,
    #[serde(default)]
    pub targets: Option<String>,
}

/// `GET /v1/ant/roots/{identity}/ann` — the identity's virtual root ANN.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RootAnn {
    pub mode: String,
    pub identity: String,
    pub epoch: i64,
    pub status: String,
    #[serde(default)]
    pub ann_bytes: i64,
    #[serde(default)]
    pub ann_hex: Option<String>,
    #[serde(default)]
    pub root_record_score: i64,
    #[serde(default)]
    pub root_record_shift: i64,
}

/// `GET /v1/ant/tree/{identity}` — one identity's solution tree page.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tree {
    pub mode: String,
    pub identity: String,
    pub epoch: i64,
    pub tick: i64,
    pub count: i64,
    #[serde(default)]
    pub next_cursor: Option<i64>,
    #[serde(default)]
    pub nodes: Option<Vec<TreeNode>>,
}

/// One committed solution node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeNode {
    pub self_tick: i64,
    pub self_index: i64,
    pub parent_tick: i64,
    pub parent_index: i64,
    pub score: i64,
    pub shift: i64,
    pub child_count: i64,
    pub anchor_tick: i64,
    pub depth: i64,
    pub nonce: String,
}

/// `GET /v1/ant/parents/{tick}/{index}/ann` — a stored node's canonical ANN.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParentAnn {
    pub mode: String,
    pub parent_tick: i64,
    pub parent_index: i64,
    pub epoch: i64,
    pub status: String,
    #[serde(default)]
    pub ann_bytes: Option<i64>,
    #[serde(default)]
    pub ann_hex: Option<String>,
}

/// Lifecycle status of a submitted solution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Solution {
    pub dedup_id: String,
    pub epoch: i64,
    pub identity: String,
    pub source: String,
    pub seed: String,
    pub nonce: String,
    pub status: String,
    pub staged_at: String,
    #[serde(default)]
    pub onchain: Option<SolutionOnchain>,
    #[serde(default)]
    pub computed_score: Option<i64>,
    #[serde(default)]
    pub computed_shift: Option<i64>,
    #[serde(default)]
    pub reject_reason: Option<String>,
    #[serde(default)]
    pub scored_at: Option<String>,
    #[serde(default)]
    pub scored_by: Option<String>,
    #[serde(default)]
    pub posted_by: Option<String>,
}

/// On-chain commit of a scored solution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolutionOnchain {
    pub tick: i64,
    pub index: i64,
    pub depth: i64,
}

/// Result of the read-only batch solution lookup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolutionLookup {
    pub count: i64,
    #[serde(default)]
    pub solutions: Option<Vec<Solution>>,
}

/// Body of the batch solution lookup (a read query despite the verb).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolutionLookupRequest {
    pub dedup_ids: Vec<String>,
    #[serde(default)]
    pub with_posted_by: bool,
}

/// `GET /v1/ant/prediction/identities` — seat projection and qualification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PredictionIdentities {
    pub partner: String,
    pub epoch: i64,
    pub network_tick: i64,
    pub count: i64,
    #[serde(default)]
    pub next_epoch: Option<serde_json::Value>,
    #[serde(default)]
    pub identities: Option<Vec<PredictionIdentity>>,
}

/// One identity's prediction-phase state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PredictionIdentity {
    pub identity: String,
    pub qualified: bool,
    #[serde(default)]
    pub next_epoch_position: Option<i64>,
    #[serde(default)]
    pub observed_tick: Option<i64>,
    #[serde(default)]
    pub hours: Option<i64>,
    #[serde(default)]
    pub correct: Option<i64>,
    #[serde(default)]
    pub prediction_key: Option<i64>,
    #[serde(default)]
    pub best_shift: Option<i64>,
    #[serde(default)]
    pub best_error: Option<i64>,
    #[serde(default)]
    pub best_tick: Option<i64>,
    #[serde(default)]
    pub solution_tick: Option<i64>,
    #[serde(default)]
    pub solution_index_in_tick: Option<i64>,
    #[serde(default)]
    pub first_hour: Option<i64>,
    #[serde(default)]
    pub base_hour: Option<i64>,
    #[serde(default)]
    pub answers: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// `GET /v1/ant/balance/{identity}` — spectrum balance of a hosted identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Balance {
    pub identity: String,
    pub epoch: i64,
    /// Tick the balance was read at.
    pub tick: i64,
    /// Spectrum balance in qus.
    pub balance: i64,
    /// False when the identity has no spectrum entry (balance 0).
    pub found: bool,
}

/// `GET /computors/mine` — every identity with stage and liveness.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComputorMine {
    pub partner: String,
    #[serde(default)]
    pub pools: Option<Vec<String>>,
    pub epoch: i64,
    pub qualified_indexed: bool,
    pub count: i64,
    #[serde(default)]
    pub identities: Option<Vec<PartnerId>>,
    #[serde(default)]
    pub note: Option<String>,
}

/// One identity in the computor feed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartnerId {
    pub identity: String,
    pub pool: String,
    /// `issued` | `hosted` | `archived`.
    pub stage: String,
    #[serde(default)]
    pub node: Option<String>,
    pub live: bool,
    pub qualified: bool,
    pub inscribed_this_epoch: i64,
    #[serde(default)]
    pub issued_at: Option<String>,
}

/// `GET /v1/ids/batches` — batches minted or claimed this epoch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdsBatches {
    pub partner: String,
    pub epoch: i64,
    #[serde(default)]
    pub batches: Option<Vec<IdsBatch>>,
}

/// One batch summary from `GET /v1/ids/batches`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdsBatch {
    pub label: String,
    pub added_at: String,
    pub ids: i64,
    pub issued: i64,
    pub entered: i64,
    pub archived: i64,
}

/// `GET /v1/ids/batches/{label}` — one batch's public identities.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdsBatchIdentities {
    pub partner: String,
    pub label: String,
    pub count: i64,
    #[serde(default)]
    pub identities: Option<Vec<String>>,
}

/// `GET /v1/status` — which provider mode answered.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatus {
    pub mode: String,
    #[serde(default)]
    pub epoch: Option<i64>,
    #[serde(default)]
    pub tick: Option<i64>,
    #[serde(default)]
    pub nodes_configured: Option<i64>,
    #[serde(default)]
    pub nodes_healthy: Option<i64>,
    #[serde(default)]
    pub snapshot_taken_at: Option<String>,
}
