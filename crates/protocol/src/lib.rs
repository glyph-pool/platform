//! Wire types for the Glyph Pool control-plane contract.
//!
//! These types are shared by the gateway, the web app and miners. They only
//! describe JSON payloads; persistence and transport live elsewhere.

use serde::{Deserialize, Serialize};

pub mod proto;

/// Request body for `POST /v1/workers/register`.
///
/// Capability fields are optional so older clients that only send `name` and
/// `version` keep working. A worker that does report them must send
/// `device_mode` together with a consistent thread and GPU count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerRegisterRequest {
    pub name: String,
    pub version: String,
    /// Effective mining device: `cpu`, `gpu` or `both`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_mode: Option<String>,
    /// CPU mining threads. Zero for a GPU-only worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_threads: Option<u32>,
    /// CUDA devices the worker will use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u32>,
    /// Scorer engine name, for example `bpp9000`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<String>,
    /// Engine variant, for example `scalar`, `avx2` or `cuda`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

/// Successful response for `POST /v1/workers/register`.
///
/// `token` is returned exactly once. The scaffold gateway keeps it in memory;
/// production must only persist a hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerRegisterResponse {
    pub worker_id: String,
    pub token: String,
}

fn default_max_leases() -> u32 {
    1
}

/// Request body for `POST /v1/leases:pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeasePullRequest {
    pub worker_id: String,
    #[serde(default = "default_max_leases")]
    pub max_leases: u32,
}

/// A unit of mining work handed to a worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub lease_id: String,
    pub identity: String,
    pub epoch: u64,
    pub anchor_tick: u64,
    pub nonce_start: u64,
    pub nonce_count: u64,
    pub task_hash: String,
    pub expires_at_tick: u64,
    /// Parent node tick. The virtual root is `0`.
    #[serde(default)]
    pub parent_tick: u64,
    /// Parent node index. The virtual root is `4294967295`.
    #[serde(default = "default_parent_index")]
    pub parent_index: u64,
    /// Scheduler-issued task payload. Demo leases carry none; the field is
    /// omitted from JSON when absent so the demo contract is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<Box<LeaseTask>>,
}

fn default_parent_index() -> u64 {
    u32::MAX as u64
}

/// Task payload for a scheduler-issued lease.
///
/// This is the exact shape the miner consumes: all digests are 32-byte hex and
/// `targets` is one byte per target, hex encoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseTask {
    /// 32-byte epoch mining seed (the indexed `spectrum_digest`), hex.
    pub mining_seed: String,
    /// 32-byte identity public key, hex.
    pub public_key: String,
    /// 32-byte canonical nonce, hex.
    pub nonce: String,
    /// 32-byte anchor digest; empty for standalone leases.
    #[serde(default)]
    pub anchor: String,
    /// Target sequence, one byte per target, hex.
    pub targets: String,
    /// Epoch gate: frame error that still advances the shift.
    #[serde(default)]
    pub advance_threshold: u32,
    /// Epoch neuron count.
    #[serde(default)]
    pub population_threshold: u32,
    /// Epoch frame-0 floor.
    #[serde(default)]
    pub solution_threshold: u32,
    /// Highest frame whose targets are loaded.
    #[serde(default)]
    pub shift_limit: u32,
    /// Exact indexed parent ANN hex when this lease extends a tree node.
    /// Absent for a virtual-root lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_ann: Option<String>,
    /// Recorded shift of the parent node. Absent for a virtual-root lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_shift: Option<u32>,
    /// Recorded error of the parent node. Used by the miner to drop
    /// candidates that cannot strictly improve it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_score: Option<u32>,
    /// Pool-wide search direction for this lease. Workers execute it; they do
    /// not choose a parent, root, anchor or L/K arm themselves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_plan: Option<SearchPlan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchPlan {
    /// `root`, `descend`, `tune`, or `reroot`.
    pub phase: String,
    /// L/K arm applied to the canonical nonce.
    pub arm_l: u32,
    pub arm_k: u32,
    /// Prior child leases on this parent (the plateau counter).
    pub attempts: u32,
    /// True when the scheduler moved off the previous parent.
    pub reroot: bool,
    pub reason: String,
}

/// Request body for the internal `POST /v1/leases:grant` scheduler call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseGrantRequest {
    pub worker_id: String,
}

/// Response body for a successful `POST /v1/leases:pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeasePullResponse {
    pub lease: Lease,
}

/// Request body for `POST /v1/candidates`.
///
/// `nonce_hex` and `child_ann_hash` are the Phase 1A evidence fields. They are
/// optional so the demo body (integer `nonce`, no evidence) keeps working.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateSubmitRequest {
    pub lease_id: String,
    pub worker_id: String,
    pub nonce: u64,
    pub score: u64,
    pub payload_hash: String,
    /// Full 32-byte lease nonce, hex. Required for scheduler-issued leases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_hex: Option<String>,
    /// First 32 bits of `K12(ANN)` read little-endian, 8 hex chars.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_ann_hash: Option<String>,
}

/// Outcome of candidate intake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidateStatus {
    Accepted,
    Rejected,
}

/// Response body for `POST /v1/candidates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateSubmitResponse {
    pub candidate_id: String,
    pub status: CandidateStatus,
    pub reason: Option<String>,
}

/// Public pool snapshot returned by `GET /v1/pool/summary`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolSummary {
    /// `"live"`, `"stale"` (last-good indexed snapshot outside the freshness
    /// window) or `"demo"` (no indexed snapshot at all / DB unavailable).
    pub mode: String,
    pub epoch: u64,
    pub tick: u64,
    pub stale: bool,
    /// RFC3339 timestamp of the indexed snapshot, when there is one.
    pub last_success_at: Option<String>,
    /// Age of that snapshot in seconds.
    pub age_secs: Option<i64>,
    /// Provenance of the worker/lease/candidate counters.
    pub counters_source: String,
    pub workers_online: u64,
    pub leases_active: u64,
    pub candidates_verified: u64,
    pub seats: Seats,
    pub fees: Fees,
}

impl PoolSummary {
    /// Activity counters are never mixed across modes.
    pub fn counters_are_demo(&self) -> bool {
        self.counters_source == "in_memory_demo"
    }
}

/// Seat allocation inside a pool snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seats {
    pub target: u64,
    /// Indexed qualified seats. `None` means unknown (not indexed yet or the
    /// epoch's assignment list has not been indexed).
    pub active: Option<u64>,
    /// True only when the provider flagged `qualifiedIndexed` and the
    /// context/assignment epochs agree.
    pub known: bool,
}

/// Fee configuration inside a pool snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fees {
    pub pool_percent: f64,
    pub provider_percent: f64,
}

/// Public governance listing returned by `GET /v1/governance/proposals`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceProposals {
    pub proposals: Vec<Proposal>,
}

/// A governance proposal as exposed publicly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub proposal_id: String,
    pub title: String,
    pub status: String,
    pub epoch: u64,
}

/// Envelope used for API errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn register_request_matches_contract() {
        let request: WorkerRegisterRequest =
            serde_json::from_value(json!({"name": "rig-1", "version": "0.1.0"})).unwrap();
        assert_eq!(request.name, "rig-1");
        assert_eq!(request.version, "0.1.0");
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({"name": "rig-1", "version": "0.1.0"})
        );
    }

    #[test]
    fn register_request_carries_optional_capabilities() {
        let request: WorkerRegisterRequest = serde_json::from_value(json!({
            "name": "rig-cpu",
            "version": "0.1.0",
            "device_mode": "cpu",
            "cpu_threads": 8,
            "gpu_count": 0,
            "engine": "bpp9000",
            "variant": "avx2"
        }))
        .unwrap();
        assert_eq!(request.device_mode.as_deref(), Some("cpu"));
        assert_eq!(request.cpu_threads, Some(8));
        assert_eq!(request.gpu_count, Some(0));
        assert_eq!(request.engine.as_deref(), Some("bpp9000"));
        assert_eq!(request.variant.as_deref(), Some("avx2"));
    }

    #[test]
    fn register_response_round_trips() {
        let response = WorkerRegisterResponse {
            worker_id: "w_000001".into(),
            token: "wk_demo".into(),
        };
        let encoded = serde_json::to_value(&response).unwrap();
        assert_eq!(
            encoded,
            json!({"worker_id": "w_000001", "token": "wk_demo"})
        );
        let decoded: WorkerRegisterResponse = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, response);
    }

    #[test]
    fn lease_pull_request_defaults_to_one_lease() {
        let request: LeasePullRequest =
            serde_json::from_value(json!({"worker_id": "w_1"})).unwrap();
        assert_eq!(request.max_leases, 1);
    }

    #[test]
    fn lease_parent_fields_default_to_virtual_root() {
        let lease: Lease = serde_json::from_value(json!({
            "lease_id": "l_1",
            "identity": "A".repeat(60),
            "epoch": 242,
            "anchor_tick": 7,
            "nonce_start": 1,
            "nonce_count": 1,
            "task_hash": "ab".repeat(32),
            "expires_at_tick": 120
        }))
        .unwrap();
        assert_eq!(lease.parent_tick, 0);
        assert_eq!(lease.parent_index, u32::MAX as u64);

        let encoded = serde_json::to_value(&lease).unwrap();
        assert_eq!(encoded["parent_tick"], 0);
        assert_eq!(encoded["parent_index"], u32::MAX as u64);
    }

    #[test]
    fn lease_parent_evidence_round_trips() {
        let lease: Lease = serde_json::from_value(json!({
            "lease_id": "l_1",
            "identity": "A".repeat(60),
            "epoch": 242,
            "anchor_tick": 7,
            "nonce_start": 1,
            "nonce_count": 1,
            "task_hash": "ab".repeat(32),
            "expires_at_tick": 120,
            "parent_tick": 11,
            "parent_index": 3,
            "task": {
                "mining_seed": "11".repeat(32),
                "public_key": "22".repeat(32),
                "nonce": "23".repeat(32),
                "anchor": "33".repeat(32),
                "targets": "00".repeat(4),
                "advance_threshold": 3504,
                "population_threshold": 1024,
                "solution_threshold": 4350,
                "shift_limit": 68,
                "parent_ann": "aa".repeat(560),
                "parent_shift": 12
            }
        }))
        .unwrap();
        assert_eq!(lease.parent_tick, 11);
        assert_eq!(lease.parent_index, 3);
        let task = lease.task.as_deref().unwrap();
        assert_eq!(task.parent_ann.as_deref(), Some("aa".repeat(560).as_str()));
        assert_eq!(task.parent_shift, Some(12));
    }

    #[test]
    fn lease_pull_response_uses_contract_field_names() {
        let lease = Lease {
            lease_id: "l_000001".into(),
            identity: "ID-0001".into(),
            epoch: 228,
            anchor_tick: 0,
            nonce_start: 1_000_000,
            nonce_count: 1_000,
            task_hash: "ab".repeat(32),
            expires_at_tick: 120,
            parent_tick: 0,
            parent_index: u32::MAX as u64,
            task: None,
        };
        let encoded = serde_json::to_value(LeasePullResponse { lease }).unwrap();
        let fields = encoded["lease"].as_object().unwrap();
        for name in [
            "lease_id",
            "identity",
            "epoch",
            "anchor_tick",
            "nonce_start",
            "nonce_count",
            "task_hash",
            "expires_at_tick",
        ] {
            assert!(fields.contains_key(name), "missing {name}");
        }
    }

    #[test]
    fn candidate_status_serializes_lower_case() {
        assert_eq!(
            serde_json::to_value(CandidateStatus::Accepted).unwrap(),
            json!("accepted")
        );
        assert_eq!(
            serde_json::to_value(CandidateStatus::Rejected).unwrap(),
            json!("rejected")
        );
        let rejected: CandidateStatus = serde_json::from_value(json!("rejected")).unwrap();
        assert_eq!(rejected, CandidateStatus::Rejected);
    }

    #[test]
    fn candidate_response_keeps_null_reason() {
        let response = CandidateSubmitResponse {
            candidate_id: "c_000001".into(),
            status: CandidateStatus::Accepted,
            reason: None,
        };
        assert_eq!(
            serde_json::to_value(&response).unwrap(),
            json!({"candidate_id": "c_000001", "status": "accepted", "reason": null})
        );
    }

    #[test]
    fn pool_summary_round_trips() {
        let summary = PoolSummary {
            mode: "live".into(),
            epoch: 242,
            tick: 92_900_000,
            stale: false,
            last_success_at: Some("2026-12-05T00:00:00Z".into()),
            age_secs: Some(4),
            counters_source: "not_indexed".into(),
            workers_online: 0,
            leases_active: 0,
            candidates_verified: 0,
            seats: Seats {
                target: 225,
                active: Some(0),
                known: true,
            },
            fees: Fees {
                pool_percent: 1.2,
                provider_percent: 6.0,
            },
        };
        let encoded = serde_json::to_value(&summary).unwrap();
        assert_eq!(
            encoded,
            json!({
                "mode": "live",
                "epoch": 242,
                "tick": 92900000_u64,
                "stale": false,
                "last_success_at": "2026-12-05T00:00:00Z",
                "age_secs": 4,
                "counters_source": "not_indexed",
                "workers_online": 0,
                "leases_active": 0,
                "candidates_verified": 0,
                "seats": {"target": 225, "active": 0, "known": true},
                "fees": {"pool_percent": 1.2, "provider_percent": 6.0}
            })
        );
        assert!(!summary.counters_are_demo());
        let decoded: PoolSummary = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, summary);
    }

    #[test]
    fn empty_governance_listing_matches_contract() {
        let listing = GovernanceProposals {
            proposals: Vec::new(),
        };
        assert_eq!(
            serde_json::to_value(&listing).unwrap(),
            json!({"proposals": []})
        );
    }

    #[test]
    fn lease_task_round_trips_and_is_omitted_when_absent() {
        let task = LeaseTask {
            mining_seed: "11".repeat(32),
            public_key: "22".repeat(32),
            nonce: "23".repeat(32),
            anchor: "33".repeat(32),
            targets: "00".repeat(4),
            advance_threshold: 3504,
            population_threshold: 1024,
            solution_threshold: 4350,
            shift_limit: 68,
            parent_ann: None,
            parent_shift: None,
            parent_score: None,
            search_plan: None,
        };
        let lease = Lease {
            lease_id: "l_242_abc".into(),
            identity: "A".repeat(60),
            epoch: 242,
            anchor_tick: 7,
            nonce_start: 1,
            nonce_count: 1,
            task_hash: "ab".repeat(32),
            expires_at_tick: 120,
            parent_tick: 0,
            parent_index: u32::MAX as u64,
            task: Some(Box::new(task.clone())),
        };
        let encoded = serde_json::to_value(LeasePullResponse { lease }).unwrap();
        assert_eq!(encoded["lease"]["task"]["shift_limit"], 68);
        let decoded: LeasePullResponse = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.lease.task.as_deref(), Some(&task));

        let demo = Lease {
            task: None,
            ..decoded.lease
        };
        let encoded = serde_json::to_value(LeasePullResponse { lease: demo }).unwrap();
        assert!(encoded["lease"].get("task").is_none());
    }

    #[test]
    fn candidate_evidence_fields_are_optional() {
        let request: CandidateSubmitRequest = serde_json::from_value(json!({
            "lease_id": "l_1",
            "worker_id": "w_1",
            "nonce": 7,
            "score": 9,
            "payload_hash": "ab"
        }))
        .unwrap();
        assert!(request.nonce_hex.is_none());
        assert!(request.child_ann_hash.is_none());

        let request: CandidateSubmitRequest = serde_json::from_value(json!({
            "lease_id": "l_1",
            "worker_id": "w_1",
            "nonce": 7,
            "score": 9,
            "payload_hash": "ab",
            "nonce_hex": "22".repeat(32),
            "child_ann_hash": "275faa40"
        }))
        .unwrap();
        let expected = "22".repeat(32);
        assert_eq!(request.nonce_hex.as_deref(), Some(expected.as_str()));
        assert_eq!(request.child_ann_hash.as_deref(), Some("275faa40"));
    }
}
