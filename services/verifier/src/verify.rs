//! Single-candidate replay for the verifier.
//!
//! Live root-child replay lives in `live`; this module keeps the fixture path.
//! Golden fixtures are loaded from a server-owned directory by id; a request
//! body cannot supply task bytes, a parent network or a spectrum digest.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use glyph_pool_scorer::{decode_hex32, is_canonical_nonce, Engine, GpConfig, Scorer};
use serde::{Deserialize, Serialize};

/// Stable rejection reasons from the verifier decision table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Malformed request or fixture id.
    Schema,
    /// Fixture id does not exist in the configured directory.
    FixtureUnknown,
    /// Task data missing or failed its hash check.
    TaskData,
    /// Algo/L/mode/reserved/K outside the rules.
    Nonce,
    /// Parent ANN has the wrong size or an invalid topology.
    Ann,
    /// Scorer produced no valid rating (timeout or refused walk).
    NoScore,
    /// Claimed score, shift or ANN hash differs from the recompute.
    Claim,
    /// The lease's parent node or its trusted ANN evidence is missing or
    /// inconsistent with the indexed state.
    ParentUnknown,
    /// The recomputed child does not strictly beat its recorded parent.
    ParentNotBetter,
    /// The parent already reached `max_children_per_parent`.
    ParentAtCap,
    /// The parent node, its anchor, or the lease anchor is outside the
    /// freshness window.
    ParentStale,
    /// The child is a valid walk but does not clear the frame-0 floor.
    BelowFloor,
    /// Live trusted inputs are absent: no verdict is produced.
    NotConfigured,
    /// Internal fault.
    Internal,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Self::Schema => "S_SCHEMA",
            Self::FixtureUnknown => "S_FIXTURE",
            Self::TaskData => "S_TASKDATA",
            Self::Nonce => "S_NONCE",
            Self::Ann => "S_ANN",
            Self::NoScore => "S_NO_SCORE",
            Self::Claim => "S_CLAIM",
            Self::ParentUnknown => "S_PARENT_UNKNOWN",
            Self::ParentNotBetter => "S_PARENT_NOT_BETTER",
            Self::ParentAtCap => "S_PARENT_AT_CAP",
            Self::ParentStale => "S_PARENT_STALE",
            Self::BelowFloor => "S_BELOW_FLOOR",
            Self::NotConfigured => "S_NOT_CONFIGURED",
            Self::Internal => "S_INTERNAL",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    /// Server-owned fixture id: `production:<row>` or
    /// `ant_production:<chain>:<depth>`.
    pub fixture: Option<String>,
    pub claimed_score: Option<u32>,
    pub claimed_shift: Option<u32>,
    /// 8 hex characters: the first 32 bits of `K12(childANN)`.
    pub claimed_ann_hash: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Verdict {
    pub status: &'static str,
    pub reason: String,
    pub detail: &'static str,
    pub engine: &'static str,
    /// Frame-0 floor test. Fixture parity can be `accepted` while a
    /// math-regression row is not node-admissible.
    pub admissible: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recomputed: Option<Recomputed>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed: Option<Claimed>,
}

#[derive(Debug, Serialize)]
pub struct Recomputed {
    pub shift: u32,
    pub error: u32,
    pub ann_digest: String,
    pub child_ann_hash: String,
}

fn admissible(rating: &Recomputed) -> bool {
    admissible_with(rating, GpConfig::production().solution_threshold)
}

pub(crate) fn admissible_with(rating: &Recomputed, solution_threshold: u32) -> bool {
    rating.shift > 0 || rating.error <= solution_threshold
}

#[derive(Debug, Serialize, Clone)]
pub struct Claimed {
    pub score: Option<u32>,
    pub shift: Option<u32>,
    pub ann_hash: Option<String>,
}

#[derive(Clone)]
pub struct Service {
    pub fixtures: Arc<PathBuf>,
    /// Indexed state for live root-child replay. `None` keeps the service
    /// fixture-only and every live request returns `not_configured`.
    pub database: Option<sqlx::PgPool>,
}

impl Service {
    pub fn new(fixtures: PathBuf, database: Option<sqlx::PgPool>) -> Self {
        Self {
            fixtures: Arc::new(fixtures),
            database,
        }
    }
}

#[derive(Debug)]
pub enum Failure {
    NotConfigured,
    Rejected {
        reason: Reason,
        detail: &'static str,
    },
    Internal(String),
}

impl Verdict {
    fn accepted(recomputed: Recomputed, claimed: Claimed) -> Self {
        let admissible = admissible(&recomputed);
        Self {
            status: "accepted",
            reason: "S_OK".to_owned(),
            detail: "recomputed rating matches the golden fixture",
            engine: "scalar",
            admissible,
            recomputed: Some(recomputed),
            claimed: Some(claimed),
        }
    }

    /// Live verdict: the claim was compared against a recompute derived from
    /// trusted indexed state, never from the request body.
    pub(crate) fn accepted_live(
        recomputed: Recomputed,
        claimed: Claimed,
        solution_threshold: u32,
    ) -> Self {
        let admissible = admissible_with(&recomputed, solution_threshold);
        Self {
            status: "accepted",
            reason: "S_OK".to_owned(),
            detail: "recomputed live rating matches the claim",
            engine: "scalar",
            admissible,
            recomputed: Some(recomputed),
            claimed: Some(claimed),
        }
    }

    pub(crate) fn rejected_with_claim(
        reason: Reason,
        detail: &'static str,
        recomputed: Option<Recomputed>,
        claimed: Claimed,
        solution_threshold: Option<u32>,
    ) -> Self {
        let admissible = recomputed.as_ref().is_some_and(|rating| {
            solution_threshold
                .map(|threshold| admissible_with(rating, threshold))
                .unwrap_or(false)
        });
        Self {
            status: "rejected",
            reason: reason.code().to_owned(),
            detail,
            engine: "scalar",
            admissible,
            recomputed,
            claimed: Some(claimed),
        }
    }

    fn rejected(reason: Reason, detail: &'static str, recomputed: Option<Recomputed>) -> Self {
        let admissible = recomputed.as_ref().is_some_and(admissible);
        Self {
            status: "rejected",
            reason: reason.code().to_owned(),
            detail,
            engine: "scalar",
            admissible,
            recomputed,
            claimed: None,
        }
    }

    pub fn not_configured() -> Self {
        Self {
            status: "not_configured",
            reason: Reason::NotConfigured.code().to_owned(),
            detail: "live epoch, task or root state is missing or stale; no verdict",
            engine: "scalar",
            admissible: false,
            recomputed: None,
            claimed: None,
        }
    }
}

/// Replay one fixture. Blocking: the caller runs this on a blocking thread.
pub fn verify(service: &Service, request: &VerifyRequest) -> Result<Verdict, Failure> {
    let Some(fixture) = request.fixture.as_deref() else {
        return Err(Failure::NotConfigured);
    };
    let parts: Vec<&str> = fixture.split(':').collect();
    let data_dir = service.fixtures.as_path();
    let task = std::fs::read(data_dir.join("bpp9000.task")).map_err(|_| Failure::Rejected {
        reason: Reason::TaskData,
        detail: "task fixture is missing",
    })?;

    let replay = match parts.as_slice() {
        ["production", row] => {
            let row: usize = row.parse().map_err(|_| Failure::Rejected {
                reason: Reason::Schema,
                detail: "row index must be an integer",
            })?;
            production_row(data_dir, row)?
        }
        ["ant_production", chain, depth] => {
            let chain: u32 = chain.parse().map_err(|_| Failure::Rejected {
                reason: Reason::Schema,
                detail: "chain id must be an integer",
            })?;
            let depth: u32 = depth.parse().map_err(|_| Failure::Rejected {
                reason: Reason::Schema,
                detail: "depth must be an integer",
            })?;
            ant_node(data_dir, chain, depth, &task)?
        }
        _ => {
            return Err(Failure::Rejected {
                reason: Reason::Schema,
                detail: "fixture must be production:<row> or ant_production:<chain>:<depth>",
            })
        }
    };

    let claimed = Claimed {
        score: request.claimed_score,
        shift: request.claimed_shift,
        ann_hash: request.claimed_ann_hash.clone(),
    };

    if !is_canonical_nonce(&replay.nonce, replay.parent.is_some()) {
        return Ok(Verdict::rejected(
            Reason::Nonce,
            "non-canonical nonce",
            None,
        ));
    }

    let mut scorer = Scorer::new(&replay.seed, &task, GpConfig::production(), Engine::Scalar)
        .map_err(Failure::Internal)?;

    let outcome = match &replay.parent {
        None => scorer
            .compute_standalone(&replay.pubkey, &replay.nonce, false)
            .map_err(|e| Failure::Rejected {
                reason: map_scorer_error(e),
                detail: "standalone replay refused",
            })?,
        Some(parent) => scorer
            .compute_from_parent(
                &parent.ann,
                parent.shift,
                168,
                &replay.pubkey,
                &replay.nonce,
                &replay.anchor,
                false,
            )
            .map_err(|e| Failure::Rejected {
                reason: map_scorer_error(e),
                detail: "ant replay refused",
            })?,
    };

    let ann_hash = format!("{:08x}", outcome.child_ann_hash());
    let recomputed = Recomputed {
        shift: outcome.shift,
        error: outcome.error,
        ann_digest: hex(&outcome.ann_digest),
        child_ann_hash: ann_hash.clone(),
    };

    if !outcome.valid {
        return Ok(Verdict::rejected(
            Reason::NoScore,
            "walk produced no valid rating",
            Some(recomputed),
        ));
    }
    // Fixture replay reports parity and admissibility separately. A fixture
    // below the frame-0 floor is still a valid parity result, but `admissible`
    // is false and it must never be treated as submit-safe.
    if outcome.shift != replay.shift || outcome.error != replay.error {
        return Ok(Verdict::rejected(
            Reason::Internal,
            "recompute diverged from the pinned fixture",
            Some(recomputed),
        ));
    }
    if !replay.ann_hash.is_empty() && ann_hash != replay.ann_hash {
        return Ok(Verdict::rejected(
            Reason::Ann,
            "child ANN hash diverged from the pinned fixture",
            Some(recomputed),
        ));
    }
    let score_ok = request.claimed_score.is_none_or(|v| v == outcome.error);
    let shift_ok = request.claimed_shift.is_none_or(|v| v == outcome.shift);
    let hash_ok = request
        .claimed_ann_hash
        .as_deref()
        .is_none_or(|v| v.eq_ignore_ascii_case(&ann_hash));
    if !(score_ok && shift_ok && hash_ok) {
        return Ok(Verdict::rejected(
            Reason::Claim,
            "claimed value differs",
            Some(recomputed),
        ));
    }

    Ok(Verdict::accepted(recomputed, claimed))
}

pub(crate) fn map_scorer_error(error: glyph_pool_scorer::ScorerError) -> Reason {
    use glyph_pool_scorer::ScorerError::*;
    match error {
        NonCanonicalNonce => Reason::Nonce,
        InvalidParent => Reason::Ann,
        TaskRejected => Reason::TaskData,
        Timeout => Reason::NoScore,
        InvalidArgument => Reason::Schema,
        InvalidConfig => Reason::Internal,
    }
}

struct Parent {
    ann: Vec<u8>,
    shift: u32,
}

struct Replay {
    pubkey: [u8; 32],
    nonce: [u8; 32],
    seed: [u8; 32],
    shift: u32,
    error: u32,
    ann_hash: String,
    anchor: [u8; 32],
    parent: Option<Parent>,
}

fn production_row(dir: &Path, row: usize) -> Result<Replay, Failure> {
    let text =
        std::fs::read_to_string(dir.join("gt_production.csv")).map_err(|_| Failure::Rejected {
            reason: Reason::TaskData,
            detail: "gt_production fixture is missing",
        })?;
    let line = text
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .nth(row)
        .ok_or(Failure::Rejected {
            reason: Reason::FixtureUnknown,
            detail: "production row does not exist",
        })?;
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    Ok(Replay {
        pubkey: parse32(parts[0])?,
        nonce: parse32(parts[1])?,
        seed: parse32(parts[2])?,
        shift: parse_u32(parts[3])?,
        error: parse_u32(parts[4])?,
        ann_hash: String::new(),
        anchor: [0u8; 32],
        parent: None,
    })
}

fn ant_node(dir: &Path, chain: u32, depth: u32, task: &[u8]) -> Result<Replay, Failure> {
    let text = std::fs::read_to_string(dir.join("gt_ant_production.csv")).map_err(|_| {
        Failure::Rejected {
            reason: Reason::TaskData,
            detail: "gt_ant_production fixture is missing",
        }
    })?;
    let mut nodes = Vec::new();
    for line in text.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        let line_chain = parse_u32(parts[0])?;
        if line_chain != chain {
            continue;
        }
        let ann_hash = u32::from_str_radix(parts[8], 16).map_err(|_| Failure::Rejected {
            reason: Reason::Schema,
            detail: "fixture childAnnHash is not hex",
        })?;
        nodes.push((
            parse_u32(parts[1])?,
            parse32(parts[2])?,
            parse32(parts[3])?,
            parse32(parts[4])?,
            parse32(parts[5])?,
            parse_u32(parts[6])?,
            parse_u32(parts[7])?,
            format!("{ann_hash:08x}"),
        ));
    }
    nodes.sort_by_key(|n| n.0);
    let target = nodes
        .iter()
        .find(|n| n.0 == depth)
        .ok_or(Failure::Rejected {
            reason: Reason::FixtureUnknown,
            detail: "chain depth does not exist",
        })?;
    let seed = target.4;
    let mut scorer = Scorer::new(&seed, task, GpConfig::production(), Engine::Scalar)
        .map_err(Failure::Internal)?;
    let (mut parent_ann, _) = scorer.derive_root(&target.1, true);
    let mut parent_shift = 0u32;
    for node in &nodes {
        if node.0 >= depth {
            break;
        }
        let outcome = scorer
            .compute_from_parent(
                &parent_ann,
                parent_shift,
                168,
                &node.1,
                &node.2,
                &node.3,
                true,
            )
            .map_err(|e| Failure::Rejected {
                reason: map_scorer_error(e),
                detail: "fixture replay refused",
            })?;
        parent_ann = outcome
            .ann
            .ok_or_else(|| Failure::Internal("missing ANN".into()))?;
        parent_shift = outcome.shift;
    }
    Ok(Replay {
        pubkey: target.1,
        nonce: target.2,
        seed,
        shift: target.5,
        error: target.6,
        ann_hash: target.7.clone(),
        anchor: target.3,
        parent: Some(Parent {
            ann: parent_ann,
            shift: parent_shift,
        }),
    })
}

fn parse32(value: &str) -> Result<[u8; 32], Failure> {
    decode_hex32(value).ok_or(Failure::Rejected {
        reason: Reason::Schema,
        detail: "fixture field is not 32-byte hex",
    })
}

fn parse_u32(value: &str) -> Result<u32, Failure> {
    value.parse().map_err(|_| Failure::Rejected {
        reason: Reason::Schema,
        detail: "fixture field is not an integer",
    })
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> Service {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/scorer/tests/data");
        Service::new(fixtures, None)
    }

    fn request() -> VerifyRequest {
        VerifyRequest {
            fixture: Some("production:0".to_owned()),
            claimed_score: Some(5258),
            claimed_shift: Some(0),
            claimed_ann_hash: None,
        }
    }

    #[test]
    fn live_request_without_trusted_state_is_not_configured() {
        let request = VerifyRequest {
            fixture: None,
            claimed_score: Some(1),
            claimed_shift: None,
            claimed_ann_hash: None,
        };
        assert!(matches!(
            verify(&service(), &request),
            Err(Failure::NotConfigured)
        ));
    }

    #[test]
    fn production_fixture_accepts_and_checks_the_claim() {
        let ok = verify(&service(), &request()).expect("replay");
        assert_eq!(ok.status, "accepted", "{ok:?}");
        assert_eq!(ok.recomputed.as_ref().unwrap().error, 5258);
        assert_eq!(ok.recomputed.as_ref().unwrap().shift, 0);

        let mut wrong = request();
        wrong.claimed_score = Some(0);
        let rejected = verify(&service(), &wrong).expect("replay");
        assert_eq!(rejected.status, "rejected");
        assert_eq!(rejected.reason, "S_CLAIM");
    }

    #[test]
    fn unknown_fixture_is_rejected() {
        let mut request = request();
        request.fixture = Some("production:999999".to_owned());
        assert!(matches!(
            verify(&service(), &request),
            Err(Failure::Rejected {
                reason: Reason::FixtureUnknown,
                ..
            })
        ));
    }
}
