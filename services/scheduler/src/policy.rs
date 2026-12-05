//! Deterministic seat and parent selection policy.
//!
//! The scheduler never explores the whole identity table per lease. It loads a
//! bounded lane snapshot, ranks those lanes with the rules below, and only then
//! fetches the selected identity's parent. Every choice is explainable by a
//! stable reason code so operators can see why a seat or parent was picked.
//!
//! Seat modes:
//! - `bootstrap`: give work to unqualified identities, especially ones just
//!   outside the observed qualification cutoff, so the pool grows seats.
//! - `incumbent`: protect qualified identities and identities with a known
//!   balance first.
//! - `balanced`: alternate between the bootstrap and incumbent orders.
//!
//! Parent selection is intentionally non-greedy: normal leases take the best
//! trustworthy parent, while a deterministic fraction of leases chooses among
//! the top-N parents (and away from the single best) to explore the frontier.
//! The database query still excludes parents at the child cap or with an
//! active child lease.

use std::{env, str::FromStr};

/// A lane is "near cutoff" when its next-epoch position is within this many
/// places of the highest qualified position the current lane set reports.
pub const NEAR_CUTOFF_MARGIN: i64 = 32;
/// Default number of trustworthy parents considered by the explore branch.
pub const DEFAULT_FRONTIER_TOP_N: usize = 4;
/// Default exploration share of leases, in percent.
pub const DEFAULT_EXPLORE_PERCENT: u8 = 0;

/// Seat selection mode, read from `SCHEDULER_SEAT_MODE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SeatMode {
    Bootstrap,
    #[default]
    Incumbent,
    Balanced,
}

impl SeatMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::Incumbent => "incumbent",
            Self::Balanced => "balanced",
        }
    }

    /// Read `SCHEDULER_SEAT_MODE`; unknown or missing values use the default.
    pub fn from_env() -> Self {
        env::var("SCHEDULER_SEAT_MODE")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse().ok())
            .unwrap_or_default()
    }
}

impl FromStr for SeatMode {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "bootstrap" => Ok(Self::Bootstrap),
            "incumbent" => Ok(Self::Incumbent),
            "balanced" => Ok(Self::Balanced),
            _ => Err("expected bootstrap, incumbent or balanced"),
        }
    }
}

/// Input facts for one seat lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneFacts {
    pub identity: String,
    pub qualified: bool,
    pub next_epoch_position: Option<i64>,
    pub effective_bc_score: i64,
    pub priority: i64,
    pub live: bool,
    /// Indexed balance in qus. `None` means the provider did not report one.
    pub balance: Option<i64>,
}

/// Candidate usability facts. A missing root is a fallback, not a crash: the
/// policy still returns every lane so the caller can surface a typed error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CandidateFacts {
    pub root_available: bool,
    pub parent_available: bool,
}

/// One lane plus its current candidate facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatCandidate {
    pub lane: LaneFacts,
    pub candidate: CandidateFacts,
}

/// A ranked lane. `lane` is the index into the input slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RankedLane {
    pub lane: usize,
    pub reason: &'static str,
}

impl RankedLane {
    pub fn identity<'a>(&self, lanes: &'a [SeatCandidate]) -> &'a str {
        &lanes[self.lane].lane.identity
    }
}

/// Rank every input lane according to `mode`.
pub fn rank_lanes(mode: SeatMode, lanes: &[SeatCandidate]) -> Vec<RankedLane> {
    match mode {
        SeatMode::Bootstrap => bootstrap_order(lanes),
        SeatMode::Incumbent => incumbent_order(lanes),
        SeatMode::Balanced => balanced_order(lanes),
    }
}

fn cutoff_position(lanes: &[SeatCandidate]) -> Option<i64> {
    lanes
        .iter()
        .filter(|candidate| candidate.lane.qualified)
        .filter_map(|candidate| candidate.lane.next_epoch_position)
        .filter(|position| *position >= 0)
        .max()
}

fn near_cutoff(candidate: &SeatCandidate, cutoff: Option<i64>) -> bool {
    let Some(position) = candidate
        .lane
        .next_epoch_position
        .filter(|position| *position >= 0)
    else {
        return false;
    };
    match cutoff {
        Some(cutoff) => position.abs_diff(cutoff) <= NEAR_CUTOFF_MARGIN as u64,
        // With no qualified lane to measure against, a positioned non-qualified
        // lane is the only cutoff evidence we have.
        None => !candidate.lane.qualified,
    }
}

fn position_key(position: Option<i64>) -> i64 {
    position.filter(|value| *value >= 0).unwrap_or(i64::MAX)
}

fn bootstrap_order(lanes: &[SeatCandidate]) -> Vec<RankedLane> {
    let cutoff = cutoff_position(lanes);
    let mut ranked: Vec<(_, RankedLane)> = lanes
        .iter()
        .enumerate()
        .map(|(index, candidate)| {
            let near = near_cutoff(candidate, cutoff);
            let (class, reason) = if !candidate.lane.live {
                (9, "bootstrap_not_live")
            } else if !candidate.lane.qualified {
                if near || candidate.lane.next_epoch_position.is_none() {
                    (0, "bootstrap_near_cutoff")
                } else {
                    (1, "bootstrap_unqualified")
                }
            } else if near {
                (2, "bootstrap_qualified_near_cutoff")
            } else {
                (3, "bootstrap_qualified")
            };
            let key = (
                if candidate.lane.live { 0 } else { 1 },
                if candidate.candidate.root_available {
                    0
                } else {
                    1
                },
                class,
                if candidate.lane.qualified { 1 } else { 0 },
                position_key(candidate.lane.next_epoch_position),
                candidate.lane.effective_bc_score.saturating_neg(),
                candidate.lane.priority.saturating_neg(),
                candidate.lane.identity.as_str(),
            );
            (
                key,
                RankedLane {
                    lane: index,
                    reason,
                },
            )
        })
        .collect();
    ranked.sort_by(|left, right| left.0.cmp(&right.0));
    ranked.into_iter().map(|(_, ranked)| ranked).collect()
}

fn incumbent_order(lanes: &[SeatCandidate]) -> Vec<RankedLane> {
    let mut ranked: Vec<(_, RankedLane)> = lanes
        .iter()
        .enumerate()
        .map(|(index, candidate)| {
            let (class, reason) = if !candidate.lane.live {
                (9, "incumbent_not_live")
            } else if candidate.lane.qualified {
                (0, "incumbent_qualified")
            } else if candidate.lane.balance.is_some_and(|balance| balance > 0) {
                (1, "incumbent_active_balance")
            } else if candidate.lane.next_epoch_position.is_some() {
                (2, "incumbent_positioned")
            } else {
                (3, "incumbent_fallback")
            };
            let key = (
                if candidate.lane.live { 0 } else { 1 },
                if candidate.candidate.root_available {
                    0
                } else {
                    1
                },
                class,
                position_key(candidate.lane.next_epoch_position),
                candidate.lane.effective_bc_score.saturating_neg(),
                candidate.lane.priority.saturating_neg(),
                if candidate.candidate.parent_available {
                    0
                } else {
                    1
                },
                candidate.lane.identity.as_str(),
            );
            (
                key,
                RankedLane {
                    lane: index,
                    reason,
                },
            )
        })
        .collect();
    ranked.sort_by(|left, right| left.0.cmp(&right.0));
    ranked.into_iter().map(|(_, ranked)| ranked).collect()
}

fn balanced_order(lanes: &[SeatCandidate]) -> Vec<RankedLane> {
    let bootstrap = bootstrap_order(lanes);
    let incumbent = incumbent_order(lanes);
    let mut used = vec![false; lanes.len()];
    let mut output = Vec::with_capacity(lanes.len());
    let mut bootstrap_index = 0;
    let mut incumbent_index = 0;

    while output.len() < lanes.len() {
        take_next(
            &bootstrap,
            &mut bootstrap_index,
            &mut used,
            &mut output,
            "balanced_bootstrap",
        );
        take_next(
            &incumbent,
            &mut incumbent_index,
            &mut used,
            &mut output,
            "balanced_incumbent",
        );
    }
    output
}

fn take_next(
    order: &[RankedLane],
    cursor: &mut usize,
    used: &mut [bool],
    output: &mut Vec<RankedLane>,
    reason: &'static str,
) {
    while let Some(ranked) = order.get(*cursor) {
        *cursor += 1;
        if used[ranked.lane] {
            continue;
        }
        used[ranked.lane] = true;
        output.push(RankedLane {
            lane: ranked.lane,
            reason,
        });
        return;
    }
}

/// Why a parent was selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentReason {
    /// The single highest-ranked trustworthy parent.
    Best,
    /// UCT selected this parent from persisted visit counts.
    Uct,
    /// A non-best parent from the top-N exploration set.
    ExploreTopN,
    /// No usable tree parent, so the lease is a virtual-root child.
    BootstrapRoot,
    /// The highest-ranked parent failed validation and the next one was used.
    Rescue,
}

impl ParentReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Best => "best",
            Self::Uct => "uct",
            Self::ExploreTopN => "explore_top_n",
            Self::BootstrapRoot => "bootstrap_root",
            Self::Rescue => "rescue",
        }
    }
}

/// Choose the position in a validated top-N parent list.
///
/// `ordinal` is the scheduler's monotonic lease counter. Exploration rotates
/// through the alternatives deterministically, never picking the head of the
/// list, so an explore lease cannot silently become another greedy lease.
pub fn choose_parent(explore: bool, ordinal: u64, candidates: usize) -> (usize, ParentReason) {
    if candidates == 0 {
        return (0, ParentReason::BootstrapRoot);
    }
    if explore && candidates > 1 {
        let stride = candidates - 1;
        return (1 + (ordinal as usize % stride), ParentReason::ExploreTopN);
    }
    (0, ParentReason::Best)
}

/// Validate and clamp `SCHEDULER_FRONTIER_TOP_N`.
pub fn clamp_frontier_top_n(value: usize) -> usize {
    value.clamp(1, 16)
}

/// Validate and clamp `SCHEDULER_EXPLORE_PERCENT`.
pub fn clamp_explore_percent(value: u64) -> u8 {
    value.min(100) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn lane(
        identity: &str,
        qualified: bool,
        position: Option<i64>,
        score: i64,
        priority: i64,
        balance: Option<i64>,
        root: bool,
        parent: bool,
    ) -> SeatCandidate {
        SeatCandidate {
            lane: LaneFacts {
                identity: identity.to_owned(),
                qualified,
                next_epoch_position: position,
                effective_bc_score: score,
                priority,
                live: true,
                balance,
            },
            candidate: CandidateFacts {
                root_available: root,
                parent_available: parent,
            },
        }
    }

    fn identities<'a>(order: &[RankedLane], lanes: &'a [SeatCandidate]) -> Vec<&'a str> {
        order.iter().map(|ranked| ranked.identity(lanes)).collect()
    }

    #[test]
    fn modes_parse_strictly() {
        assert_eq!("bootstrap".parse::<SeatMode>(), Ok(SeatMode::Bootstrap));
        assert_eq!("INCUMBENT".parse::<SeatMode>(), Ok(SeatMode::Incumbent));
        assert_eq!(" Balanced ".parse::<SeatMode>(), Ok(SeatMode::Balanced));
        assert!("near".parse::<SeatMode>().is_err());
    }

    #[test]
    fn bootstrap_prefers_unqualified_near_cutoff_then_qualified() {
        let lanes = vec![
            lane("A", true, Some(32), 900, 9, Some(100), true, true),
            lane("B", false, Some(33), 10, 1, Some(5), true, false),
            lane("C", false, Some(95), 500, 8, None, true, true),
            lane("D", true, Some(5), 700, 5, None, true, false),
        ];
        let order = rank_lanes(SeatMode::Bootstrap, &lanes);
        assert_eq!(identities(&order, &lanes), ["B", "C", "D", "A"]);
        assert_eq!(order[0].reason, "bootstrap_near_cutoff");
        assert_eq!(order[1].reason, "bootstrap_unqualified");
        assert_eq!(order[2].reason, "bootstrap_qualified_near_cutoff");
        assert_eq!(order[3].reason, "bootstrap_qualified_near_cutoff");
    }

    #[test]
    fn incumbent_protects_qualified_then_funded_lanes() {
        let lanes = vec![
            lane("A", false, Some(90), 100, 1, Some(100), true, false),
            lane("B", true, Some(5), 10, 1, None, true, true),
            lane("C", true, Some(8), 500, 9, Some(50), true, false),
            lane("D", false, None, 1_000, 9, None, false, false),
        ];
        let order = rank_lanes(SeatMode::Incumbent, &lanes);
        assert_eq!(identities(&order, &lanes), ["B", "C", "A", "D"]);
        assert_eq!(order[0].reason, "incumbent_qualified");
        assert_eq!(order[1].reason, "incumbent_qualified");
        assert_eq!(order[2].reason, "incumbent_active_balance");
        assert_eq!(order[3].reason, "incumbent_fallback");
    }

    #[test]
    fn balanced_alternates_bootstrap_and_incumbent() {
        let lanes = vec![
            lane("A", true, Some(32), 900, 9, Some(100), true, true),
            lane("B", false, Some(33), 10, 1, Some(5), true, false),
            lane("C", false, Some(95), 500, 8, None, true, true),
            lane("D", true, Some(5), 700, 5, None, true, false),
        ];
        let order = rank_lanes(SeatMode::Balanced, &lanes);
        assert_eq!(identities(&order, &lanes), ["B", "D", "C", "A"]);
        assert_eq!(order[0].reason, "balanced_bootstrap");
        assert_eq!(order[1].reason, "balanced_incumbent");
        assert_eq!(order[2].reason, "balanced_bootstrap");
        assert_eq!(order[3].reason, "balanced_incumbent");
    }

    #[test]
    fn missing_root_and_balance_still_returns_every_lane() {
        let lanes = vec![
            lane("rootless", false, None, 1, 0, None, false, false),
            lane("rooted", true, Some(10), 10, 0, None, true, false),
            lane("cloud", false, Some(11), 5, 0, None, true, false),
        ];
        let order = rank_lanes(SeatMode::Bootstrap, &lanes);
        assert_eq!(order.len(), lanes.len());
        assert_eq!(order.last().unwrap().identity(&lanes), "rootless");
        let incumbent = rank_lanes(SeatMode::Incumbent, &lanes);
        assert_eq!(incumbent.len(), lanes.len());
        assert_eq!(incumbent.last().unwrap().identity(&lanes), "rootless");
    }

    #[test]
    fn parent_choice_is_non_greedy_only_when_exploring() {
        assert_eq!(choose_parent(false, 0, 3), (0, ParentReason::Best));
        assert_eq!(choose_parent(true, 0, 3), (1, ParentReason::ExploreTopN));
        assert_eq!(choose_parent(true, 1, 3), (2, ParentReason::ExploreTopN));
        assert_eq!(choose_parent(true, 2, 3), (1, ParentReason::ExploreTopN));
        assert_eq!(choose_parent(true, 0, 1), (0, ParentReason::Best));
        assert_eq!(choose_parent(true, 0, 0), (0, ParentReason::BootstrapRoot));
        assert_eq!(ParentReason::Rescue.as_str(), "rescue");
    }
}
