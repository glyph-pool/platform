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

use std::{collections::HashSet, env, str::FromStr};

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
    /// Best indexed score among the identity's virtual root and root children.
    /// Lower is better; `None` means the tree has no root-scored node yet.
    pub root_score: Option<i64>,
    /// Indexed balance in qus. `None` means the provider did not report one.
    pub balance: Option<i64>,
    /// The identity is in the current focus shortlist. Focus ranks lanes first
    /// but is not a hard filter: when every focus lane is already leased the
    /// remaining lanes stay eligible instead of returning `no_eligible_identity`.
    pub focus: bool,
    /// Leases recorded for this identity in the current epoch, any status.
    pub lease_count: i64,
    /// Creation time of the newest lease in epoch millis; `None` never leased.
    pub last_lease_ms: Option<i64>,
    /// Tree nodes recorded for this identity in the current epoch.
    pub tree_count: i64,
    /// The identity has an accepted child that improved on its parent.
    pub improving: bool,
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

/// Lower indexed root score ranks first; an unknown frontier ranks last.
fn root_score_key(score: Option<i64>) -> i64 {
    score.filter(|value| *value >= 0).unwrap_or(i64::MAX)
}

/// Fairness scope: the focus shortlist when any lane is focused, otherwise
/// every eligible lane. The minimum lease count anchors the bounded
/// chain-continuation allowance.
fn fairness_min_leases(lanes: &[SeatCandidate]) -> i64 {
    let focus_any = lanes.iter().any(|candidate| candidate.lane.focus);
    lanes
        .iter()
        .filter(|candidate| !focus_any || candidate.lane.focus)
        .map(|candidate| candidate.lane.lease_count)
        .min()
        .unwrap_or(0)
}

/// Dynamic seat fairness keys, ordered:
/// 1. identities with zero tree/root attempts,
/// 2. a started chain that can continue through a fresh parent (bounded to one
///    lease behind the least-leased focus lane so it cannot starve the pool),
/// 3. fewest leases in the epoch,
/// 4. least recently leased.
fn fairness_key(candidate: &SeatCandidate, min_leases: i64) -> (i64, i64, i64, i64) {
    let untouched = candidate.lane.tree_count <= 0 && candidate.lane.lease_count <= 0;
    let chain_continuation = candidate.candidate.parent_available
        && candidate.lane.improving
        && candidate.lane.lease_count <= min_leases.saturating_add(1);
    (
        if untouched { 0 } else { 1 },
        if chain_continuation { 0 } else { 1 },
        candidate.lane.lease_count,
        candidate.lane.last_lease_ms.unwrap_or(i64::MIN),
    )
}

fn bootstrap_order(lanes: &[SeatCandidate]) -> Vec<RankedLane> {
    let cutoff = cutoff_position(lanes);
    let min_leases = fairness_min_leases(lanes);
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
                if candidate.lane.focus { 0 } else { 1 },
                if candidate.lane.live { 0 } else { 1 },
                if candidate.candidate.root_available {
                    0
                } else {
                    1
                },
                fairness_key(candidate, min_leases),
                class,
                if candidate.lane.qualified { 1 } else { 0 },
                root_score_key(candidate.lane.root_score),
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
    let min_leases = fairness_min_leases(lanes);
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
                if candidate.lane.focus { 0 } else { 1 },
                if candidate.lane.live { 0 } else { 1 },
                if candidate.candidate.root_available {
                    0
                } else {
                    1
                },
                fairness_key(candidate, min_leases),
                class,
                root_score_key(candidate.lane.root_score),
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
    /// Every candidate parent plateaued; this lease is a fresh root child.
    Reroot,
    /// Every viable parent sat outside the parent-anchor freshness window, so
    /// the lease is a virtual-root child instead of a re-anchored stale parent.
    StaleRoot,
}

impl ParentReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Best => "best",
            Self::Uct => "uct",
            Self::ExploreTopN => "explore_top_n",
            Self::BootstrapRoot => "bootstrap_root",
            Self::Rescue => "rescue",
            Self::Reroot => "reroot",
            Self::StaleRoot => "stale_root",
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

/// Phase bucket that drives L/K arm selection.
///
/// Measured provider policy: `L10/K0` root probes with a bounded `L10/K36`
/// root bootstrap, `L1/K0` chain exploitation, and `L1/K1` probes once a chain
/// has crossed into the high-shift frontier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmPhase {
    Root,
    RootBootstrap,
    Chain,
    Frontier,
}

impl ArmPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::RootBootstrap => "root_bootstrap",
            Self::Chain => "chain",
            Self::Frontier => "frontier",
        }
    }
}

/// Phase-specific L/K arms, read from `SCHEDULER_ARM_*` variables.
///
/// `root_bootstrap_percent` bounds the share of root leases that spend the
/// K-wandering bootstrap arm; the rest use the plain root probe. A
/// `frontier_shift` of zero keeps every parented lease on the chain arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhaseArmConfig {
    pub root: (u8, u8),
    pub root_bootstrap: (u8, u8),
    pub root_bootstrap_percent: u8,
    pub chain: (u8, u8),
    pub frontier: (u8, u8),
    pub frontier_shift: i64,
}

impl Default for PhaseArmConfig {
    fn default() -> Self {
        Self {
            root: (10, 0),
            root_bootstrap: (10, 36),
            root_bootstrap_percent: 20,
            chain: (1, 0),
            frontier: (1, 1),
            frontier_shift: 92,
        }
    }
}

impl PhaseArmConfig {
    /// Bucket one lease by its parent context. Deterministic in `ordinal`, so
    /// the bootstrap share is reproducible without a mutable counter.
    pub fn phase_for(&self, has_parent: bool, parent_shift: Option<u32>, ordinal: u64) -> ArmPhase {
        if !has_parent {
            if self.root_bootstrap_percent > 0
                && ordinal % 100 < u64::from(self.root_bootstrap_percent)
            {
                ArmPhase::RootBootstrap
            } else {
                ArmPhase::Root
            }
        } else if self.frontier_shift > 0
            && parent_shift.is_some_and(|shift| i64::from(shift) >= self.frontier_shift)
        {
            ArmPhase::Frontier
        } else {
            ArmPhase::Chain
        }
    }

    /// Configured `(L, K)` for a phase.
    pub const fn arm(&self, phase: ArmPhase) -> (u8, u8) {
        match phase {
            ArmPhase::Root => self.root,
            ArmPhase::RootBootstrap => self.root_bootstrap,
            ArmPhase::Chain => self.chain,
            ArmPhase::Frontier => self.frontier,
        }
    }
}

/// Knobs for the ant-colony and bandit layer.
///
/// `SchedulerState` starts with the adaptive exploration terms off so the
/// existing deterministic seat/parent policy stays the default; the service
/// configuration enables them from the environment.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AntColonyConfig {
    pub pheromone_min: f64,
    pub pheromone_max: f64,
    pub pheromone_weight: f64,
    /// Wall-clock half-life of a deposited pheromone trace.
    pub pheromone_half_life_secs: i64,
    /// Score-point improvement that doubles a deposit (1 + min(improvement/scale, 1)).
    pub pheromone_scale: i64,
    pub arm_ucb_c: f64,
    /// Tick age with no improvement that counts as a plateau.
    pub plateau_ticks: i64,
    pub archive_bins: usize,
    /// Minimum seconds between persisted arm/pheromone refreshes.
    pub stats_refresh_secs: u64,
}

impl Default for AntColonyConfig {
    fn default() -> Self {
        Self {
            pheromone_min: 0.05,
            pheromone_max: 16.0,
            pheromone_weight: 0.0,
            pheromone_half_life_secs: 21_600,
            pheromone_scale: 1_000,
            arm_ucb_c: 0.0,
            plateau_ticks: 0,
            archive_bins: 6,
            stats_refresh_secs: 60,
        }
    }
}

/// Positive deposit produced by an accepted child that improved on its parent.
/// A non-improvement deposits nothing, so the colony only reinforces paths that
/// actually moved the frontier.
pub fn pheromone_deposit(improvement: i64, scale: i64) -> f64 {
    if improvement <= 0 {
        return 0.0;
    }
    if scale <= 0 {
        return 1.0;
    }
    let scale = scale as f64;
    1.0 + (improvement as f64 / scale).min(1.0)
}

/// Exponential evaporation of one deposit over wall-clock age.
pub fn pheromone_decay(value: f64, age_secs: f64, half_life_secs: f64) -> f64 {
    if value <= 0.0 || !value.is_finite() {
        return 0.0;
    }
    if half_life_secs <= 0.0 {
        return value;
    }
    value * 0.5_f64.powf(age_secs.max(0.0) / half_life_secs)
}

/// Clamp an accumulated trace into `[min, max]`. The floor keeps a small
/// chance for every valid parent, so evaporation cannot freeze the colony.
pub fn clamp_pheromone(value: f64, min: f64, max: f64) -> f64 {
    let max = max.max(min);
    if !value.is_finite() {
        return min;
    }
    value.max(min).min(max)
}

/// Facts for one parent in the UCT/pheromone race.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParentStat {
    pub score: i64,
    pub attempts: i64,
    pub pheromone: f64,
}

/// UCT with an optional pheromone prior.
///
/// Score reward is normalized so the lowest-error parent gets 1.0. Pheromone
/// is normalized across the candidate set and blends in with `weight`; the
/// exploration term still depends on the persisted attempt count, which keeps
/// a single reinforced parent from monopolizing every grant.
pub fn uct_choose(stats: &[ParentStat], exploration: f64, pheromone_weight: f64) -> usize {
    if stats.is_empty() {
        return 0;
    }
    if stats.len() == 1 {
        return 0;
    }
    let weight = pheromone_weight.clamp(0.0, 1.0);
    let total: f64 = stats
        .iter()
        .map(|stat| (stat.attempts.max(0) + 1) as f64)
        .sum();
    let log_total = total.ln().max(0.0);
    let min_score = stats.iter().map(|stat| stat.score).min().unwrap_or(0);
    let max_score = stats.iter().map(|stat| stat.score).max().unwrap_or(0);
    let score_span = (max_score.saturating_sub(min_score)).max(1) as f64;
    let min_pheromone = stats
        .iter()
        .filter(|stat| stat.pheromone.is_finite())
        .map(|stat| stat.pheromone)
        .fold(f64::INFINITY, f64::min);
    let max_pheromone = stats
        .iter()
        .filter(|stat| stat.pheromone.is_finite())
        .map(|stat| stat.pheromone)
        .fold(f64::NEG_INFINITY, f64::max);
    let pheromone_span = if min_pheromone.is_finite() && max_pheromone.is_finite() {
        max_pheromone - min_pheromone
    } else {
        0.0
    };

    let mut best_value = f64::NEG_INFINITY;
    let mut best_position = 0;
    let mut best_score = i64::MAX;
    for (position, stat) in stats.iter().enumerate() {
        let reward = (max_score - stat.score) as f64 / score_span;
        let pheromone = if pheromone_span > f64::EPSILON && stat.pheromone.is_finite() {
            (stat.pheromone - min_pheromone) / pheromone_span
        } else {
            0.0
        };
        let visits = (stat.attempts.max(0) + 1) as f64;
        let value = (1.0 - weight) * reward
            + weight * pheromone
            + exploration.max(0.0) * (log_total / visits).sqrt();
        if value > best_value + f64::EPSILON
            || ((value - best_value).abs() <= f64::EPSILON
                && (stat.score < best_score
                    || (stat.score == best_score && position < best_position)))
        {
            best_value = value;
            best_position = position;
            best_score = stat.score;
        }
    }
    best_position
}

/// One parent's diversity cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveCandidate {
    pub score: i64,
    pub anchor: i64,
    pub depth: i64,
}

/// Quality-diversity archive: keep the best candidate per `(score bin, anchor,
/// depth)` cell, then fill unused capacity in input order.
///
/// The input must already be ranked best-first. The archive prevents the parent
/// shortlist from collapsing onto one region of the tree while still retaining
/// the globally best node.
pub fn diversity_archive(
    candidates: &[ArchiveCandidate],
    capacity: usize,
    bins: usize,
) -> Vec<usize> {
    let capacity = capacity.min(candidates.len());
    if capacity == 0 {
        return Vec::new();
    }
    let bins = bins.clamp(1, 32) as i64;
    let min_score = candidates
        .iter()
        .map(|candidate| candidate.score)
        .min()
        .unwrap_or(0);
    let max_score = candidates
        .iter()
        .map(|candidate| candidate.score)
        .max()
        .unwrap_or(0);
    let span = max_score.saturating_sub(min_score).max(1);
    let mut seen = HashSet::new();
    let mut selected = Vec::with_capacity(capacity);
    for (index, candidate) in candidates.iter().enumerate() {
        let bin = ((candidate.score - min_score) * bins / span).clamp(0, bins - 1);
        if seen.insert((bin, candidate.anchor, candidate.depth)) {
            selected.push(index);
            if selected.len() == capacity {
                return selected;
            }
        }
    }
    for (index, _) in candidates.iter().enumerate() {
        if selected.len() == capacity {
            break;
        }
        if !selected.contains(&index) {
            selected.push(index);
        }
    }
    selected
}

/// Minimal persisted arm statistics: pulls and accumulated reward.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ArmStat {
    pub pulls: u64,
    pub reward_sum: f64,
}

impl ArmStat {
    pub fn mean(self) -> f64 {
        if self.pulls == 0 {
            0.0
        } else {
            self.reward_sum / self.pulls as f64
        }
    }
}

/// UCB1 over bandit arms. Every unpulled arm is tried first (deterministically
/// rotated by `tie_break`); afterwards the arm with the best optimistic mean
/// wins, so a high-reward arm still gets re-tested as its pull count grows.
pub fn arm_ucb_choose(stats: &[ArmStat], exploration: f64, tie_break: u64) -> usize {
    if stats.is_empty() {
        return 0;
    }
    let untried: Vec<usize> = stats
        .iter()
        .enumerate()
        .filter(|(_, stat)| stat.pulls == 0)
        .map(|(index, _)| index)
        .collect();
    if !untried.is_empty() {
        return untried[(tie_break as usize) % untried.len()];
    }
    let total: f64 = stats.iter().map(|stat| stat.pulls as f64).sum();
    let log_total = total.ln().max(0.0);
    let mut best = (f64::NEG_INFINITY, 0usize);
    for (position, stat) in stats.iter().enumerate() {
        let pulls = stat.pulls.max(1) as f64;
        let mean = if stat.reward_sum.is_finite() {
            stat.reward_sum / pulls
        } else {
            0.0
        };
        let value = mean + exploration.max(0.0) * (log_total / pulls).sqrt();
        if value > best.0 + f64::EPSILON {
            best = (value, position);
        }
    }
    best.1
}

/// Parse a persisted `l:k` arm key.
pub fn parse_lk_arm(value: &str) -> Option<(u8, u8)> {
    let (l, k) = value.trim().split_once(':')?;
    let l = l.parse::<u8>().ok()?;
    let k = k.parse::<u8>().ok()?;
    (1..=15).contains(&l).then_some((l, k))
}

/// Plateau detection for smart reroot.
///
/// A parent is abandoned when it has been attempted `plateau_attempts` times.
/// With no attempt budget configured, tick age is the escape: at least two
/// attempts without an improvement for `plateau_ticks` reroots. Tick age never
/// discards a lineage that still has attempts left under an explicit budget,
/// so a stall ages a parent out only after it consumed its budget.
/// Fresh parents (zero or one attempt) are never rerooted. The caller supplies
/// `ticks_since_improvement`; a parent that never improved passes the age since
/// its own acceptance tick, not `None`.
pub fn plateaued(
    attempts: i64,
    plateau_attempts: i64,
    ticks_since_improvement: Option<i64>,
    plateau_ticks: i64,
) -> bool {
    if attempts < 2 {
        return false;
    }
    if plateau_attempts > 0 {
        return attempts >= plateau_attempts;
    }
    matches!(
        ticks_since_improvement,
        Some(ticks) if plateau_ticks > 0 && ticks >= plateau_ticks
    )
}

/// Successive-halving fidelity from attempts and time stalled.
///
/// The nonce budget is a quarter, then a half, then the full range. Tick age
/// without an improvement counts as an extra fidelity step so a parent that
/// stops producing cannot sit on the small-probe rung forever.
pub fn halving_nonce_count(
    full: u64,
    attempts: i64,
    ticks_since_improvement: Option<i64>,
    plateau_ticks: i64,
) -> u64 {
    let full = full.max(1);
    let mut fidelity = attempts.max(0);
    if plateau_ticks > 0 {
        if let Some(ticks) = ticks_since_improvement {
            fidelity += (ticks.max(0) / plateau_ticks).min(2);
        }
    }
    match fidelity {
        0 => (full / 4).max(1),
        1 => (full / 2).max(1),
        _ => full,
    }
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
                root_score: None,
                balance,
                focus: false,
                lease_count: 0,
                last_lease_ms: None,
                tree_count: 0,
                improving: false,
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

    #[test]
    fn root_score_breaks_qualified_seat_ties() {
        let mut lanes = vec![
            lane("deeper", true, Some(10), 100, 1, Some(50), true, true),
            lane("frontier", true, Some(10), 100, 1, Some(50), true, true),
        ];
        lanes[1].lane.root_score = Some(3_800);
        let order = rank_lanes(SeatMode::Incumbent, &lanes);
        assert_eq!(order[0].identity(&lanes), "frontier");
    }

    #[test]
    fn pheromone_deposits_only_for_improvements() {
        assert_eq!(pheromone_deposit(0, 1_000), 0.0);
        assert_eq!(pheromone_deposit(-50, 1_000), 0.0);
        assert_eq!(pheromone_deposit(500, 1_000), 1.5);
        assert_eq!(pheromone_deposit(5_000, 1_000), 2.0);
        assert_eq!(pheromone_deposit(500, 0), 1.0);
    }

    #[test]
    fn pheromone_evaporates_and_keeps_a_minimum() {
        let fresh = pheromone_decay(2.0, 0.0, 3_600.0);
        let half = pheromone_decay(2.0, 3_600.0, 3_600.0);
        assert!((fresh - 2.0).abs() < 1e-9);
        assert!((half - 1.0).abs() < 1e-9);
        assert!(pheromone_decay(2.0, 10_000.0, 3_600.0) < half);
        assert_eq!(clamp_pheromone(0.0, 0.05, 16.0), 0.05);
        assert_eq!(clamp_pheromone(99.0, 0.05, 16.0), 16.0);
    }

    #[test]
    fn uct_blends_pheromone_with_exploration() {
        let stats = [
            ParentStat {
                score: 4_000,
                attempts: 5,
                pheromone: 0.05,
            },
            ParentStat {
                score: 4_000,
                attempts: 5,
                pheromone: 3.0,
            },
        ];
        assert_eq!(uct_choose(&stats, 0.0, 1.0), 1);
        // Without pheromone the tie stays deterministic.
        assert_eq!(uct_choose(&stats, 0.0, 0.0), 0);
        // A large exploration term still respects a much stronger trace.
        assert_eq!(uct_choose(&stats, 0.01, 1.0), 1);
        assert_eq!(uct_choose(&[], 1.0, 1.0), 0);
    }

    #[test]
    fn ucb_tries_unpulled_arms_then_exploits_reward() {
        let all_new = [ArmStat::default(); 3];
        assert_eq!(arm_ucb_choose(&all_new, 0.7, 5), 2);
        let stats = [
            ArmStat {
                pulls: 20,
                reward_sum: 18.0,
            },
            ArmStat {
                pulls: 20,
                reward_sum: 2.0,
            },
            ArmStat::default(),
        ];
        // The unpulled arm is still tried before exploitation.
        assert_eq!(arm_ucb_choose(&stats, 0.7, 0), 2);
        let played = &stats[..2];
        assert_eq!(arm_ucb_choose(played, 0.7, 0), 0);
    }

    #[test]
    fn archive_keeps_distinct_cells_before_duplicates() {
        let candidates = [
            ArchiveCandidate {
                score: 3_800,
                anchor: 1,
                depth: 1,
            },
            ArchiveCandidate {
                score: 3_850,
                anchor: 1,
                depth: 1,
            },
            ArchiveCandidate {
                score: 4_000,
                anchor: 2,
                depth: 1,
            },
            ArchiveCandidate {
                score: 4_100,
                anchor: 1,
                depth: 3,
            },
        ];
        let kept = diversity_archive(&candidates, 3, 4);
        assert_eq!(kept.len(), 3);
        assert!(kept.contains(&0));
        assert!(kept.contains(&2));
        assert!(kept.contains(&3));
        assert!(!kept.contains(&1));
        assert_eq!(diversity_archive(&candidates, 0, 4), Vec::<usize>::new());
    }

    #[test]
    fn plateau_needs_attempts_or_stale_improvement() {
        assert!(!plateaued(1, 2, None, 3_600));
        assert!(plateaued(2, 2, None, 3_600));
        // An explicit attempt budget is the escape: tick age must not discard
        // a lineage that still has attempts left.
        assert!(!plateaued(3, 6, Some(100), 3_600));
        assert!(!plateaued(3, 6, Some(4_000), 3_600));
        assert!(plateaued(6, 6, Some(100), 3_600));
        // Without a budget, tick age still reroots a stalled lineage.
        assert!(plateaued(3, 0, Some(4_000), 3_600));
        assert!(!plateaued(3, 0, None, 0));
    }

    #[test]
    fn focus_outranks_the_mode_class_and_falls_back_when_absent() {
        let mut lanes = vec![
            lane("A", true, Some(1), 900, 9, Some(100), true, true),
            lane("B", false, None, 100, 0, None, true, true),
        ];
        // B is a poor incumbent candidate, but an available focus lane still
        // ranks first.
        lanes[1].lane.focus = true;
        let order = rank_lanes(SeatMode::Incumbent, &lanes);
        assert_eq!(identities(&order, &lanes), vec!["B", "A"]);
        // Once no focus lane is present, the normal mode order decides.
        lanes[1].lane.focus = false;
        let order = rank_lanes(SeatMode::Incumbent, &lanes);
        assert_eq!(identities(&order, &lanes), vec!["A", "B"]);
    }

    #[test]
    fn seat_fairness_prefers_untouched_then_idle_then_a_live_chain() {
        let mut lanes = vec![
            lane("A", true, Some(1), 100, 1, None, true, true),
            lane("B", true, Some(2), 100, 1, None, true, true),
            lane("C", true, Some(3), 100, 1, None, true, true),
            lane("D", true, Some(4), 100, 1, None, true, true),
        ];
        for candidate in &mut lanes {
            candidate.lane.focus = true;
        }
        // B and C each hold one lease; C was leased most recently.
        lanes[1].lane.lease_count = 1;
        lanes[1].lane.tree_count = 1;
        lanes[1].lane.last_lease_ms = Some(1_000);
        lanes[2].lane.lease_count = 1;
        lanes[2].lane.tree_count = 1;
        lanes[2].lane.last_lease_ms = Some(2_000);
        // D has two leases but an improving chain on a fresh parent; it stays
        // within one lease of the minimum, so the chain gets the next turn.
        lanes[3].lane.lease_count = 2;
        lanes[3].lane.tree_count = 1;
        lanes[3].lane.last_lease_ms = Some(3_000);
        lanes[3].lane.improving = true;
        lanes[3].candidate.parent_available = true;

        // A is untouched and must get the next probe before anything else.
        let order = rank_lanes(SeatMode::Incumbent, &lanes);
        assert_eq!(identities(&order, &lanes), vec!["A", "B", "C", "D"]);

        // Once every lane is at least touched, the improving chain can take
        // one turn ahead of plain least-recently-leased rotation.
        lanes[0].lane.lease_count = 1;
        lanes[0].lane.tree_count = 1;
        lanes[0].lane.last_lease_ms = Some(500);
        let order = rank_lanes(SeatMode::Incumbent, &lanes);
        assert_eq!(identities(&order, &lanes), vec!["D", "A", "B", "C"]);
    }

    #[test]
    fn phase_arms_follow_the_measured_root_chain_frontier_policy() {
        let config = PhaseArmConfig::default();
        assert_eq!(config.phase_for(false, None, 0), ArmPhase::RootBootstrap);
        assert_eq!(config.phase_for(false, None, 25), ArmPhase::Root);
        assert_eq!(config.arm(ArmPhase::Root), (10, 0));
        assert_eq!(config.arm(ArmPhase::RootBootstrap), (10, 36));
        assert_eq!(config.phase_for(true, Some(91), 0), ArmPhase::Chain);
        assert_eq!(config.phase_for(true, Some(92), 0), ArmPhase::Frontier);
        assert_eq!(config.arm(ArmPhase::Chain), (1, 0));
        assert_eq!(config.arm(ArmPhase::Frontier), (1, 1));
        // Operators can disable the bootstrap share, move the frontier
        // threshold, or replace any phase arm.
        let custom = PhaseArmConfig {
            root_bootstrap_percent: 0,
            frontier_shift: 5,
            chain: (3, 7),
            ..config
        };
        assert_eq!(custom.phase_for(false, None, 0), ArmPhase::Root);
        assert_eq!(custom.phase_for(true, Some(5), 0), ArmPhase::Frontier);
        assert_eq!(custom.arm(ArmPhase::Chain), (3, 7));
        let no_frontier = PhaseArmConfig {
            frontier_shift: 0,
            ..config
        };
        assert_eq!(no_frontier.phase_for(true, Some(92), 0), ArmPhase::Chain);
    }

    #[test]
    fn successive_halving_uses_attempts_and_stalled_ticks() {
        assert_eq!(halving_nonce_count(512, 0, None, 3_600), 128);
        assert_eq!(halving_nonce_count(512, 1, None, 3_600), 256);
        assert_eq!(halving_nonce_count(512, 2, None, 3_600), 512);
        assert_eq!(halving_nonce_count(512, 0, Some(3_600), 3_600), 256);
        assert_eq!(halving_nonce_count(512, 0, Some(7_200), 3_600), 512);
        assert_eq!(halving_nonce_count(1, 0, None, 3_600), 1);
    }

    #[test]
    fn arm_keys_parse_only_canonical_lk_pairs() {
        assert_eq!(parse_lk_arm("5:128"), Some((5, 128)));
        assert_eq!(parse_lk_arm("0:0"), None);
        assert_eq!(parse_lk_arm("16:8"), None);
        assert_eq!(parse_lk_arm("x:8"), None);
    }
}
