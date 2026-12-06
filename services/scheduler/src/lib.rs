//! Scheduler service: internal Phase 1A lease grant.
//!
//! `POST /v1/leases:grant` selects a fresh indexed epoch, a live hosted
//! identity that should mine for the pool and has a virtual root ANN, plus a
//! valid task/anchor pair, and returns a task-bearing lease. It never writes
//! upstream state. Missing data is a typed 404; a scheduler that cannot read
//! its index is a typed 503.

use std::{
    collections::{HashMap, HashSet},
    env,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub mod policy;

pub use policy::{
    clamp_explore_percent, clamp_frontier_top_n, AntColonyConfig, ArmPhase, ParentReason,
    PhaseArmConfig, SeatMode, DEFAULT_EXPLORE_PERCENT, DEFAULT_FRONTIER_TOP_N,
};
use policy::{CandidateFacts, LaneFacts, SeatCandidate};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use glyph_pool_common::{Counter, Metrics};
use glyph_pool_protocol::{
    ErrorResponse, Lease, LeaseGrantRequest, LeasePullResponse, LeaseTask, SearchPlan,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Target samples before the shifted frame: `WINDOW_WIDTH` in the reference
/// walk. A task must carry at least `8760 + shift_limit` target bytes.
pub const WINDOW_WIDTH: usize = 8760;
/// How long an issued lease stays valid, in provider ticks. A multi-nonce
/// batch can take hours on CPU, so the default covers a 512-nonce scan while
/// still staying inside the 15,000-tick anchor freshness window.
pub const LEASE_TTL_TICKS: i64 = 7_200;
/// Default freshness window for the indexed snapshot.
pub const DEFAULT_STALENESS_SECS: u64 = 180;
/// Bound on the assignment rows ranked for one lease. This keeps seat
/// selection bounded instead of scanning every indexed identity per request.
pub const SEAT_LANE_LIMIT: i64 = 64;
/// Bound on the valid parents retained for one selection.
const PARENT_ROW_LIMIT: i64 = 32;
/// Prediction desk row cap.
const PREDICTION_DESK_LIMIT: i64 = 500;
/// Default nonce range for a CPU-only worker. A single CPU walk is roughly
/// three orders of magnitude slower than a GPU batch, so a CPU worker never
/// inherits the GPU budget.
pub const DEFAULT_CPU_NONCE_COUNT: u64 = 16;
/// Hard ceiling on the CPU-only lease range. This is the contract that keeps a
/// misconfigured `LEASE_CPU_NONCE_COUNT` from handing a CPU worker a GPU sweep.
pub const MAX_CPU_NONCE_COUNT: u64 = 32;

/// Scheduler configuration read from the environment.
#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    pub database_url: String,
    pub token: String,
    pub staleness: Duration,
    pub nonce_count: u64,
    pub parent_nonce_count: u64,
    /// Nonce range for a CPU-only worker, capped by [`MAX_CPU_NONCE_COUNT`].
    pub cpu_nonce_count: u64,
    pub nonce_l: Option<u8>,
    pub nonce_k: Option<u8>,
    pub randomize_nonce: bool,
    pub safe_line: Option<i64>,
    pub safe_line_margin: i64,
    pub focus_size: usize,
    pub identity_allowlist: Vec<String>,
    pub root_attempts: i64,
    pub parent_attempts: i64,
    pub parent_score_band: i64,
    pub parent_anchor_fresh_ticks: i64,
    pub parent_anchor_max_ticks: i64,
    pub arms: Vec<(u8, u8)>,
    pub uct_c: f64,
    pub successive_halving: bool,
    pub seed_best_nonce: bool,
    pub lease_ttl_ticks: i64,
    pub seat_mode: SeatMode,
    pub explore_percent: u8,
    pub frontier_top_n: usize,
    pub ant_colony: AntColonyConfig,
    pub phase_arms: bool,
    pub arm_phases: PhaseArmConfig,
}

impl SchedulerConfig {
    /// Read `DATABASE_URL`, `SCHEDULER_TOKEN`, `SCHEDULER_STALENESS_SECS` and
    /// the optional seat/parent policy variables.
    pub fn from_env() -> anyhow::Result<Self> {
        let database_url = env::var("DATABASE_URL")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow::anyhow!("DATABASE_URL is required for the scheduler"))?;
        let token = env::var("SCHEDULER_TOKEN")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow::anyhow!("SCHEDULER_TOKEN is required for the scheduler"))?;
        let staleness = env::var("SCHEDULER_STALENESS_SECS")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or_else(|| Duration::from_secs(DEFAULT_STALENESS_SECS));
        let nonce_count = env::var("LEASE_NONCE_COUNT")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(1)
            .clamp(1, 8192);
        let parent_nonce_count = env::var("LEASE_PARENT_NONCE_COUNT")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(512)
            .clamp(1, 8192);
        let cpu_nonce_count = env::var("LEASE_CPU_NONCE_COUNT")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(DEFAULT_CPU_NONCE_COUNT)
            .clamp(1, MAX_CPU_NONCE_COUNT);
        let nonce_l = env::var("SCHEDULER_NONCE_L")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<u8>().ok())
            .filter(|value| (1..=15).contains(value));
        let nonce_k = env::var("SCHEDULER_NONCE_K")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<u8>().ok());
        // Qiner's ant miner draws L/K per canonical nonce. A lease fixes the
        // nonce prefix, so the pool varies them per lease instead of pinning
        // every walk to the greedy L=lMin/K=0 corner.
        let randomize_nonce = env::var("SCHEDULER_NONCE_PROFILE")
            .ok()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("random"));
        let seed_best_nonce = env::var("SCHEDULER_SEED_BEST_NONCE")
            .ok()
            .is_some_and(|value| matches!(value.trim(), "1" | "true" | "yes"));
        let safe_line = env::var("SCHEDULER_SAFE_LINE")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|value| *value > 0);
        let arms = env::var("SCHEDULER_LK_ARMS")
            .ok()
            .map(|value| {
                value
                    .split(',')
                    .filter_map(|arm| {
                        let (l, k) = arm.trim().split_once(':')?;
                        Some((l.parse::<u8>().ok()?, k.parse::<u8>().ok()?))
                    })
                    .filter(|(l, _)| (1..=15).contains(l))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let uct_c = env::var("SCHEDULER_UCT_C")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<f64>().ok())
            .unwrap_or(0.0)
            .clamp(0.0, 10.0);
        let successive_halving = env::var("SCHEDULER_SUCCESSIVE_HALVING")
            .ok()
            .is_some_and(|value| matches!(value.trim(), "1" | "true" | "yes"));
        let parent_score_band = env::var("SCHEDULER_PARENT_SCORE_BAND")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(8760)
            .clamp(0, 8760);
        // Live evidence: the top identity chains parent->child at adjacent
        // ticks (max anchor lag 1,688), while stale grants sat ~9,000-10,000
        // ticks behind and never produced a child. Prefer the closest-to-tip
        // parents first, widen to the hard bound, then grant a virtual root.
        let parent_anchor_fresh_ticks =
            env_i64("SCHEDULER_PARENT_ANCHOR_FRESH_TICKS", 500, 0, 1_000_000);
        let parent_anchor_max_ticks =
            env_i64("SCHEDULER_PARENT_ANCHOR_MAX_TICKS", 1_688, 0, 1_000_000)
                .max(parent_anchor_fresh_ticks);
        let identity_allowlist = env::var("SCHEDULER_IDENTITY_ALLOWLIST")
            .ok()
            .map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|identity| !identity.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let root_attempts = env::var("SCHEDULER_ROOT_ATTEMPTS")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(8)
            .clamp(1, 1000);
        let parent_attempts = env::var("SCHEDULER_PARENT_ATTEMPTS")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(0)
            .clamp(0, 1000);
        let safe_line_margin = env::var("SCHEDULER_SAFE_LINE_MARGIN")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(196)
            .clamp(0, 10_000);
        let focus_size = env::var("SCHEDULER_FOCUS_SIZE")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(3)
            .clamp(0, 225);
        let lease_ttl_ticks = env::var("LEASE_TTL_TICKS")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(LEASE_TTL_TICKS)
            .clamp(120, 20_000);
        let seat_mode = SeatMode::from_env();
        let explore_percent = env::var("SCHEDULER_EXPLORE_PERCENT")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<u64>().ok())
            .map(clamp_explore_percent)
            .unwrap_or(DEFAULT_EXPLORE_PERCENT);
        let frontier_top_n = env::var("SCHEDULER_FRONTIER_TOP_N")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .and_then(|value| value.parse::<usize>().ok())
            .map(clamp_frontier_top_n)
            .unwrap_or(DEFAULT_FRONTIER_TOP_N);
        let ant_colony = AntColonyConfig {
            pheromone_min: env_f64("SCHEDULER_PHEROMONE_MIN", 0.05, 0.0, 1.0),
            pheromone_max: env_f64("SCHEDULER_PHEROMONE_MAX", 16.0, 1.0, 1_000.0),
            pheromone_weight: env_f64("SCHEDULER_PHEROMONE_WEIGHT", 0.4, 0.0, 1.0),
            pheromone_half_life_secs: env_i64(
                "SCHEDULER_PHEROMONE_HALF_LIFE_SECS",
                21_600,
                60,
                864_000,
            ),
            pheromone_scale: env_i64("SCHEDULER_PHEROMONE_SCALE", 1_000, 1, 1_000_000),
            arm_ucb_c: env_f64("SCHEDULER_ARM_UCB_C", 0.7, 0.0, 10.0),
            plateau_ticks: env_i64("SCHEDULER_PLATEAU_TICKS", 3_600, 0, 1_000_000),
            archive_bins: env_i64("SCHEDULER_ARCHIVE_BINS", 6, 1, 32) as usize,
            stats_refresh_secs: env_i64("SCHEDULER_STATS_REFRESH_SECS", 60, 0, 3_600) as u64,
        };
        // Phase-specific L/K policy measured from the provider's top identity.
        // An explicit `SCHEDULER_LK_ARMS` portfolio still overrides it.
        let phase_arms = env::var("SCHEDULER_PHASE_ARMS")
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .map(|value| !matches!(value.as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(true);
        let arm_phases = PhaseArmConfig {
            root: env_arm("SCHEDULER_ARM_ROOT", (10, 0)),
            root_bootstrap: env_arm("SCHEDULER_ARM_ROOT_BOOTSTRAP", (10, 36)),
            root_bootstrap_percent: env_i64("SCHEDULER_ROOT_BOOTSTRAP_PERCENT", 20, 0, 100) as u8,
            chain: env_arm("SCHEDULER_ARM_CHAIN", (1, 0)),
            frontier: env_arm("SCHEDULER_ARM_FRONTIER", (1, 1)),
            frontier_shift: env_i64("SCHEDULER_FRONTIER_SHIFT", 92, 0, 100_000),
        };
        Ok(Self {
            database_url,
            token,
            staleness,
            nonce_count,
            parent_nonce_count,
            cpu_nonce_count,
            nonce_l,
            nonce_k,
            randomize_nonce,
            safe_line,
            safe_line_margin,
            focus_size,
            identity_allowlist,
            root_attempts,
            parent_attempts,
            parent_score_band,
            parent_anchor_fresh_ticks,
            parent_anchor_max_ticks,
            arms,
            uct_c,
            successive_halving,
            seed_best_nonce,
            lease_ttl_ticks,
            seat_mode,
            explore_percent,
            frontier_top_n,
            ant_colony,
            phase_arms,
            arm_phases,
        })
    }
}

fn env_arm(name: &str, default: (u8, u8)) -> (u8, u8) {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .and_then(|value| {
            let (l, k) = value.split_once(':')?;
            let l = l.trim().parse::<u8>().ok()?;
            let k = k.trim().parse::<u8>().ok()?;
            (1..=15).contains(&l).then_some((l, k))
        })
        .unwrap_or(default)
}

fn env_f64(name: &str, default: f64, min: f64, max: f64) -> f64 {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite())
        .map(|value| value.clamp(min, max))
        .unwrap_or(default)
}

fn env_i64(name: &str, default: i64, min: i64, max: i64) -> i64 {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse::<i64>().ok())
        .map(|value| value.clamp(min, max))
        .unwrap_or(default)
}

/// Cloneable scheduler state.
#[derive(Clone)]
pub struct SchedulerState {
    pool: PgPool,
    token: Arc<str>,
    staleness: Duration,
    nonce_count: u64,
    parent_nonce_count: u64,
    cpu_nonce_count: u64,
    nonce_l: Option<u8>,
    nonce_k: Option<u8>,
    randomize_nonce: bool,
    safe_line: Option<i64>,
    safe_line_margin: i64,
    focus_size: usize,
    identity_allowlist: Vec<String>,
    root_attempts: i64,
    parent_attempts: i64,
    parent_score_band: i64,
    parent_anchor_fresh_ticks: i64,
    parent_anchor_max_ticks: i64,
    arms: Vec<(u8, u8)>,
    uct_c: f64,
    successive_halving: bool,
    seed_best_nonce: bool,
    lease_ttl_ticks: i64,
    draining: bool,
    seat_mode: SeatMode,
    explore_percent: u8,
    frontier_top_n: usize,
    ant_colony: AntColonyConfig,
    phase_arms: bool,
    arm_phases: PhaseArmConfig,
    last_stats_refresh: Arc<Mutex<Option<Instant>>>,
    last_selection: Arc<Mutex<Option<Value>>>,
    counter: Arc<AtomicU64>,
    granted: Counter,
    rejected: Counter,
}

impl SchedulerState {
    /// Create state backed by `pool` and register its counters on `metrics`.
    pub fn new(
        pool: PgPool,
        token: impl Into<String>,
        staleness: Duration,
        metrics: &Metrics,
    ) -> Self {
        Self {
            pool,
            token: Arc::from(token.into().into_boxed_str()),
            staleness,
            nonce_count: 1,
            parent_nonce_count: 1,
            cpu_nonce_count: DEFAULT_CPU_NONCE_COUNT,
            nonce_l: None,
            nonce_k: None,
            randomize_nonce: false,
            safe_line: None,
            safe_line_margin: 196,
            focus_size: 0,
            identity_allowlist: Vec::new(),
            root_attempts: 0,
            parent_attempts: 0,
            parent_score_band: 8760,
            parent_anchor_fresh_ticks: 500,
            parent_anchor_max_ticks: 1_688,
            arms: Vec::new(),
            uct_c: 0.0,
            successive_halving: false,
            seed_best_nonce: false,
            lease_ttl_ticks: LEASE_TTL_TICKS,
            draining: std::env::var("SCHEDULER_DRAIN")
                .ok()
                .is_some_and(|value| matches!(value.trim(), "1" | "true" | "yes")),
            seat_mode: SeatMode::default(),
            explore_percent: DEFAULT_EXPLORE_PERCENT,
            frontier_top_n: DEFAULT_FRONTIER_TOP_N,
            ant_colony: AntColonyConfig::default(),
            phase_arms: true,
            arm_phases: PhaseArmConfig::default(),
            last_stats_refresh: Arc::new(Mutex::new(None)),
            last_selection: Arc::new(Mutex::new(None)),
            counter: Arc::new(AtomicU64::new(0)),
            granted: metrics.counter("scheduler_leases_granted"),
            rejected: metrics.counter("scheduler_leases_rejected"),
        }
    }

    /// Set the number of nonces a lease authorises. The worker may pick any
    /// offset in `[0, nonce_count)` from the base nonce.
    pub fn with_parent_nonce_count(mut self, parent_nonce_count: u64) -> Self {
        self.parent_nonce_count = parent_nonce_count.clamp(1, 8192);
        self
    }

    pub fn with_identity_allowlist(mut self, allowlist: Vec<String>) -> Self {
        self.identity_allowlist = allowlist;
        self
    }

    pub fn with_nonce_count(mut self, nonce_count: u64) -> Self {
        self.nonce_count = nonce_count.clamp(1, 8192);
        self.parent_nonce_count = self.nonce_count;
        self
    }

    /// Set the nonce range granted to a CPU-only worker. Never exceeds
    /// [`MAX_CPU_NONCE_COUNT`].
    pub fn with_cpu_nonce_count(mut self, cpu_nonce_count: u64) -> Self {
        self.cpu_nonce_count = cpu_nonce_count.clamp(1, MAX_CPU_NONCE_COUNT);
        self
    }

    pub fn with_nonce_profile(
        mut self,
        nonce_l: Option<u8>,
        nonce_k: Option<u8>,
        randomize: bool,
    ) -> Self {
        self.nonce_l = nonce_l;
        self.nonce_k = nonce_k;
        self.randomize_nonce = randomize;
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_focus(
        mut self,
        safe_line: Option<i64>,
        safe_line_margin: i64,
        focus_size: usize,
        root_attempts: i64,
        parent_attempts: i64,
        parent_score_band: i64,
        arms: Vec<(u8, u8)>,
        uct_c: f64,
        successive_halving: bool,
        seed_best_nonce: bool,
    ) -> Self {
        self.safe_line = safe_line;
        self.safe_line_margin = safe_line_margin.clamp(0, 10_000);
        self.focus_size = focus_size.clamp(0, 225);
        self.root_attempts = root_attempts.clamp(1, 1000);
        self.parent_attempts = parent_attempts.clamp(0, 1000);
        self.parent_score_band = parent_score_band.clamp(0, 8760);
        self.arms = arms;
        self.uct_c = uct_c.clamp(0.0, 10.0);
        self.successive_halving = successive_halving;
        self.seed_best_nonce = seed_best_nonce;
        self
    }

    /// Set the parent-anchor freshness preference. `fresh_ticks` is the strong
    /// first window; `max_ticks` is the hard bound used only when no viable
    /// parent fits the first window. With both zero the preference is disabled;
    /// when nothing fits the hard bound the lease becomes a virtual root.
    pub fn with_parent_freshness(mut self, fresh_ticks: i64, max_ticks: i64) -> Self {
        self.parent_anchor_fresh_ticks = fresh_ticks.clamp(0, 1_000_000);
        self.parent_anchor_max_ticks = max_ticks
            .clamp(0, 1_000_000)
            .max(self.parent_anchor_fresh_ticks);
        self
    }

    pub fn with_lease_ttl_ticks(mut self, lease_ttl_ticks: i64) -> Self {
        self.lease_ttl_ticks = lease_ttl_ticks.clamp(120, 20_000);
        self
    }

    /// Set the deterministic seat/parent exploration policy.
    pub fn with_seat_policy(
        mut self,
        seat_mode: SeatMode,
        explore_percent: u8,
        frontier_top_n: usize,
    ) -> Self {
        self.seat_mode = seat_mode;
        self.explore_percent = explore_percent.min(100);
        self.frontier_top_n = clamp_frontier_top_n(frontier_top_n);
        self
    }

    /// Set the ant-colony / bandit layer. Weights are clamped so a bad
    /// environment value cannot invert the score reward or the trace floor.
    pub fn with_ant_colony(mut self, ant_colony: AntColonyConfig) -> Self {
        let pheromone_min = ant_colony.pheromone_min.clamp(0.0, 1.0);
        self.ant_colony = AntColonyConfig {
            pheromone_min,
            pheromone_max: ant_colony.pheromone_max.max(pheromone_min),
            pheromone_weight: ant_colony.pheromone_weight.clamp(0.0, 1.0),
            pheromone_half_life_secs: ant_colony.pheromone_half_life_secs.max(1),
            pheromone_scale: ant_colony.pheromone_scale.max(1),
            arm_ucb_c: ant_colony.arm_ucb_c.max(0.0),
            plateau_ticks: ant_colony.plateau_ticks.max(0),
            archive_bins: ant_colony.archive_bins.clamp(1, 32),
            stats_refresh_secs: ant_colony.stats_refresh_secs,
        };
        self
    }

    /// Enable phase-specific L/K arm selection. An explicit `arms` portfolio
    /// set through [`Self::with_focus`] still overrides the phase policy.
    pub fn with_phase_arms(mut self, enabled: bool, arm_phases: PhaseArmConfig) -> Self {
        self.phase_arms = enabled;
        self.arm_phases = arm_phases;
        self
    }

    fn explore_this_lease(&self, ordinal: u64) -> bool {
        self.explore_percent > 0 && ordinal % 100 < u64::from(self.explore_percent)
    }

    /// Rate-limit the persisted arm/pheromone refresh. The flag is set before
    /// the query runs, so a failing migration cannot turn every grant into a
    /// 503 or a retry storm.
    fn stats_refresh_due(&self) -> bool {
        if self.ant_colony.stats_refresh_secs == 0 {
            return false;
        }
        let Ok(mut last) = self.last_stats_refresh.lock() else {
            return false;
        };
        let due = last.is_none_or(|at: Instant| {
            at.elapsed() >= Duration::from_secs(self.ant_colony.stats_refresh_secs)
        });
        if due {
            *last = Some(Instant::now());
        }
        due
    }
}

/// Build the scheduler router. Standard health routes are added by
/// [`glyph_pool_common::serve_with_metrics`].
pub fn router(state: SchedulerState) -> Router {
    Router::new()
        .route("/v1/scheduler/status", get(status))
        .route("/v1/scheduler/predictions", get(predictions))
        .route("/v1/leases:grant", post(grant))
        .with_state(state)
}

async fn status(State(state): State<SchedulerState>) -> Json<Value> {
    let last_selection = state
        .last_selection
        .lock()
        .ok()
        .and_then(|selection| selection.clone());
    Json(json!({
        "status": "ok",
        "service": "scheduler",
        "draining": state.draining,
        "nonce_count": state.nonce_count,
        "capability_budgets": {
            "cpu_nonce_count": state.cpu_nonce_count,
            "gpu_nonce_count": state.nonce_count,
            "gpu_parent_nonce_count": state.parent_nonce_count,
        },
        "lease_ttl_ticks": state.lease_ttl_ticks,
        "seat_mode": state.seat_mode.as_str(),
        "explore_percent": state.explore_percent,
        "frontier_top_n": state.frontier_top_n,
        "root_attempts": state.root_attempts,
        "parent_attempts": state.parent_attempts,
        "parent_score_band": state.parent_score_band,
        "parent_anchor_fresh_ticks": state.parent_anchor_fresh_ticks,
        "parent_anchor_max_ticks": state.parent_anchor_max_ticks,
        "focus_size": state.focus_size,
        "allowlist_size": state.identity_allowlist.len(),
        "ant_colony": {
            "pheromone_min": state.ant_colony.pheromone_min,
            "pheromone_weight": state.ant_colony.pheromone_weight,
            "pheromone_half_life_secs": state.ant_colony.pheromone_half_life_secs,
            "arm_ucb_c": state.ant_colony.arm_ucb_c,
            "plateau_ticks": state.ant_colony.plateau_ticks,
            "archive_bins": state.ant_colony.archive_bins,
        },
        "phase_arms": {
            "enabled": state.phase_arms,
            "root": format!("{}:{}", state.arm_phases.root.0, state.arm_phases.root.1),
            "root_bootstrap": format!(
                "{}:{}",
                state.arm_phases.root_bootstrap.0, state.arm_phases.root_bootstrap.1
            ),
            "root_bootstrap_percent": state.arm_phases.root_bootstrap_percent,
            "chain": format!("{}:{}", state.arm_phases.chain.0, state.arm_phases.chain.1),
            "frontier": format!(
                "{}:{}",
                state.arm_phases.frontier.0, state.arm_phases.frontier.1
            ),
            "frontier_shift": state.arm_phases.frontier_shift,
        },
        "last_selection": last_selection,
    }))
}

async fn predictions(State(state): State<SchedulerState>) -> Response {
    match load_predictions(&state).await {
        Ok(body) => (StatusCode::OK, Json(body)).into_response(),
        Err(error) => api_error(error.status, error.code),
    }
}

async fn load_predictions(state: &SchedulerState) -> Result<Value, GrantError> {
    let context = load_context(state).await?;
    let rows = sqlx::query(
        "SELECT p.identity, p.qualified, p.next_epoch_position, p.observed_tick,
                p.fetched_at, p.raw,
                a.live AS assignment_live,
                a.should_mine_for AS assignment_should_mine_for,
                a.qualified AS assignment_qualified,
                a.next_epoch_position AS assignment_position,
                b.balance_qu::text AS balance_text
           FROM prediction_identities p
           LEFT JOIN pool_assignments a
             ON a.epoch = p.epoch AND a.identity = p.identity
           LEFT JOIN identity_balances b
             ON b.epoch = p.epoch AND b.identity = p.identity
          WHERE p.epoch = $1
          ORDER BY p.identity
          LIMIT $2",
    )
    .bind(context.epoch)
    .bind(PREDICTION_DESK_LIMIT)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;

    let freshness_window = context.freshness_window.max(0);
    let min_observed = context.tick.saturating_sub(freshness_window);
    let mut identities = Vec::with_capacity(rows.len());
    let mut stale_count = 0_u64;
    let mut required_count = 0_u64;
    for row in rows {
        let identity: String = row.try_get("identity").map_err(db_error)?;
        let prediction_qualified: bool = row.try_get("qualified").map_err(db_error)?;
        let prediction_position: Option<i64> =
            row.try_get("next_epoch_position").map_err(db_error)?;
        let observed_tick: Option<i64> = row.try_get("observed_tick").map_err(db_error)?;
        let fetched_at: DateTime<Utc> = row.try_get("fetched_at").map_err(db_error)?;
        let raw: Value = row.try_get("raw").map_err(db_error)?;
        let assignment_live: Option<bool> = row.try_get("assignment_live").map_err(db_error)?;
        let assignment_should_mine_for: Option<bool> = row
            .try_get("assignment_should_mine_for")
            .map_err(db_error)?;
        let assignment_qualified: Option<bool> =
            row.try_get("assignment_qualified").map_err(db_error)?;
        let assignment_position: Option<i64> =
            row.try_get("assignment_position").map_err(db_error)?;
        let balance = row
            .try_get::<Option<String>, _>("balance_text")
            .map_err(db_error)?
            .and_then(|value| value.parse::<i64>().ok());

        // The scheduler ignores a stale prediction and falls back to the
        // assignment snapshot. The desk exposes the same effective facts.
        let fresh = observed_tick.is_some_and(|tick| tick >= min_observed && tick <= context.tick);
        if !fresh {
            stale_count += 1;
        }
        let effective_qualified = if fresh {
            prediction_qualified
        } else {
            assignment_qualified.unwrap_or(false)
        };
        let effective_position = if fresh {
            prediction_position
        } else {
            assignment_position
        };
        let prediction_required = !fresh || !effective_qualified || effective_position.is_none();
        if prediction_required {
            required_count += 1;
        }
        let deadline_tick = observed_tick.map(|tick| tick.saturating_add(freshness_window));
        let best_shift = raw_i64(&raw, "bestShift");
        let best_error = raw_i64(&raw, "bestError");
        let best_tick = raw_i64(&raw, "bestTick");
        let solution_tick = raw_i64(&raw, "solutionTick");
        let solution_index = raw_i64(&raw, "solutionIndexInTick");
        let last_accepted_anchor = solution_tick.map_or(Value::Null, |tick| {
            json!({
                "tick": tick,
                "index": solution_index,
                "source": "prediction_identities.raw.solutionTick",
            })
        });

        identities.push(json!({
            "identity": identity,
            "qualified": effective_qualified,
            "next_epoch_position": effective_position,
            "prediction": {
                "qualified": prediction_qualified,
                "next_epoch_position": prediction_position,
                "observed_tick": observed_tick,
                "fresh": fresh,
            },
            "assignment": {
                "live": assignment_live,
                "should_mine_for": assignment_should_mine_for,
                "qualified": assignment_qualified,
                "next_epoch_position": assignment_position,
                "balance_qu": balance,
            },
            "prediction_required": prediction_required,
            "deadline_tick": deadline_tick,
            "deadline_source": if deadline_tick.is_some() {
                "observed_tick_plus_freshness_window"
            } else {
                "unavailable"
            },
            "best_shift": best_shift,
            "best_error": best_error,
            "best_tick": best_tick,
            "last_accepted_anchor": last_accepted_anchor,
            "updated_at": raw.get("updatedAt").cloned().unwrap_or(Value::Null),
            "fetched_at": fetched_at,
            "answers_history": Value::Null,
            "answers_history_available": false,
        }));
    }

    Ok(json!({
        "status": "ok",
        "service": "scheduler",
        "epoch": context.epoch,
        "tick": context.tick,
        "freshness_window": freshness_window,
        "seat_mode": state.seat_mode.as_str(),
        "feed": {
            "present": !identities.is_empty(),
            "count": identities.len(),
            "stale": stale_count,
            "prediction_required": required_count,
        },
        "identities": identities,
        "limitations": [
            "answers_history_is_not_indexed",
            "deadline_is_indexed_prediction_freshness_not_a_provider_due_time",
        ],
    }))
}

fn raw_i64(raw: &Value, key: &str) -> Option<i64> {
    raw.get(key).and_then(Value::as_i64)
}

async fn grant(
    State(state): State<SchedulerState>,
    headers: HeaderMap,
    Json(payload): Json<LeaseGrantRequest>,
) -> Response {
    if !authorized(&state, &headers) {
        return api_error(StatusCode::UNAUTHORIZED, "invalid_scheduler_token");
    }
    if state.draining {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "scheduler_draining");
    }
    let worker_id = payload.worker_id.trim();
    if worker_id.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "invalid_worker_id");
    }

    match reserve_and_select(&state, worker_id).await {
        Ok(SelectedLease {
            lease,
            parent_reason,
            seat_reason,
            arm_phase,
            worker,
        }) => {
            state.granted.inc();
            let search_plan = lease
                .task
                .as_ref()
                .and_then(|task| task.search_plan.as_ref());
            let record = json!({
                "worker_id": worker_id,
                "device_mode": worker.device_mode,
                "cpu_threads": worker.cpu_threads,
                "gpu_count": worker.gpu_count,
                "nonce_count": lease.nonce_count,
                "identity": lease.identity,
                "parent_tick": lease.parent_tick,
                "anchor_tick": lease.anchor_tick,
                "parent_index": if matches!(
                    parent_reason,
                    ParentReason::BootstrapRoot | ParentReason::Reroot | ParentReason::StaleRoot
                ) {
                    Value::Null
                } else {
                    json!(lease.parent_index)
                },
                "parent_reason": parent_reason.as_str(),
                "seat_reason": seat_reason,
                "seat_mode": state.seat_mode.as_str(),
                "arm_phase": arm_phase.as_str(),
                "phase": search_plan.map(|plan| plan.phase.clone()),
                "attempts": search_plan.map(|plan| plan.attempts),
                "reroot": search_plan.map(|plan| plan.reroot),
                "arm_l": search_plan.map(|plan| plan.arm_l),
                "arm_k": search_plan.map(|plan| plan.arm_k),
            });
            if let Ok(mut selection) = state.last_selection.lock() {
                *selection = Some(record);
            }
            tracing::info!(
                %worker_id,
                lease_id = %lease.lease_id,
                epoch = lease.epoch,
                parent_reason = parent_reason.as_str(),
                seat_reason,
                "lease granted"
            );
            let mut body = match serde_json::to_value(LeasePullResponse { lease }) {
                Ok(body) => body,
                Err(error) => {
                    tracing::error!(%error, "lease response could not be serialized");
                    return api_error(StatusCode::INTERNAL_SERVER_ERROR, "lease_serialize_failed");
                }
            };
            // Extra internal fields are ignored by the gateway's typed
            // deserializer but make the scheduler response self-explanatory.
            if let Some(lease) = body.get_mut("lease").and_then(Value::as_object_mut) {
                lease.insert("parent_reason".to_owned(), json!(parent_reason.as_str()));
                lease.insert("seat_reason".to_owned(), json!(seat_reason));
            }
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(error) => {
            state.rejected.inc();
            api_error(error.status, error.code)
        }
    }
}

fn authorized(state: &SchedulerState, headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_bearer_token)
        .is_some_and(|token| token == &*state.token)
}

fn parse_bearer_token(value: &str) -> Option<&str> {
    let mut parts = value.split_whitespace();
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    parts.next().filter(|token| !token.is_empty())
}

struct GrantError {
    status: StatusCode,
    code: &'static str,
}

fn miss(status: StatusCode, code: &'static str) -> GrantError {
    GrantError { status, code }
}

fn db_error(error: sqlx::Error) -> GrantError {
    tracing::warn!(%error, "scheduler index query failed");
    miss(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
}

struct ContextRow {
    epoch: i64,
    tick: i64,
    solution_threshold: i64,
    advance_threshold: i64,
    population_threshold: i64,
    spectrum_digest: String,
    nonce_rules: Value,
    freshness_window: i64,
    max_children_per_parent: i64,
}

/// A verified indexed tree node usable as the new lease's parent.
#[derive(Clone)]
struct ParentNode {
    tick: i64,
    index: i64,
    anchor_tick: i64,
    depth: i64,
    ann: String,
    shift: u32,
    score: u32,
    attempts: i64,
    pheromone: f64,
    last_improvement_tick: Option<i64>,
}

/// Worker capability relevant to lease sizing. Missing rows and rows without
/// a valid mode are `unknown` and keep the configured GPU budgets, so a worker
/// registered before capability reporting existed behaves exactly as before.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkerCapability {
    device_mode: &'static str,
    cpu_threads: i64,
    gpu_count: i64,
}

impl WorkerCapability {
    fn unknown() -> Self {
        Self {
            device_mode: "unknown",
            cpu_threads: 0,
            gpu_count: 0,
        }
    }

    fn from_row(device_mode: &str, cpu_threads: i64, gpu_count: i64) -> Self {
        let mode = match device_mode.trim().to_ascii_lowercase().as_str() {
            "cpu" => "cpu",
            "gpu" => "gpu",
            "both" => "both",
            _ => "unknown",
        };
        Self {
            device_mode: mode,
            cpu_threads: cpu_threads.max(0),
            gpu_count: gpu_count.max(0),
        }
    }

    fn cpu_only(&self) -> bool {
        self.device_mode == "cpu"
    }

    /// Root and parent nonce ranges for this worker. A CPU-only worker gets
    /// the small CPU budget for both; every other class keeps the configured
    /// GPU budgets.
    fn budgets(&self, state: &SchedulerState) -> (u64, u64) {
        if self.cpu_only() {
            (state.cpu_nonce_count, state.cpu_nonce_count)
        } else {
            (state.nonce_count, state.parent_nonce_count)
        }
    }
}

/// Read the capability the gateway persisted at registration. A missing row, a
/// pre-migration schema, or an unreadable row all fall back to `unknown`; lease
/// sizing must never fail a grant.
async fn load_worker_capability(state: &SchedulerState, worker_id: &str) -> WorkerCapability {
    let row = sqlx::query(
        "SELECT device_mode, cpu_threads, gpu_count
           FROM workers
          WHERE worker_id = $1",
    )
    .bind(worker_id)
    .fetch_optional(&state.pool)
    .await;
    match row {
        Ok(Some(row)) => {
            let device_mode: Option<String> = row.try_get("device_mode").ok();
            let cpu_threads: Option<i32> = row.try_get("cpu_threads").ok();
            let gpu_count: Option<i32> = row.try_get("gpu_count").ok();
            WorkerCapability::from_row(
                device_mode.as_deref().unwrap_or_default(),
                cpu_threads.unwrap_or(0) as i64,
                gpu_count.unwrap_or(0) as i64,
            )
        }
        Ok(None) => WorkerCapability::unknown(),
        Err(error) => {
            tracing::debug!(
                %error,
                %worker_id,
                "worker capability unavailable; using GPU lease budgets"
            );
            WorkerCapability::unknown()
        }
    }
}

struct SelectedLease {
    lease: Lease,
    parent_reason: ParentReason,
    seat_reason: &'static str,
    arm_phase: ArmPhase,
    worker: WorkerCapability,
}

struct SeatSelection {
    identity: String,
    public_key: [u8; 32],
    best_nonce: Option<[u8; 32]>,
    reason: &'static str,
}

async fn reserve_and_select(
    state: &SchedulerState,
    worker_id: &str,
) -> Result<SelectedLease, GrantError> {
    let mut tx = state.pool.begin().await.map_err(db_error)?;
    // All grant paths serialize here. The lock is transaction-scoped, so a
    // scheduler crash cannot leave it held; it only protects selection and the
    // reservation insert against concurrent grants.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('glyph_pool_lease_grant'))")
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;

    let tick: Option<i64> =
        sqlx::query_scalar("SELECT tick FROM epoch_contexts ORDER BY epoch DESC LIMIT 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
    let tick = tick.unwrap_or(0);
    sqlx::query(
        "UPDATE leases
            SET status = 'expired'
          WHERE status IN ('issued', 'active', 'submitted')
            AND expires_at_tick <= $1",
    )
    .bind(tick)
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    sqlx::query("DELETE FROM lease_reservations WHERE expires_at_tick <= $1")
        .bind(tick)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;

    let worker = load_worker_capability(state, worker_id).await;
    let selected = select_lease(state, worker_id, &worker).await?;
    let parent_tick =
        (selected.lease.parent_tick != 0).then_some(selected.lease.parent_tick as i64);
    let parent_index = parent_tick.map(|_| selected.lease.parent_index as i64);
    let reservation = sqlx::query(
        "INSERT INTO lease_reservations (
            lease_id, worker_id, epoch, identity, parent_tick, parent_index,
            expires_at_tick
         ) VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(&selected.lease.lease_id)
    .bind(worker_id)
    .bind(selected.lease.epoch as i64)
    .bind(&selected.lease.identity)
    .bind(parent_tick)
    .bind(parent_index)
    .bind(selected.lease.expires_at_tick as i64)
    .execute(&mut *tx)
    .await;
    match reservation {
        Ok(_) => {}
        Err(error) if is_unique_violation(&error) => {
            return Err(miss(StatusCode::CONFLICT, "lease_conflict"));
        }
        Err(error) => return Err(db_error(error)),
    }
    tx.commit().await.map_err(db_error)?;
    tracing::debug!(
        %worker_id,
        lease_id = %selected.lease.lease_id,
        identity = %selected.lease.identity,
        "lease reserved before gateway persistence"
    );
    Ok(selected)
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(database) if database.code().as_deref() == Some("23505"))
}

/// Pick the closest-to-cutoff identities that are still above the safe line.
/// When every selected identity is below it, the next grant moves the focus
/// forward automatically; no operator CSV is required.
async fn load_focus(
    state: &SchedulerState,
    epoch: i64,
    safe_line: i64,
    tick: i64,
    freshness_window: i64,
    _root_attempts: i64,
) -> Result<Vec<String>, GrantError> {
    if state.focus_size == 0 {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT identity FROM (
            SELECT a.identity, MIN(t.score) AS best_score,
                   (SELECT MIN(n.score)
                      FROM tree_nodes n
                     WHERE n.epoch = a.epoch
                       AND n.identity = a.identity
                       AND n.score IS NOT NULL
                       AND (
                           (n.depth IS NOT NULL AND n.depth <= 1)
                           OR (n.self_tick = 0 AND n.self_index = 4294967295)
                       )
                   ) AS root_score,
                   EXISTS (
                       SELECT 1
                         FROM tree_nodes f
                         JOIN parent_anns p
                           ON p.epoch = f.epoch
                          AND p.tick = f.self_tick
                          AND p.index = f.self_index
                        WHERE f.epoch = a.epoch
                          AND f.identity = a.identity
                          AND f.anchor_tick >= $4
                          AND f.anchor_tick <= $5
                          AND f.shift IS NOT NULL
                          AND f.score IS NOT NULL
                          AND p.status = 'ok'
                          AND p.ann_hex IS NOT NULL
                   ) AS fresh_parent
              FROM pool_assignments a
              LEFT JOIN tree_nodes t
                ON t.epoch = a.epoch
               AND t.identity = a.identity
               AND t.score IS NOT NULL
             WHERE a.epoch = $1
               AND a.live
               AND a.should_mine_for
             GROUP BY a.identity, a.epoch
            HAVING MIN(t.score) IS NULL OR MIN(t.score) > $2
         ) frontier
         ORDER BY fresh_parent DESC,
                  best_score ASC NULLS LAST,
                  COALESCE(root_score, best_score) ASC NULLS LAST,
                  identity
         LIMIT $3",
    )
    .bind(epoch)
    .bind(safe_line)
    .bind(state.focus_size as i64)
    .bind(tick.saturating_sub(freshness_window.max(0)))
    .bind(tick)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|row| row.try_get("identity").map_err(db_error))
        .collect::<Result<Vec<String>, GrantError>>()
}

async fn select_lease(
    state: &SchedulerState,
    worker_id: &str,
    worker: &WorkerCapability,
) -> Result<SelectedLease, GrantError> {
    let context = load_context(state).await?;
    // One monotonic counter drives both the exploration share, the nonce
    // offset, and the anchor portfolio.
    let ordinal = state.counter.fetch_add(1, Ordering::Relaxed);
    // Persisted arm/pheromone statistics are a cache of observed candidates.
    // Refresh on a bounded cadence; a failure only weakens adaptation and is
    // logged, never turned into a grant failure.
    if state.stats_refresh_due() {
        if let Err(error) = refresh_search_stats(state, context.epoch, context.tick).await {
            tracing::warn!(%error, "scheduler search statistics refresh failed");
        }
    }
    let arm_stats = load_arm_stats(state, context.epoch).await;
    let latest_task = load_task(
        state,
        context.epoch,
        ordinal,
        context.tick,
        context.freshness_window,
    )
    .await?;
    let shift_limit = latest_task.shift_limit;

    let (l_min, l_max, k_min, k_max) = nonce_rules(&context.nonce_rules).ok_or_else(|| {
        tracing::warn!(epoch = context.epoch, "nonce rules unusable");
        miss(StatusCode::SERVICE_UNAVAILABLE, "nonce_rules_unavailable")
    })?;

    let safe_line = state.safe_line.unwrap_or_else(|| {
        context
            .advance_threshold
            .saturating_add(state.safe_line_margin)
    });
    let focus = load_focus(
        state,
        context.epoch,
        safe_line,
        context.tick,
        context.freshness_window,
        state.root_attempts,
    )
    .await?;
    let seat = load_identity(
        state,
        context.epoch,
        context.tick,
        context.freshness_window,
        shift_limit,
        context.max_children_per_parent,
        &focus,
    )
    .await?;

    // A preferred parent must be a verified tree node whose stored parent ANN
    // is indexed and readable by this task's shift limit, below the child cap,
    // and without an active child lease. Only the child anchor is
    // freshness-constrained: an older parent network is re-rated by the
    // verifier on the child's task data. If none qualifies, the lease stays a
    // virtual-root child.
    let (parent, parent_reason, plateau_signal) = load_parent_node(
        state,
        context.epoch,
        &seat.identity,
        context.tick,
        shift_limit,
        context.max_children_per_parent,
        state.explore_this_lease(ordinal),
        ordinal,
        state.frontier_top_n,
        state.parent_attempts,
    )
    .await?;
    // Anchor after parent: a child must never be anchored before its parent's
    // task. A parent lease reuses the parent's anchor while it is fresh so the
    // child is graded on the same targets the parent was accepted on; a stale
    // parent anchor falls back to the newest snapshot and the parent is
    // dropped below, so the lease becomes a virtual root instead of a
    // re-anchored (unimprovable) child.
    let (task, parent_anchor_reused) = choose_task(
        state,
        context.epoch,
        context.tick,
        context.freshness_window,
        ordinal,
        parent.as_ref(),
        &arm_stats,
    )
    .await?;
    let (parent, parent_reason, plateau_signal) = if parent.is_some() && !parent_anchor_reused {
        (None, ParentReason::StaleRoot, false)
    } else {
        (parent, parent_reason, plateau_signal)
    };
    let anchor_tick = task.anchor_tick;
    let shift_limit = task.shift_limit;
    let target_bytes = targets_from_bits(&task.targets, shift_limit).map_err(|reason| {
        tracing::warn!(%reason, epoch = context.epoch, "task targets unusable");
        miss(StatusCode::NOT_FOUND, "invalid_targets")
    })?;
    let k = if parent.is_some() { k_min } else { 0 };
    // Byte 0 is the algorithm and byte 1 packs mode 2 with L. A virtual-root
    // child defaults to K = 0; the root-bootstrap phase may pick a K-wandering
    // arm inside the epoch rules. An ant child draws K from the epoch rules.
    if !(1..=15).contains(&l_min)
        || l_min > l_max
        || !(0..=255).contains(&k_min)
        || !(0..=255).contains(&k_max)
        || k_min > k_max
        || (parent.is_none() && k_min != 0)
    {
        tracing::warn!(
            epoch = context.epoch,
            l_min,
            l_max,
            k_min,
            k_max,
            "nonce rules cannot produce a canonical lease nonce"
        );
        return Err(miss(
            StatusCode::SERVICE_UNAVAILABLE,
            "nonce_rules_unavailable",
        ));
    }

    let lease_id = format!("l_{}_{}", context.epoch, Uuid::new_v4().simple());
    // Phase-specific arm policy measured from the provider's top identity.
    // Root probes use L10/K0 with a bounded L10/K36 bootstrap share; chain
    // leases exploit at L1/K0; a parent at or above the frontier shift crosses
    // barriers with L1/K1. An explicit operator portfolio still overrides it.
    let arm_phase = state.arm_phases.phase_for(
        parent.is_some(),
        parent.as_ref().map(|node| node.shift),
        ordinal,
    );
    // L and K are excluded from the walk seed, so a pool can tune them without
    // changing candidate identity. The defaults preserve the provider rules;
    // operators can set a non-greedy explore profile (for example L=3, K=64)
    // once benchmarked on the live task.
    let (lease_l, lease_k) = if !state.arms.is_empty() {
        let attempt = parent.as_ref().map_or(0, |node| node.attempts);
        // Until every configured arm has a persisted pull, this tie break
        // reproduces the old deterministic cycle; afterwards UCB decides.
        let tie_break = if parent.is_some() {
            (attempt.max(0) as u64) / 2
        } else {
            ordinal / 4
        };
        let stats: Vec<policy::ArmStat> = state
            .arms
            .iter()
            .map(|(l, k)| {
                arm_stats
                    .get(&("lk".to_owned(), format!("{l}:{k}")))
                    .copied()
                    .unwrap_or_default()
            })
            .collect();
        let index = policy::arm_ucb_choose(&stats, state.ant_colony.arm_ucb_c, tie_break);
        let arm = state.arms[index];
        (
            arm.0.clamp(l_min as u8, l_max as u8),
            arm.1.clamp(k_min as u8, k_max as u8),
        )
    } else if state.phase_arms {
        let (l, k) = if state.randomize_nonce {
            random_nonce_knobs(
                worker_id,
                &lease_id,
                ordinal,
                context.epoch,
                l_min as u8,
                l_max as u8,
                k_min as u8,
                k_max as u8,
            )
        } else {
            state.arm_phases.arm(arm_phase)
        };
        (
            l.clamp(l_min as u8, l_max as u8),
            k.clamp(k_min as u8, k_max as u8),
        )
    } else if let Some(arm) = observed_lk_choice(&arm_stats, state.ant_colony.arm_ucb_c, ordinal) {
        // No phase policy or operator portfolio: follow the L/K arms that
        // actually produced accepted improvements for this epoch.
        (
            arm.0.clamp(l_min as u8, l_max as u8),
            arm.1.clamp(k_min as u8, k_max as u8),
        )
    } else if state.randomize_nonce {
        random_nonce_knobs(
            worker_id,
            &lease_id,
            ordinal,
            context.epoch,
            l_min as u8,
            l_max as u8,
            k_min as u8,
            k_max as u8,
        )
    } else {
        (
            state
                .nonce_l
                .map(|value| value.clamp(l_min as u8, l_max as u8))
                .unwrap_or(l_min as u8),
            state
                .nonce_k
                .map(|value| value.clamp(k_min as u8, k_max as u8))
                .unwrap_or(if parent.is_some() { k as u8 } else { 0 }),
        )
    };
    let seed_nonce = if state.seed_best_nonce && parent.is_none() {
        seat.best_nonce
    } else {
        None
    };
    let nonce = canonical_nonce(
        worker_id,
        &lease_id,
        ordinal,
        context.epoch,
        lease_l,
        lease_k,
        seed_nonce.as_ref(),
    );
    let parent_attempts = parent.as_ref().map_or(0, |node| node.attempts.max(0));
    let ticks_since_improvement = parent.as_ref().map(|node| {
        context
            .tick
            .saturating_sub(node.last_improvement_tick.unwrap_or(node.tick))
    });
    let (root_nonce_budget, parent_nonce_budget) = worker.budgets(state);
    let lease_nonce_count = if parent.is_some() {
        let full = parent_nonce_budget;
        if state.successive_halving {
            // ASHA-style promotion: small probes first, then the full range
            // as attempts or stalled ticks raise the fidelity rung.
            policy::halving_nonce_count(
                full,
                parent_attempts,
                ticks_since_improvement,
                state.ant_colony.plateau_ticks,
            )
        } else {
            full
        }
    } else {
        root_nonce_budget
    };
    let targets = hex(&target_bytes);
    let task_hash = sha256_hex(&target_bytes);

    let attempts = parent_attempts.min(u32::MAX as i64) as u32;
    let phase = if parent.is_none() {
        if plateau_signal {
            "reroot"
        } else {
            "root"
        }
    } else if plateau_signal {
        "reroot"
    } else if attempts < 2 {
        "descend"
    } else if attempts < state.parent_attempts.max(1) as u32 {
        "tune"
    } else {
        "reroot"
    };
    let reroot = phase == "reroot" || plateau_signal || (parent.is_none() && attempts > 0);
    let search_plan = SearchPlan {
        phase: phase.to_owned(),
        arm_l: lease_l as u32,
        arm_k: lease_k as u32,
        attempts,
        reroot,
        reason: parent_reason.as_str().to_owned(),
    };
    let task = LeaseTask {
        mining_seed: canonical_hex32(&context.spectrum_digest)
            .ok_or_else(|| miss(StatusCode::NOT_FOUND, "invalid_mining_seed"))?,
        public_key: hex(&seat.public_key),
        nonce: hex(&nonce),
        anchor: task.anchor,
        targets,
        advance_threshold: u32_field(context.advance_threshold, "advance_threshold")?,
        population_threshold: u32_field(context.population_threshold, "population_threshold")?,
        solution_threshold: u32_field(context.solution_threshold, "solution_threshold")?,
        shift_limit: u32_field(shift_limit, "shift_limit")?,
        parent_ann: parent.as_ref().map(|node| node.ann.clone()),
        parent_shift: parent.as_ref().map(|node| node.shift),
        parent_score: parent.as_ref().map(|node| node.score),
        search_plan: Some(search_plan),
    };

    Ok(SelectedLease {
        lease: Lease {
            lease_id,
            identity: seat.identity,
            epoch: context.epoch.max(0) as u64,
            anchor_tick: anchor_tick.max(0) as u64,
            nonce_start: 0,
            nonce_count: lease_nonce_count,
            task_hash,
            expires_at_tick: (context.tick + state.lease_ttl_ticks).max(0) as u64,
            parent_tick: parent.as_ref().map_or(0, |node| node.tick.max(0) as u64),
            parent_index: parent
                .as_ref()
                .map_or(u32::MAX as u64, |node| node.index.max(0) as u64),
            task: Some(Box::new(task)),
        },
        parent_reason,
        seat_reason: seat.reason,
        arm_phase,
        worker: worker.clone(),
    })
}

async fn load_identity(
    state: &SchedulerState,
    epoch: i64,
    tick: i64,
    freshness_window: i64,
    shift_limit: i64,
    max_children: i64,
    focus: &[String],
) -> Result<SeatSelection, GrantError> {
    let min_anchor = tick.saturating_sub(freshness_window.max(0));
    let rows = sqlx::query(
        "SELECT a.identity, a.public_key,
                (SELECT t.nonce
                   FROM tree_nodes t
                  WHERE t.epoch = a.epoch
                    AND t.identity = a.identity
                    AND t.nonce IS NOT NULL
                  ORDER BY t.shift DESC, t.score ASC, t.self_tick DESC
                  LIMIT 1) AS best_nonce,
                a.qualified AS assignment_qualified,
                a.next_epoch_position AS assignment_position,
                a.effective_bc_score, a.priority,
                b.balance_qu::text AS balance_text,
                rf.root_score,
                p.qualified AS prediction_qualified,
                p.next_epoch_position AS prediction_position,
                (
                    p.identity IS NOT NULL
                    AND p.observed_tick IS NOT NULL
                    AND p.observed_tick >= $2 - $3
                    AND p.observed_tick <= $2
                ) AS prediction_fresh,
                ll.lease_count,
                ll.last_lease_at,
                tn.tree_count,
                COALESCE(imp.improving, false) AS improving
           FROM pool_assignments a
           JOIN provider_roots r
             ON r.epoch = a.epoch AND r.identity = a.identity
           LEFT JOIN prediction_identities p
             ON p.epoch = a.epoch AND p.identity = a.identity
           LEFT JOIN identity_balances b
             ON b.epoch = a.epoch AND b.identity = a.identity
           LEFT JOIN LATERAL (
                SELECT MIN(n.score) FILTER (
                           WHERE (n.depth IS NOT NULL AND n.depth <= 1)
                              OR (n.self_tick = 0 AND n.self_index = 4294967295)
                       ) AS root_score
                  FROM tree_nodes n
                 WHERE n.epoch = a.epoch
                   AND n.identity = a.identity
                   AND n.score IS NOT NULL
           ) rf ON true
           LEFT JOIN LATERAL (
                SELECT count(*) AS lease_count, max(l.created_at) AS last_lease_at
                  FROM leases l
                 WHERE l.epoch = a.epoch
                   AND l.identity = a.identity
           ) ll ON true
           LEFT JOIN LATERAL (
                SELECT count(*) AS tree_count
                  FROM tree_nodes n
                 WHERE n.epoch = a.epoch
                   AND n.identity = a.identity
           ) tn ON true
           LEFT JOIN LATERAL (
                SELECT true AS improving
                  FROM tree_nodes child
                  JOIN tree_nodes parent
                    ON parent.epoch = child.epoch
                   AND parent.identity = child.identity
                   AND parent.self_tick = child.parent_tick
                   AND parent.self_index = child.parent_index
                 WHERE child.epoch = a.epoch
                   AND child.identity = a.identity
                   AND child.score IS NOT NULL
                   AND child.shift IS NOT NULL
                   AND parent.score IS NOT NULL
                   AND parent.shift IS NOT NULL
                   AND (
                       child.shift > parent.shift
                       OR (child.shift = parent.shift AND child.score < parent.score)
                   )
                 LIMIT 1
           ) imp ON true
          WHERE a.epoch = $1
            AND a.live
            AND a.should_mine_for
            AND (cardinality($5::text[]) = 0 OR a.identity = ANY($5))
            AND a.public_key IS NOT NULL
            AND r.ann_hex IS NOT NULL
            AND NOT EXISTS (
                SELECT 1 FROM leases l
                 WHERE l.epoch = a.epoch
                   AND l.identity = a.identity
                   AND l.status IN ('issued', 'active', 'submitted', 'settled')
                   AND l.expires_at_tick > $2
            )
            AND NOT EXISTS (
                SELECT 1 FROM lease_reservations r
                 WHERE r.epoch = a.epoch
                   AND r.identity = a.identity
                   AND r.expires_at_tick > $2
            )
          ORDER BY (cardinality($6::text[]) = 0 OR a.identity = ANY($6)) DESC,
                   a.identity
          LIMIT $4",
    )
    .bind(epoch)
    .bind(tick)
    .bind(freshness_window.max(0))
    .bind(SEAT_LANE_LIMIT)
    .bind(&state.identity_allowlist)
    .bind(focus)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;

    // Focus is a ranking preference, never a hard filter: the lease predicates
    // above already removed every identity another worker holds, so a focus
    // lane that is busy simply disappears and the rest of the live lanes stay
    // eligible. That keeps N workers fed without pinning the pool to one
    // in-flight identity. An operator allowlist still binds hard.
    let focus_identities: HashSet<&str> = focus.iter().map(String::as_str).collect();

    let mut lanes = Vec::with_capacity(rows.len());
    let mut public_keys = Vec::with_capacity(rows.len());
    let mut best_nonces: Vec<Option<[u8; 32]>> = Vec::with_capacity(rows.len());
    for row in rows {
        let identity: String = row.try_get("identity").map_err(db_error)?;
        let public_key: String = row.try_get("public_key").map_err(db_error)?;
        let Some(decoded) = decode_base64_32(&public_key) else {
            tracing::warn!(%identity, "assignment public_key is not 32-byte base64");
            continue;
        };
        let best_nonce = row
            .try_get::<Option<String>, _>("best_nonce")
            .map_err(db_error)?
            .and_then(|value| decode_hex(&value))
            .and_then(|bytes| bytes.try_into().ok());
        let prediction_fresh: bool = row.try_get("prediction_fresh").map_err(db_error)?;
        let (qualified, next_epoch_position) = if prediction_fresh {
            (
                row.try_get("prediction_qualified").map_err(db_error)?,
                row.try_get("prediction_position").map_err(db_error)?,
            )
        } else {
            (
                row.try_get("assignment_qualified").map_err(db_error)?,
                row.try_get("assignment_position").map_err(db_error)?,
            )
        };
        let balance = row
            .try_get::<Option<String>, _>("balance_text")
            .map_err(db_error)?
            .and_then(|value| value.parse::<i64>().ok());
        let lease_count: i64 = row.try_get("lease_count").map_err(db_error)?;
        let last_lease_ms: Option<i64> = row
            .try_get::<Option<DateTime<Utc>>, _>("last_lease_at")
            .map_err(db_error)?
            .map(|at| at.timestamp_millis());
        let tree_count: i64 = row.try_get("tree_count").map_err(db_error)?;
        let improving: bool = row.try_get("improving").map_err(db_error)?;
        let focused = focus_identities.contains(identity.as_str());
        lanes.push(SeatCandidate {
            lane: LaneFacts {
                identity,
                qualified,
                next_epoch_position,
                effective_bc_score: row.try_get("effective_bc_score").map_err(db_error)?,
                priority: row.try_get("priority").map_err(db_error)?,
                live: true,
                root_score: row.try_get("root_score").map_err(db_error)?,
                balance,
                focus: focused,
                lease_count,
                last_lease_ms,
                tree_count,
                improving,
            },
            candidate: CandidateFacts {
                root_available: true,
                parent_available: false,
            },
        });
        public_keys.push(decoded);
        best_nonces.push(best_nonce);
    }
    if lanes.is_empty() {
        return Err(miss(StatusCode::NOT_FOUND, "no_eligible_identity"));
    }

    let identities: Vec<String> = lanes
        .iter()
        .map(|lane| lane.lane.identity.clone())
        .collect();
    // Seat ranking should only prefer a lane whose parent is actually issuable
    // under the same freshness bound `load_parent_node` enforces.
    let parent_min_anchor = if state.parent_anchor_max_ticks > 0 {
        tick.saturating_sub(state.parent_anchor_max_ticks)
    } else {
        min_anchor
    };
    let parent_rows = sqlx::query(
        "SELECT DISTINCT n.identity
           FROM tree_nodes n
           JOIN parent_anns p
             ON p.epoch = n.epoch
            AND p.tick = n.self_tick
            AND p.index = n.self_index
          WHERE n.epoch = $1
            AND n.identity = ANY($2)
            AND NOT (n.self_tick = 0 AND n.self_index = 4294967295)
            AND n.self_tick <= $3
            AND n.anchor_tick IS NOT NULL
            AND n.anchor_tick >= $4
            AND n.anchor_tick <= $3
            AND n.shift IS NOT NULL
            AND n.shift >= 0
            AND n.shift <= $5
            AND n.score IS NOT NULL
            AND ($6 = 0 OR COALESCE(n.child_count, 0) < $6)
            AND p.status = 'ok'
            AND p.ann_hex IS NOT NULL
            AND NOT EXISTS (
                SELECT 1 FROM leases l
                 WHERE l.epoch = n.epoch
                   AND l.parent_tick = n.self_tick
                   AND l.parent_index = n.self_index
                   AND l.status IN ('issued', 'active', 'submitted', 'settled')
                   AND l.expires_at_tick > $3
            )",
    )
    .bind(epoch)
    .bind(&identities)
    .bind(tick)
    .bind(parent_min_anchor)
    .bind(shift_limit)
    .bind(max_children)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let with_parent: HashSet<String> = parent_rows
        .into_iter()
        .map(|row| row.try_get("identity").map_err(db_error))
        .collect::<Result<_, _>>()?;
    for lane in &mut lanes {
        lane.candidate.parent_available = with_parent.contains(&lane.lane.identity);
    }

    let ranked = policy::rank_lanes(state.seat_mode, &lanes);
    let Some(first) = ranked.first() else {
        return Err(miss(StatusCode::NOT_FOUND, "no_eligible_identity"));
    };
    let index = first.lane;
    Ok(SeatSelection {
        identity: lanes[index].lane.identity.clone(),
        public_key: public_keys[index],
        best_nonce: best_nonces[index],
        reason: first.reason,
    })
}

#[allow(clippy::too_many_arguments)]
async fn load_parent_node(
    state: &SchedulerState,
    epoch: i64,
    identity: &str,
    tick: i64,
    shift_limit: i64,
    max_children: i64,
    explore: bool,
    ordinal: u64,
    top_n: usize,
    parent_attempts: i64,
) -> Result<(Option<ParentNode>, ParentReason, bool), GrantError> {
    // Fetch parents up to twice the plateau budget so Rust can label an
    // exhausted parent as a reroot instead of silently treating it as an
    // identity with no tree at all.
    let hard_attempt_cap = if parent_attempts > 0 {
        parent_attempts.saturating_mul(2)
    } else {
        0
    };
    let rows = sqlx::query(
        "SELECT n.self_tick, n.self_index, n.anchor_tick, n.depth, n.shift, n.score,
                p.ann_hex, p.ann_bytes, p.ann_sha256,
                (SELECT count(*)
                   FROM leases attempted
                  WHERE attempted.epoch = n.epoch
                    AND attempted.parent_tick = n.self_tick
                    AND attempted.parent_index = n.self_index) AS attempts,
                (SELECT max(child.self_tick)
                   FROM tree_nodes child
                  WHERE child.epoch = n.epoch
                    AND child.identity = n.identity
                    AND child.parent_tick = n.self_tick
                    AND child.parent_index = n.self_index
                    AND child.score IS NOT NULL
                    AND child.shift IS NOT NULL
                    AND (
                        child.shift > n.shift
                        OR (child.shift = n.shift AND child.score < n.score)
                    )) AS last_improvement_tick
           FROM tree_nodes n
           JOIN parent_anns p
             ON p.epoch = n.epoch
            AND p.tick = n.self_tick
            AND p.index = n.self_index
          WHERE n.epoch = $1
            AND n.identity = $2
            AND NOT (n.self_tick = 0 AND n.self_index = 4294967295)
            AND n.self_tick <= $3
            AND n.anchor_tick IS NOT NULL
            AND n.anchor_tick <= $3
            AND n.shift IS NOT NULL
            AND n.shift >= 0
            AND n.shift <= $4
            AND n.score IS NOT NULL
            AND ($5 = 0 OR COALESCE(n.child_count, 0) < $5)
            AND p.status = 'ok'
            AND p.ann_hex IS NOT NULL
            AND (
                $7 = 0
                OR (
                    SELECT count(*)
                      FROM leases attempted
                     WHERE attempted.epoch = n.epoch
                       AND attempted.parent_tick = n.self_tick
                       AND attempted.parent_index = n.self_index
                ) < $7
            )
            AND NOT EXISTS (
                SELECT 1 FROM leases l
                 WHERE l.epoch = n.epoch
                   AND l.parent_tick = n.self_tick
                   AND l.parent_index = n.self_index
                   AND l.status IN ('issued', 'active', 'submitted', 'settled')
                   AND l.expires_at_tick > $3
            )
            AND NOT EXISTS (
                SELECT 1 FROM lease_reservations r
                 WHERE r.epoch = n.epoch
                   AND r.parent_tick = n.self_tick
                   AND r.parent_index = n.self_index
                   AND r.expires_at_tick > $3
            )
          ORDER BY n.shift DESC, n.score ASC, n.self_tick DESC, n.self_index DESC
          LIMIT $6",
    )
    .bind(epoch)
    .bind(identity)
    .bind(tick)
    .bind(shift_limit)
    .bind(max_children)
    .bind(PARENT_ROW_LIMIT)
    .bind(hard_attempt_cap)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;

    let pheromone = load_pheromone(state, epoch, identity).await;
    let capacity = clamp_frontier_top_n(top_n);
    let mut nodes = Vec::with_capacity(PARENT_ROW_LIMIT as usize);
    let mut skipped_before_choice = false;
    for row in rows {
        let ann: String = row.try_get("ann_hex").map_err(db_error)?;
        let Some(bytes) = decode_hex(&ann) else {
            tracing::warn!(%identity, epoch, "indexed parent ANN is not hex");
            skipped_before_choice |= nodes.is_empty();
            continue;
        };
        let ann_bytes: Option<i64> = row.try_get("ann_bytes").map_err(db_error)?;
        if ann_bytes.is_some_and(|value| value != bytes.len() as i64) {
            tracing::warn!(%identity, epoch, "indexed parent ANN length metadata differs");
            skipped_before_choice |= nodes.is_empty();
            continue;
        }
        let ann_sha256: Option<String> = row.try_get("ann_sha256").map_err(db_error)?;
        if let Some(expected) = ann_sha256 {
            if !sha256_hex(&bytes).eq_ignore_ascii_case(&expected) {
                tracing::warn!(%identity, epoch, "indexed parent ANN SHA-256 differs");
                skipped_before_choice |= nodes.is_empty();
                continue;
            }
        }
        let shift: i64 = row.try_get("shift").map_err(db_error)?;
        let Ok(shift) = u32::try_from(shift) else {
            skipped_before_choice |= nodes.is_empty();
            continue;
        };
        let self_tick: i64 = row.try_get("self_tick").map_err(db_error)?;
        let self_index: i64 = row.try_get("self_index").map_err(db_error)?;
        let anchor_tick: i64 = row.try_get("anchor_tick").map_err(db_error)?;
        let depth: Option<i64> = row.try_get("depth").map_err(db_error)?;
        let attempts: i64 = row.try_get("attempts").map_err(db_error)?;
        let last_improvement_tick: Option<i64> =
            row.try_get("last_improvement_tick").map_err(db_error)?;
        let score: i64 = row.try_get("score").map_err(db_error)?;
        let Ok(score) = u32::try_from(score) else {
            skipped_before_choice |= nodes.is_empty();
            continue;
        };
        let trace = pheromone
            .get(&(self_tick, self_index))
            .copied()
            .unwrap_or(state.ant_colony.pheromone_min);
        nodes.push(ParentNode {
            tick: self_tick,
            index: self_index,
            anchor_tick,
            depth: depth.unwrap_or(0),
            ann,
            shift,
            score,
            attempts,
            pheromone: policy::clamp_pheromone(
                trace,
                state.ant_colony.pheromone_min,
                state.ant_colony.pheromone_max,
            ),
            last_improvement_tick,
        });
    }
    if nodes.is_empty() {
        return Ok((None, ParentReason::BootstrapRoot, false));
    }
    // Exploit the best known frontier. Diversity across stale siblings burns
    // leases on parents that cannot produce the next improvement.
    if state.parent_score_band >= 0 {
        // Ratings are lexicographic: apply the error band within each shift.
        // Lower-shift siblings stay available for exploration.
        let mut best_by_shift: std::collections::HashMap<u32, u32> =
            std::collections::HashMap::new();
        for node in &nodes {
            best_by_shift
                .entry(node.shift)
                .and_modify(|score| *score = (*score).min(node.score))
                .or_insert(node.score);
        }
        nodes.retain(|node| {
            let best = best_by_shift
                .get(&node.shift)
                .copied()
                .unwrap_or(node.score);
            node.score <= best.saturating_add(state.parent_score_band as u32)
        });
    }

    // Smart reroot: drop parents that have consumed their attempt budget. With
    // no budget configured, tick age is the escape: a parent that has never
    // produced an improving child ages from its own acceptance tick. An
    // explicit budget always wins over age, so a stalled best lineage is not
    // discarded while it still has attempts left. Otherwise `None` would make
    // such a dead end immortal under the default policy.
    let mut viable = Vec::with_capacity(nodes.len());
    for node in nodes {
        let since = tick.saturating_sub(node.last_improvement_tick.unwrap_or(node.tick));
        let ticks_since_improvement = Some(since);
        if !policy::plateaued(
            node.attempts,
            parent_attempts,
            ticks_since_improvement,
            state.ant_colony.plateau_ticks,
        ) {
            viable.push(node);
        }
    }
    if viable.is_empty() {
        // A virtual root must scan its full range; carrying a plateau flag here
        // turns it into a one-nonce reroot probe.
        return Ok((None, ParentReason::Reroot, false));
    }

    // Strong parent-anchor freshness preference. Live top-identity chains run
    // at adjacent ticks while stale grants sat ~9,000-10,000 ticks behind and
    // never produced an improving child. Take the closest-to-tip viable
    // lineage first, widen to the hard bound only when nothing is fresh, and
    // grant a virtual root when the whole local frontier is stale: a stale
    // parent is not re-anchored onto the newest task and left to burn scans on
    // a dead local optimum.
    let fresh_ticks = state.parent_anchor_fresh_ticks.max(0);
    let max_ticks = state.parent_anchor_max_ticks.max(fresh_ticks);
    if fresh_ticks > 0 || max_ticks > 0 {
        let lag = |node: &ParentNode| tick.saturating_sub(node.anchor_tick);
        let has_fresh = viable.iter().any(|node| lag(node) <= fresh_ticks);
        if !has_fresh && !viable.iter().any(|node| lag(node) <= max_ticks) {
            return Ok((None, ParentReason::StaleRoot, false));
        }
        let limit = if has_fresh { fresh_ticks } else { max_ticks };
        viable.retain(|node| lag(node) <= limit);
    }

    // Quality-diversity shortlist: one best node per score/anchor/depth cell,
    // then fill the frontier. UCT and pheromone only ever race over this
    // shortlist, so one strong subtree cannot crowd out the rest.
    let archive: Vec<policy::ArchiveCandidate> = viable
        .iter()
        .map(|node| policy::ArchiveCandidate {
            score: node.score as i64,
            anchor: node.anchor_tick,
            depth: node.depth,
        })
        .collect();
    let kept = policy::diversity_archive(&archive, capacity, state.ant_colony.archive_bins);
    let mut nodes: Vec<ParentNode> = kept
        .into_iter()
        .map(|index| viable[index].clone())
        .collect();

    let (index, reason) = if nodes.len() > 1 && state.uct_c > 0.0 {
        // UCT over persisted tree visits, with the pheromone trace as a prior:
        // exploit low-error nodes, but keep exploring parents that have
        // received few attempts and reward paths that produced improvements.
        let stats: Vec<policy::ParentStat> = nodes
            .iter()
            .map(|node| policy::ParentStat {
                score: node.score as i64,
                attempts: node.attempts,
                pheromone: node.pheromone,
            })
            .collect();
        (
            policy::uct_choose(&stats, state.uct_c, state.ant_colony.pheromone_weight),
            ParentReason::Uct,
        )
    } else {
        let (index, mut chosen) = policy::choose_parent(explore, ordinal, nodes.len());
        if chosen == ParentReason::Best && skipped_before_choice {
            chosen = ParentReason::Rescue;
        }
        (index, chosen)
    };
    // `viable` already excluded every plateaued candidate; the selected parent
    // is therefore fresh, and only an all-stale frontier is a reroot signal.
    Ok((Some(nodes.swap_remove(index)), reason, false))
}

async fn load_context(state: &SchedulerState) -> Result<ContextRow, GrantError> {
    let cutoff: DateTime<Utc> =
        Utc::now() - chrono::Duration::seconds(state.staleness.as_secs() as i64);
    let row = sqlx::query(
        "SELECT c.epoch, c.tick, c.threshold, c.advance_threshold,
                c.population_threshold, c.spectrum_digest, c.nonce_rules,
                c.freshness_window, c.raw
           FROM epoch_contexts c
           JOIN indexer_state s ON s.epoch = c.epoch
          WHERE s.last_success_at IS NOT NULL
            AND s.last_success_at >= $1
          ORDER BY c.epoch DESC
          LIMIT 1",
    )
    .bind(cutoff)
    .fetch_optional(&state.pool)
    .await
    .map_err(db_error)?;
    let Some(row) = row else {
        return Err(miss(StatusCode::SERVICE_UNAVAILABLE, "no_fresh_epoch"));
    };
    let raw: Value = row.try_get("raw").map_err(db_error)?;
    let context = ContextRow {
        epoch: row.try_get("epoch").map_err(db_error)?,
        tick: row.try_get("tick").map_err(db_error)?,
        solution_threshold: row.try_get("threshold").map_err(db_error)?,
        advance_threshold: row.try_get("advance_threshold").map_err(db_error)?,
        population_threshold: row.try_get("population_threshold").map_err(db_error)?,
        spectrum_digest: row.try_get("spectrum_digest").map_err(db_error)?,
        nonce_rules: row.try_get("nonce_rules").map_err(db_error)?,
        freshness_window: row.try_get("freshness_window").map_err(db_error)?,
        max_children_per_parent: max_children_per_parent(&raw),
    };
    if context.epoch <= 0 || context.tick <= 0 {
        return Err(miss(StatusCode::SERVICE_UNAVAILABLE, "no_fresh_epoch"));
    }
    Ok(context)
}

struct TaskRow {
    anchor_tick: i64,
    shift_limit: i64,
    targets: String,
    anchor: String,
}

async fn load_task(
    state: &SchedulerState,
    epoch: i64,
    ordinal: u64,
    _tick: i64,
    _freshness_window: i64,
) -> Result<TaskRow, GrantError> {
    let rows = sqlx::query(
        "SELECT t.anchor_tick, t.shift_limit, t.targets, a.digest
           FROM task_data t
           JOIN anchors a ON a.epoch = t.epoch AND a.tick = t.anchor_tick
          WHERE t.epoch = $1
            AND t.valid
            AND t.shift_limit IS NOT NULL
            AND t.targets IS NOT NULL
            AND a.digest IS NOT NULL
          ORDER BY t.anchor_tick DESC
          LIMIT 6",
    )
    .bind(epoch)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    if rows.is_empty() {
        return Err(miss(StatusCode::NOT_FOUND, "no_task_data"));
    }
    // Always anchor on the newest task. A child must not be anchored before
    // its parent's task; the anchor portfolio only becomes safe once the
    // parent selection can veto older anchors.
    let _ = ordinal;
    let row = rows.into_iter().next().expect("rows checked above");
    let anchor_tick: i64 = row.try_get("anchor_tick").map_err(db_error)?;
    let shift_limit: i64 = row.try_get("shift_limit").map_err(db_error)?;
    let targets: String = row.try_get("targets").map_err(db_error)?;
    let digest: String = row.try_get("digest").map_err(db_error)?;
    let anchor =
        canonical_hex32(&digest).ok_or_else(|| miss(StatusCode::NOT_FOUND, "invalid_anchor"))?;
    if shift_limit <= 0 || shift_limit > 100_000 {
        return Err(miss(StatusCode::NOT_FOUND, "invalid_shift_limit"));
    }
    Ok(TaskRow {
        anchor_tick,
        shift_limit,
        targets,
        anchor,
    })
}

fn row_to_task(row: sqlx::postgres::PgRow) -> Result<TaskRow, GrantError> {
    use sqlx::Row;
    let anchor_tick: i64 = row.try_get("anchor_tick").map_err(db_error)?;
    let shift_limit: i64 = row.try_get("shift_limit").map_err(db_error)?;
    let targets: String = row.try_get("targets").map_err(db_error)?;
    let digest: String = row.try_get("digest").map_err(db_error)?;
    let anchor =
        canonical_hex32(&digest).ok_or_else(|| miss(StatusCode::NOT_FOUND, "invalid_anchor"))?;
    if shift_limit <= 0 || shift_limit > 100_000 {
        return Err(miss(StatusCode::NOT_FOUND, "invalid_shift_limit"));
    }
    Ok(TaskRow {
        anchor_tick,
        shift_limit,
        targets,
        anchor,
    })
}

/// Pick the task snapshot for a lease and report whether the selected parent's
/// anchor was reused.
///
/// The measured top lineages reuse the parent's anchor on 231/254 accepted
/// edges (median child gap 7 ticks). Re-anchoring a live parent onto the newest
/// snapshot makes the child beat the parent re-rated on different targets,
/// which the strict improvement gate almost never satisfies. So a fresh parent
/// anchor is always reused; a stale anchor falls back to the newest snapshot
/// and the caller grants a virtual root instead of an unimprovable child. A
/// fresh anchor whose own task snapshot is missing also reports no reuse, for
/// the same reason: never silently grade the child on other targets.
async fn choose_task(
    state: &SchedulerState,
    epoch: i64,
    tick: i64,
    freshness_window: i64,
    _ordinal: u64,
    parent: Option<&ParentNode>,
    _arm_stats: &HashMap<(String, String), policy::ArmStat>,
) -> Result<(TaskRow, bool), GrantError> {
    let rows = sqlx::query(
        "SELECT t.anchor_tick, t.shift_limit, t.targets, a.digest
           FROM task_data t
           JOIN anchors a ON a.epoch = t.epoch AND a.tick = t.anchor_tick
          WHERE t.epoch = $1
            AND t.valid
            AND t.shift_limit IS NOT NULL
            AND t.targets IS NOT NULL
            AND a.digest IS NOT NULL
          ORDER BY t.anchor_tick DESC
          LIMIT 8",
    )
    .bind(epoch)
    .fetch_all(&state.pool)
    .await
    .map_err(db_error)?;
    let Some(newest) = rows.into_iter().next() else {
        return Err(miss(StatusCode::NOT_FOUND, "no_task_data"));
    };
    if let Some(node) = parent {
        // Same window `load_parent_node` applies, capped by the epoch's child
        // anchor freshness so a reused anchor is always a valid task anchor.
        let fresh_limit = if state.parent_anchor_max_ticks > 0 {
            state.parent_anchor_max_ticks.min(freshness_window.max(0))
        } else {
            freshness_window.max(0)
        };
        if tick.saturating_sub(node.anchor_tick) <= fresh_limit {
            let row = sqlx::query(
                "SELECT t.anchor_tick, t.shift_limit, t.targets, a.digest
                   FROM task_data t
                   JOIN anchors a ON a.epoch = t.epoch AND a.tick = t.anchor_tick
                  WHERE t.epoch = $1 AND t.anchor_tick = $2 AND t.valid
                    AND t.shift_limit >= $3 AND t.targets IS NOT NULL
                    AND a.digest IS NOT NULL
                  LIMIT 1",
            )
            .bind(epoch)
            .bind(node.anchor_tick)
            .bind(node.shift as i64)
            .fetch_optional(&state.pool)
            .await
            .map_err(db_error)?;
            return match row {
                Some(row) => Ok((row_to_task(row)?, true)),
                // No snapshot for the fresh parent anchor: root instead of
                // changing targets under the child.
                None => Ok((row_to_task(newest)?, false)),
            };
        }
    }
    // Root lease, or a stale parent anchor: the newest indexed snapshot.
    Ok((row_to_task(newest)?, false))
}

fn observed_lk_choice(
    stats: &HashMap<(String, String), policy::ArmStat>,
    exploration: f64,
    tie_break: u64,
) -> Option<(u8, u8)> {
    let mut arms: Vec<((u8, u8), policy::ArmStat)> = stats
        .iter()
        .filter(|((kind, _), _)| kind == "lk")
        .filter_map(|((_, arm), stat)| policy::parse_lk_arm(arm).map(|parsed| (parsed, *stat)))
        .collect();
    if arms.is_empty() {
        return None;
    }
    arms.sort_by_key(|(arm, _)| *arm);
    let ordered: Vec<policy::ArmStat> = arms.iter().map(|(_, stat)| *stat).collect();
    let index = policy::arm_ucb_choose(&ordered, exploration, tie_break);
    Some(arms[index].0)
}

async fn load_arm_stats(
    state: &SchedulerState,
    epoch: i64,
) -> HashMap<(String, String), policy::ArmStat> {
    let rows = match sqlx::query(
        "SELECT arm_kind, arm, pulls, reward_sum
           FROM scheduler_arm_stats
          WHERE epoch = $1",
    )
    .bind(epoch)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::debug!(%error, "scheduler arm statistics unavailable");
            return HashMap::new();
        }
    };
    let mut stats = HashMap::with_capacity(rows.len());
    for row in rows {
        let Ok(kind) = row.try_get::<String, _>("arm_kind") else {
            continue;
        };
        let Ok(arm) = row.try_get::<String, _>("arm") else {
            continue;
        };
        let pulls = row.try_get::<i64, _>("pulls").unwrap_or(0).max(0) as u64;
        let reward_sum = row.try_get::<f64, _>("reward_sum").unwrap_or(0.0);
        stats.insert((kind, arm), policy::ArmStat { pulls, reward_sum });
    }
    stats
}

async fn load_pheromone(
    state: &SchedulerState,
    epoch: i64,
    identity: &str,
) -> HashMap<(i64, i64), f64> {
    let rows = match sqlx::query(
        "SELECT parent_tick, parent_index, pheromone
           FROM scheduler_pheromone
          WHERE epoch = $1 AND identity = $2",
    )
    .bind(epoch)
    .bind(identity)
    .fetch_all(&state.pool)
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            tracing::debug!(%error, %identity, "scheduler pheromone unavailable");
            return HashMap::new();
        }
    };
    let mut traces = HashMap::with_capacity(rows.len());
    for row in rows {
        let Ok(tick) = row.try_get::<i64, _>("parent_tick") else {
            continue;
        };
        let Ok(index) = row.try_get::<i64, _>("parent_index") else {
            continue;
        };
        let value = row.try_get::<f64, _>("pheromone").unwrap_or(0.0);
        traces.insert((tick, index), value);
    }
    traces
}

/// Recompute the persisted bandit and pheromone caches from observed candidate
/// outcomes. Deposits only come from accepted children that improved on their
/// parent; evaporation is the exact exponential decay from the candidate's
/// update time, so recomputation is idempotent.
async fn refresh_search_stats(
    state: &SchedulerState,
    epoch: i64,
    tick: i64,
) -> Result<(), sqlx::Error> {
    let scale = state.ant_colony.pheromone_scale.max(1);
    let half_life = state.ant_colony.pheromone_half_life_secs.max(1);
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM scheduler_arm_stats WHERE epoch = $1")
        .bind(epoch)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM scheduler_pheromone WHERE epoch = $1")
        .bind(epoch)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "WITH observed AS (
            SELECT l.epoch, 'lk' AS arm_kind,
                   CASE WHEN l.task->>'nonce' ~ '^[0-9a-fA-F]{64}$'
                        THEN (get_byte(decode(l.task->>'nonce', 'hex'), 1) & 15)::text
                             || ':' ||
                             get_byte(decode(l.task->>'nonce', 'hex'), 2)::text
                   END AS arm,
                   c.status, c.score, pn.score AS parent_score
              FROM leases l
              JOIN candidates c ON c.lease_id = l.id
              LEFT JOIN tree_nodes pn
                ON pn.epoch = l.epoch
               AND pn.identity = l.identity
               AND pn.self_tick = l.parent_tick
               AND pn.self_index = l.parent_index
             WHERE l.epoch = $1
               AND l.task ? 'nonce'
            UNION ALL
            SELECT l.epoch, 'anchor', l.anchor_tick::text,
                   c.status, c.score, pn.score
              FROM leases l
              JOIN candidates c ON c.lease_id = l.id
              LEFT JOIN tree_nodes pn
                ON pn.epoch = l.epoch
               AND pn.identity = l.identity
               AND pn.self_tick = l.parent_tick
               AND pn.self_index = l.parent_index
             WHERE l.epoch = $1
         )
         INSERT INTO scheduler_arm_stats (
             epoch, arm_kind, arm, pulls, accepted, reward_sum, updated_tick
         )
         SELECT epoch, arm_kind, arm,
                count(*),
                count(*) FILTER (WHERE status = 'accepted'),
                COALESCE(sum(CASE WHEN status = 'accepted' THEN
                    1.0 + LEAST(
                        GREATEST(COALESCE(parent_score - score, 0), 0)::float8 / $3,
                        1.0
                    )
                ELSE 0.0 END), 0)::float8,
                $2
           FROM observed
          WHERE arm IS NOT NULL
          GROUP BY epoch, arm_kind, arm
         ON CONFLICT (epoch, arm_kind, arm) DO UPDATE SET
             pulls = EXCLUDED.pulls,
             accepted = EXCLUDED.accepted,
             reward_sum = EXCLUDED.reward_sum,
             updated_tick = EXCLUDED.updated_tick,
             updated_at = now()",
    )
    .bind(epoch)
    .bind(tick)
    .bind(scale)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "WITH child AS (
            SELECT l.epoch, l.identity, l.parent_tick, l.parent_index,
                   count(*) AS visits,
                   count(*) FILTER (WHERE c.status = 'accepted') AS accepted_children,
                   COALESCE(
                       max(GREATEST(COALESCE(pn.score - c.score, 0), 0))
                           FILTER (WHERE c.status = 'accepted'),
                       0
                   ) AS best_improvement,
                   COALESCE(sum(CASE
                       WHEN c.status = 'accepted'
                        AND pn.score IS NOT NULL
                        AND c.score < pn.score
                       THEN (1.0 + LEAST((pn.score - c.score)::float8 / $3, 1.0))
                            * power(
                                0.5::float8,
                                (
                                    EXTRACT(EPOCH FROM (
                                        now() - COALESCE(c.updated_at, c.created_at)
                                    )) / $4
                                )::float8
                            )
                       ELSE 0.0
                   END), 0) AS deposit
              FROM leases l
              JOIN candidates c ON c.lease_id = l.id
              LEFT JOIN tree_nodes pn
                ON pn.epoch = l.epoch
               AND pn.identity = l.identity
               AND pn.self_tick = l.parent_tick
               AND pn.self_index = l.parent_index
             WHERE l.epoch = $1
               AND l.parent_tick IS NOT NULL
               AND l.parent_tick > 0
               AND l.parent_index IS NOT NULL
             GROUP BY l.epoch, l.identity, l.parent_tick, l.parent_index
         )
         INSERT INTO scheduler_pheromone (
             epoch, identity, parent_tick, parent_index, pheromone,
             visits, accepted_children, best_improvement, updated_tick
         )
         SELECT epoch, identity, parent_tick, parent_index,
                LEAST($6, GREATEST($5, deposit))::float8,
                visits, accepted_children, best_improvement, $2
           FROM child
         ON CONFLICT (epoch, identity, parent_tick, parent_index) DO UPDATE SET
             pheromone = EXCLUDED.pheromone,
             visits = EXCLUDED.visits,
             accepted_children = EXCLUDED.accepted_children,
             best_improvement = EXCLUDED.best_improvement,
             updated_tick = EXCLUDED.updated_tick,
             updated_at = now()",
    )
    .bind(epoch)
    .bind(tick)
    .bind(scale)
    .bind(half_life)
    .bind(state.ant_colony.pheromone_min)
    .bind(state.ant_colony.pheromone_max)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

fn nonce_rules(rules: &Value) -> Option<(i64, i64, i64, i64)> {
    Some((
        rules.get("lMin")?.as_i64()?,
        rules.get("lMax")?.as_i64()?,
        rules.get("kMin")?.as_i64()?,
        rules.get("kMax")?.as_i64()?,
    ))
}

/// Provider context field; zero means the provider did not cap children.
fn max_children_per_parent(raw: &Value) -> i64 {
    raw.get("maxChildrenPerParent")
        .or_else(|| raw.get("max_children_per_parent"))
        .and_then(Value::as_i64)
        .filter(|value| *value > 0)
        .unwrap_or(0)
}

/// Choose L/K from the live ranges. L and K are excluded from the walk seed,
/// so this diversifies the anti-attractor without changing candidate identity.
#[allow(clippy::too_many_arguments)]
fn random_nonce_knobs(
    worker_id: &str,
    lease_id: &str,
    ordinal: u64,
    epoch: i64,
    l_min: u8,
    l_max: u8,
    k_min: u8,
    k_max: u8,
) -> (u8, u8) {
    let mut hasher = Sha256::new();
    hasher.update(worker_id.as_bytes());
    hasher.update(b"|nonce|");
    hasher.update(lease_id.as_bytes());
    hasher.update(ordinal.to_be_bytes());
    hasher.update(epoch.to_be_bytes());
    let digest = hasher.finalize();
    let l_span = (l_max.saturating_sub(l_min) as u16) + 1;
    let k_span = (k_max.saturating_sub(k_min) as u16) + 1;
    let l_pick = u16::from_be_bytes([digest[0], digest[1]]) % l_span;
    let k_pick = u16::from_be_bytes([digest[2], digest[3]]) % k_span;
    (l_min + l_pick as u8, k_min + k_pick as u8)
}

/// Canonical nonce bytes: algo 1, mode 2 + L, K, then 29 hash bytes.
///
/// The hash input is `worker_id|lease_id|counter|epoch`. A plain virtual-root
/// child carries K = 0; the root-bootstrap arm may carry a wandering K, and an
/// ant child uses the epoch's minimum K.
fn canonical_nonce(
    worker_id: &str,
    lease_id: &str,
    counter: u64,
    epoch: i64,
    l: u8,
    k: u8,
    seed: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut nonce = if let Some(seed) = seed {
        *seed
    } else {
        let mut hasher = Sha256::new();
        hasher.update(worker_id.as_bytes());
        hasher.update(b"|");
        hasher.update(lease_id.as_bytes());
        hasher.update(b"|");
        hasher.update(counter.to_be_bytes());
        hasher.update(b"|");
        hasher.update(epoch.to_be_bytes());
        let digest = hasher.finalize();
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&digest);
        nonce
    };
    nonce[0] = 1;
    nonce[1] = 0x20 | (l & 0x0f);
    nonce[2] = k;
    nonce[24..].fill(0);
    nonce
}

/// Convert the provider's target sequence into one target byte per character.
///
/// `task_data.targets` is one character per target (`"0101..."`), not a packed
/// bitstream. `8760 + shift_limit` characters are required; each becomes one
/// 0/1 byte and trailing characters are ignored.
pub fn targets_from_bits(raw: &str, shift_limit: i64) -> Result<Vec<u8>, &'static str> {
    if shift_limit < 0 {
        return Err("shift_limit is negative");
    }
    let required = WINDOW_WIDTH
        .checked_add(shift_limit as usize)
        .ok_or("target length overflows")?;
    let bytes = raw.as_bytes();
    if bytes.len() < required {
        return Err("target sequence is shorter than WINDOW_WIDTH+shift_limit");
    }
    if !bytes[..required]
        .iter()
        .all(|byte| *byte == b'0' || *byte == b'1')
    {
        return Err("target sequence contains bytes other than 0 and 1");
    }
    Ok(bytes[..required]
        .iter()
        .map(|byte| u8::from(*byte == b'1'))
        .collect())
}

fn u32_field(value: i64, field: &'static str) -> Result<u32, GrantError> {
    u32::try_from(value).map_err(|_| {
        tracing::warn!(field, value, "epoch value does not fit u32");
        miss(StatusCode::SERVICE_UNAVAILABLE, "invalid_epoch_context")
    })
}

fn decode_base64_32(value: &str) -> Option<[u8; 32]> {
    let value = value.trim();
    let engines = [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(value) {
            if let Ok(array) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return Some(array);
            }
        }
    }
    None
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    value
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(pair, 16).ok()
        })
        .collect()
}

fn canonical_hex32(value: &str) -> Option<String> {
    let bytes = decode_hex(value.trim())?;
    let array = <[u8; 32]>::try_from(bytes.as_slice()).ok()?;
    Some(hex(&array))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn api_error(status: StatusCode, error: &str) -> Response {
    (
        status,
        Json(ErrorResponse {
            error: error.to_owned(),
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests;
