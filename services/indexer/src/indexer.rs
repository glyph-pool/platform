//! Read-only provider indexer.
//!
//! Every poll is: context → assignments → tenant → (when ready) anchor and
//! task data. All writes are local Postgres upserts. The provider client is
//! structurally read-only, so no submit/claim/release path exists here.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::{extract::State, http::StatusCode, routing::get, Json, Router};
use chrono::Utc;
use glyph_pool_common::{Counter, Gauge, Metrics};
use glyph_pool_provider::{
    Anchor, Balance, ComputorMine, Context, Fetched, FetchedOrNotModified, IdsBatches, ParentAnn,
    PoolAssignments, PredictionIdentities, ProviderClient, ProviderError, RootAnn, Solution,
    TaskData, Tenant, Tree,
};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use thiserror::Error;
use tokio::task::JoinSet;

use crate::{config::IndexerConfig, status::Snapshot};

const INDEXER_FETCH_CONCURRENCY: usize = 12;

/// What a single poll achieved.
#[derive(Debug, Clone)]
pub struct PollOutcome {
    /// True when context and assignments were complete and persisted.
    pub ready: bool,
    pub assignments: usize,
    /// Populated when `ready` is false.
    pub reason: Option<String>,
    pub not_modified: bool,
}

/// A poll failure. The message is sanitized before it is stored or returned.
#[derive(Debug, Error)]
pub enum PollFailure {
    #[error("provider: {0}")]
    Provider(#[from] ProviderError),
    #[error("database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("{0}")]
    Incomplete(String),
}

impl PollFailure {
    pub fn is_auth(&self) -> bool {
        matches!(self, Self::Provider(error) if error.is_unauthorized())
    }

    pub fn is_transient(&self) -> bool {
        match self {
            Self::Provider(error) => error.is_transient(),
            Self::Database(error) => matches!(
                error,
                sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_)
            ),
            Self::Incomplete(_) => false,
        }
    }
}

#[derive(Clone)]
pub struct IndexerState {
    pool: PgPool,
    provider: Arc<ProviderClient>,
    config: Arc<IndexerConfig>,
    snapshot: Arc<RwLock<Snapshot>>,
    metrics: Metrics,
    counters: Counters,
    gauges: Gauges,
}

#[derive(Clone)]
struct Counters {
    polls: Counter,
    poll_errors: Counter,
    context_fetched: Counter,
    assignments_fetched: Counter,
    tenant_fetched: Counter,
    anchors_fetched: Counter,
    task_data_fetched: Counter,
    not_modified: Counter,
    prediction_fetched: Counter,
    roots_fetched: Counter,
    unauthorized: Counter,
    db_errors: Counter,
}

#[derive(Clone)]
struct Gauges {
    epoch: Gauge,
    tick: Gauge,
    assignments: Gauge,
    live: Gauge,
    should_mine_for: Gauge,
    qualified: Gauge,
    tenant_float: Gauge,
    stale: Gauge,
    ready: Gauge,
}

struct ContextPersist<'a> {
    value: &'a Context,
    raw: &'a [u8],
    etag: Option<&'a str>,
}

struct PersistBundle<'a> {
    context: Option<ContextPersist<'a>>,
    assignments: &'a PoolAssignments,
    assignments_raw: &'a [u8],
    tenant: &'a Tenant,
    tenant_raw: &'a [u8],
    anchor: Option<(&'a Anchor, &'a [u8], Option<&'a str>)>,
    task: Option<(&'a TaskData, &'a [u8])>,
    prediction: Option<(&'a PredictionIdentities, &'a [u8])>,
    roots: &'a [Fetched<RootAnn>],
    balances: &'a [Fetched<Balance>],
    computors: Option<&'a Fetched<ComputorMine>>,
    trees: &'a [TreeFetch],
    parent_anns: &'a [Fetched<ParentAnn>],
    receipts: &'a [Fetched<Solution>],
    tree_sync: &'a [TreeSync],
    success: bool,
    error: Option<&'a str>,
}

struct TreeFetchOutcome {
    identity: String,
    pages: Vec<Fetched<Tree>>,
    next_cursor: Option<i64>,
    fetched: bool,
    error: Option<&'static str>,
}

async fn fetch_tree_pages(
    provider: Arc<ProviderClient>,
    identity: String,
    mut cursor: Option<i64>,
    pages_limit: usize,
) -> TreeFetchOutcome {
    let mut pages = Vec::new();
    let mut error = None;
    for _ in 0..pages_limit.max(1) {
        match provider.tree(&identity, cursor, None).await {
            Ok(FetchedOrNotModified::Fetched(fetched)) => {
                let next = fetched.value.next_cursor;
                let empty = fetched
                    .value
                    .nodes
                    .as_ref()
                    .is_none_or(|nodes| nodes.is_empty());
                let last = next.is_none() || empty || next == cursor;
                cursor = if last { None } else { next };
                pages.push(fetched);
                if last {
                    break;
                }
            }
            Ok(FetchedOrNotModified::NotModified { .. }) => break,
            Err(fetch_error) => {
                error = Some(provider_error_code(&fetch_error));
                tracing::debug!(identity = %identity, error = %fetch_error, "tree fetch failed");
                break;
            }
        }
    }
    let fetched = !pages.is_empty();
    TreeFetchOutcome {
        identity,
        pages,
        next_cursor: cursor,
        fetched,
        error,
    }
}

struct TreeFetch {
    identity: String,
    pages: Vec<Fetched<Tree>>,
}

struct TreeSync {
    identity: String,
    next_cursor: Option<i64>,
    fetched: bool,
    error: Option<String>,
}

impl IndexerState {
    pub fn new(
        pool: PgPool,
        provider: ProviderClient,
        config: Arc<IndexerConfig>,
        metrics: Metrics,
    ) -> Self {
        Self {
            pool,
            provider: Arc::new(provider),
            config,
            snapshot: Arc::new(RwLock::new(Snapshot {
                source: "provider".to_owned(),
                ..Snapshot::default()
            })),
            counters: Counters {
                polls: metrics.counter("indexer_polls"),
                poll_errors: metrics.counter("indexer_poll_errors"),
                context_fetched: metrics.counter("indexer_context_fetched"),
                assignments_fetched: metrics.counter("indexer_assignments_fetched"),
                tenant_fetched: metrics.counter("indexer_tenant_fetched"),
                anchors_fetched: metrics.counter("indexer_anchors_fetched"),
                task_data_fetched: metrics.counter("indexer_task_data_fetched"),
                not_modified: metrics.counter("indexer_context_not_modified"),
                prediction_fetched: metrics.counter("indexer_prediction_fetched"),
                roots_fetched: metrics.counter("indexer_roots_fetched"),
                unauthorized: metrics.counter("indexer_unauthorized"),
                db_errors: metrics.counter("indexer_db_errors"),
            },
            gauges: Gauges {
                epoch: metrics.gauge("indexer_epoch"),
                tick: metrics.gauge("indexer_tick"),
                assignments: metrics.gauge("indexer_assignments"),
                live: metrics.gauge("indexer_assignments_live"),
                should_mine_for: metrics.gauge("indexer_assignments_should_mine_for"),
                qualified: metrics.gauge("indexer_assignments_qualified"),
                tenant_float: metrics.gauge("indexer_tenant_float"),
                stale: metrics.gauge("indexer_stale"),
                ready: metrics.gauge("indexer_ready"),
            },
            metrics,
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Current status, with staleness computed against the configured window.
    pub fn status(&self) -> crate::status::IndexerStatus {
        self.snapshot()
            .status(Utc::now(), self.config.stale_after.as_secs() as i64)
    }

    /// Run until the process exits. Sleeps `INDEXER_INTERVAL_SECS` after a good
    /// poll; a failing provider backs off, and a 401 backs off hard without
    /// repeated warning logs.
    pub async fn run(self) {
        let mut backoff = self.config.interval;
        let mut last_logged_error: Option<String> = None;
        let mut last_epoch_tick: Option<(i64, i64)> = None;

        loop {
            let wait = match self.poll_once().await {
                Ok(outcome) if outcome.ready => {
                    backoff = self.config.interval;
                    last_logged_error = None;
                    let status = self.status();
                    self.sync_gauges(&status);
                    if last_epoch_tick != Some((status.epoch, status.tick)) {
                        last_epoch_tick = Some((status.epoch, status.tick));
                        tracing::info!(
                            epoch = status.epoch,
                            tick = status.tick,
                            assignments = status.assignments,
                            should_mine_for = status.should_mine_for,
                            qualified = status.qualified,
                            "indexed provider snapshot"
                        );
                    }
                    self.config.interval
                }
                Ok(outcome) => {
                    let reason = outcome.reason.unwrap_or_else(|| "not ready".to_owned());
                    if last_logged_error.as_deref() != Some(reason.as_str()) {
                        tracing::warn!(%reason, "provider context not ready yet");
                        last_logged_error = Some(reason);
                    }
                    self.metrics.set_ready(false);
                    self.sync_gauges(&self.status());
                    self.config.interval.min(Duration::from_secs(5))
                }
                Err(error) => {
                    let message = sanitized_failure(&error);
                    if last_logged_error.as_deref() != Some(message.as_str()) {
                        tracing::warn!(%message, "provider poll failed");
                        last_logged_error = Some(message);
                    }
                    if error.is_auth() {
                        self.counters.unauthorized.inc();
                        // Credentials will not fix themselves on the next
                        // second; retry slowly and stay quiet.
                        backoff = self.config.interval.max(Duration::from_secs(300));
                    } else if error.is_transient() {
                        backoff = (backoff * 2).min(Duration::from_secs(600));
                    } else {
                        backoff = self.config.interval;
                    }
                    backoff
                }
            };

            let status = self.status();
            self.sync_gauges(&status);
            self.metrics.set_ready(status.ready);
            // Wake periodically so `/readyz` and the stale gauge flip on time
            // even when the poll interval is long.
            let mut remaining = wait;
            while !remaining.is_zero() {
                let chunk = remaining.min(Duration::from_secs(5));
                tokio::time::sleep(chunk).await;
                remaining = remaining.saturating_sub(chunk);
                let status = self.status();
                self.sync_gauges(&status);
                self.metrics.set_ready(status.ready);
            }
        }
    }

    /// One poll. Visible for tests. Failures are recorded on the snapshot and
    /// in `indexer_state` before being returned.
    pub async fn poll_once(&self) -> Result<PollOutcome, PollFailure> {
        self.counters.polls.inc();
        match self.poll_attempt().await {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                self.record_failure(&error).await;
                Err(error)
            }
        }
    }

    async fn poll_attempt(&self) -> Result<PollOutcome, PollFailure> {
        let now = Utc::now();

        let stored_etag = self.snapshot().context_etag;
        let (context, context_raw, context_etag, not_modified) =
            match self.provider.context(stored_etag.as_deref()).await? {
                FetchedOrNotModified::Fetched(fetched) => {
                    self.counters.context_fetched.inc();
                    (fetched.value, Some(fetched.raw), fetched.etag, false)
                }
                FetchedOrNotModified::NotModified { etag, .. } => {
                    self.counters.not_modified.inc();
                    let stored = self
                        .load_latest_context()
                        .await
                        .map_err(PollFailure::Database)?
                        .ok_or_else(|| {
                            PollFailure::Incomplete(
                                "context not modified but no stored snapshot exists".to_owned(),
                            )
                        })?;
                    let etag = etag.or(stored.etag).or(stored_etag);
                    (stored.value, None, etag, true)
                }
            };
        let context_persist = context_raw.as_deref().map(|raw| ContextPersist {
            value: &context,
            raw,
            etag: context_etag.as_deref(),
        });

        let assignments = self.provider.assignments().await?;
        self.counters.assignments_fetched.inc();
        let tenant = self.provider.tenant().await?;
        self.counters.tenant_fetched.inc();
        // Seat projection is advisory evidence: a missing feed keeps the
        // assignment's qualified flag but leaves nextEpochPosition null.
        let prediction = match self.provider.prediction_identities(false).await {
            Ok(fetched) => {
                self.counters.prediction_fetched.inc();
                Some(fetched)
            }
            Err(error) => {
                tracing::debug!(%error, "prediction identity feed unavailable");
                None
            }
        };

        let seeds = assignments.value.seeds.clone().unwrap_or_default();
        let live = seeds.iter().filter(|seed| seed.live).count();
        let should_mine_for = seeds.iter().filter(|seed| seed.should_mine_for).count();
        let qualified = seeds.iter().filter(|seed| seed.qualified).count();

        let context_problem = context_problem(&context);
        let epoch_problem = (assignments.value.epoch != context.epoch).then(|| {
            format!(
                "assignment epoch {} does not match context epoch {}",
                assignments.value.epoch, context.epoch
            )
        });
        let problem = context_problem.or(epoch_problem);

        let mut anchor_data: Option<Fetched<Anchor>> = None;
        let mut task_data: Option<Fetched<TaskData>> = None;
        let mut roots: Vec<Fetched<RootAnn>> = Vec::new();
        let mut balances: Vec<Fetched<Balance>> = Vec::new();
        let mut computors: Option<Fetched<ComputorMine>> = None;
        let mut batches: Option<Fetched<IdsBatches>> = None;
        let mut trees: Vec<TreeFetch> = Vec::new();
        let mut parent_anns: Vec<Fetched<ParentAnn>> = Vec::new();
        let mut receipts: Vec<Fetched<Solution>> = Vec::new();
        let mut tree_sync: Vec<TreeSync> = Vec::new();
        let mut inventory_errors: Vec<String> = Vec::new();

        if problem.is_none() {
            // The scheduler leases join provider_roots with `should_mine_for`;
            // fetch every eligible root by default so coverage never caps
            // scheduler work silently.
            let eligible: Vec<&glyph_pool_provider::PoolSeed> =
                seeds.iter().filter(|seed| seed.should_mine_for).collect();
            let root_candidates = if eligible.is_empty() {
                seeds.iter().collect::<Vec<_>>()
            } else {
                eligible
            };
            let limit = if self.config.root_sample == 0 {
                root_candidates.len()
            } else {
                self.config.root_sample.min(root_candidates.len())
            };
            for seed in root_candidates.into_iter().take(limit) {
                match self.provider.root_ann(&seed.identity).await {
                    Ok(fetched) => {
                        self.counters.roots_fetched.inc();
                        roots.push(fetched);
                    }
                    Err(error) if error.is_unauthorized() => {
                        note_optional_error(&mut inventory_errors, provider_error_code(&error));
                        break;
                    }
                    Err(error) => {
                        note_optional_error(&mut inventory_errors, provider_error_code(&error));
                        tracing::debug!(identity = %seed.identity, %error, "root ANN fetch failed");
                    }
                }
            }

            let limit = if self.config.balance_sample == 0 {
                seeds.len()
            } else {
                self.config.balance_sample.min(seeds.len())
            };
            let batch = self.config.balance_batch.max(1);
            for (index, seed) in seeds.iter().take(limit).enumerate() {
                match self.provider.balance(&seed.identity).await {
                    Ok(fetched) => balances.push(fetched),
                    Err(error) if error.is_unauthorized() => {
                        note_optional_error(&mut inventory_errors, provider_error_code(&error));
                        break;
                    }
                    Err(error) => {
                        note_optional_error(&mut inventory_errors, provider_error_code(&error));
                        tracing::debug!(identity = %seed.identity, %error, "balance fetch failed");
                    }
                }
                if (index + 1) % batch == 0 && index + 1 < limit {
                    tokio::time::sleep(self.config.balance_pause).await;
                }
            }

            match self.provider.computors_mine().await {
                Ok(fetched) => computors = Some(fetched),
                Err(error) => {
                    note_optional_error(&mut inventory_errors, provider_error_code(&error));
                    tracing::debug!(%error, "computor feed unavailable");
                }
            }
            match self.provider.ids_batches().await {
                Ok(fetched) => batches = Some(fetched),
                Err(error) => {
                    note_optional_error(&mut inventory_errors, provider_error_code(&error));
                    tracing::debug!(%error, "id batches feed unavailable");
                }
            }

            // Bounded recent tree pages; the cursor comes from `tree_sync` so
            // each poll continues where the previous one stopped.
            let tree_targets: Vec<_> = seeds
                .iter()
                .filter(|seed| seed.should_mine_for)
                .take(if self.config.tree_sample == 0 {
                    usize::MAX
                } else {
                    self.config.tree_sample
                })
                .collect();
            let tree_ids: Vec<String> = tree_targets
                .iter()
                .map(|seed| seed.identity.clone())
                .collect();
            let cursors = match self.load_tree_cursors(context.epoch, &tree_ids).await {
                Ok(cursors) => cursors,
                Err(error) => {
                    note_optional_error(&mut inventory_errors, "database_error");
                    tracing::debug!(%error, "tree cursor load failed");
                    HashMap::new()
                }
            };
            // Fetch identities in bounded parallel batches. Sequential reads
            // made the full 180-ID inventory take longer than the chain
            // latency it feeds.
            for chunk in tree_targets.chunks(INDEXER_FETCH_CONCURRENCY) {
                let mut set = JoinSet::new();
                for seed in chunk {
                    let provider = self.provider.clone();
                    let identity = seed.identity.clone();
                    let cursor = cursors.get(&identity).copied().flatten();
                    let pages_limit = self.config.tree_pages.max(1);
                    set.spawn(async move {
                        fetch_tree_pages(provider, identity, cursor, pages_limit).await
                    });
                }
                while let Some(joined) = set.join_next().await {
                    let outcome = joined.map_err(|error| {
                        PollFailure::Incomplete(format!("tree fetch task failed: {error}"))
                    })?;
                    if let Some(code) = outcome.error {
                        note_optional_error(&mut inventory_errors, code);
                    }
                    if !outcome.pages.is_empty() {
                        trees.push(TreeFetch {
                            identity: outcome.identity.clone(),
                            pages: outcome.pages,
                        });
                    }
                    tree_sync.push(TreeSync {
                        identity: outcome.identity,
                        next_cursor: outcome.next_cursor,
                        fetched: outcome.fetched,
                        error: outcome.error.map(str::to_owned),
                    });
                }
            }

            // Parent ANN evidence for the nodes just read, capped per poll.
            let mut parents: HashSet<(i64, i64)> = HashSet::new();
            for tree in &trees {
                for page in &tree.pages {
                    for node in page.value.nodes.iter().flatten() {
                        // Fetch each tree node's own ANN. A child lease
                        // inherits this network, and a deeper node's parent ANN
                        // is already covered by the parent node's own row. This
                        // is what lets the scheduler extend a fresh root child;
                        // fetching only parent links left root children
                        // unreachable.
                        if node.self_index != u32::MAX as i64 && node.self_tick > 0 {
                            parents.insert((node.self_tick, node.self_index));
                        }
                    }
                }
            }
            let parent_limit = if self.config.parent_ann_sample == 0 {
                parents.len()
            } else {
                self.config.parent_ann_sample
            };
            // Newest nodes first: a fresh accepted child must be extendable on
            // the next poll even when the per-poll ANN budget is bounded.
            let mut parent_targets: Vec<(i64, i64)> = parents.into_iter().collect();
            parent_targets.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
            parent_targets.truncate(parent_limit);
            for chunk in parent_targets.chunks(INDEXER_FETCH_CONCURRENCY) {
                let mut set = JoinSet::new();
                for (tick, index) in chunk {
                    let provider = self.provider.clone();
                    let tick = *tick;
                    let index = *index;
                    set.spawn(async move { (tick, index, provider.parent_ann(tick, index).await) });
                }
                while let Some(joined) = set.join_next().await {
                    let (tick, index, result) = joined.map_err(|error| {
                        PollFailure::Incomplete(format!("parent ANN task failed: {error}"))
                    })?;
                    match result {
                        Ok(fetched) => {
                            tracing::debug!(tick, index, "indexed extendable tree node ANN");
                            parent_anns.push(fetched);
                        }
                        Err(error) if error.is_unauthorized() => {
                            note_optional_error(&mut inventory_errors, provider_error_code(&error));
                        }
                        Err(error) => {
                            note_optional_error(&mut inventory_errors, provider_error_code(&error));
                            tracing::debug!(tick, index, %error, "parent ANN fetch failed");
                        }
                    }
                }
            }

            if self.config.receipt_sample > 0 {
                match self.load_receipt_ids(self.config.receipt_sample).await {
                    Ok(ids) => {
                        for dedup_id in ids {
                            match self.provider.solution(&dedup_id).await {
                                Ok(fetched) => receipts.push(fetched),
                                Err(error) => {
                                    note_optional_error(
                                        &mut inventory_errors,
                                        provider_error_code(&error),
                                    );
                                    tracing::debug!(%dedup_id, %error, "receipt fetch failed");
                                }
                            }
                        }
                    }
                    Err(error) => {
                        note_optional_error(&mut inventory_errors, "database_error");
                        tracing::debug!(%error, "receipt id load failed");
                    }
                }
            }
        }
        if problem.is_none() {
            if let Ok(fetched) = self.provider.anchor(None).await {
                self.counters.anchors_fetched.inc();
                if fetched.value.status == "ok" {
                    if let Some(tick) = fetched.value.tick {
                        // Provider anchor ticks can lead the latest context tick
                        // by a few ticks; accept anchors inside the freshness
                        // horizon instead of dropping the newest task data.
                        if tick >= 0
                            && tick
                                <= context
                                    .tick
                                    .saturating_add(context.freshness_window_ticks.max(0))
                        {
                            if let Ok(task) = self.provider.task_data(tick).await {
                                self.counters.task_data_fetched.inc();
                                task_data = Some(task);
                            }
                        }
                    }
                }
                anchor_data = Some(fetched);
            }
        }

        let success = problem.is_none();
        inventory_errors.sort();
        inventory_errors.dedup();
        let bundle = PersistBundle {
            context: context_persist,
            assignments: &assignments.value,
            assignments_raw: &assignments.raw,
            tenant: &tenant.value,
            tenant_raw: &tenant.raw,
            anchor: anchor_data.as_ref().map(|fetched| {
                (
                    &fetched.value,
                    fetched.raw.as_slice(),
                    fetched.etag.as_deref(),
                )
            }),
            task: task_data
                .as_ref()
                .map(|fetched| (&fetched.value, fetched.raw.as_slice())),
            prediction: prediction
                .as_ref()
                .map(|fetched| (&fetched.value, fetched.raw.as_slice())),
            roots: &roots,
            balances: &balances,
            computors: computors.as_ref(),
            trees: &trees,
            parent_anns: &parent_anns,
            receipts: &receipts,
            tree_sync: &tree_sync,
            success,
            error: if success {
                None
            } else {
                Some("context_incomplete")
            },
        };
        self.persist(bundle).await.map_err(|error| {
            self.counters.db_errors.inc();
            PollFailure::Database(error)
        })?;

        let initial_tick = context.initial_tick.unwrap_or(0).max(0);
        let mut snapshot = self
            .snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        snapshot.epoch = context.epoch;
        snapshot.tick = context.tick;
        snapshot.initial_tick = initial_tick;
        snapshot.threshold = context.threshold;
        snapshot.advance_threshold = context.advance_threshold;
        snapshot.population_threshold = context.population_threshold;
        snapshot.freshness_window = context.freshness_window_ticks;
        snapshot.assignments = seeds.len() as i64;
        snapshot.live = live as i64;
        snapshot.should_mine_for = should_mine_for as i64;
        snapshot.qualified = qualified as i64;
        snapshot.qualified_indexed = assignments.value.qualified_indexed;
        snapshot.seats_known = assignments.value.qualified_indexed;
        snapshot.tenant_float = Some(tenant.value.float);
        snapshot.tenant = Some(assignments.value.tenant.clone());
        snapshot.last_attempt_at = Some(now);
        snapshot.context_etag = context_etag;
        snapshot.batch_count = batches
            .as_ref()
            .and_then(|fetched| fetched.value.batches.as_ref())
            .map_or(0, |batches| batches.len() as i64);
        snapshot.inventory_errors = inventory_errors.clone();
        if success {
            snapshot.anchor_tick = anchor_data.as_ref().and_then(|fetched| fetched.value.tick);
            snapshot.last_success_at = Some(now);
            snapshot.last_error = None;
            snapshot.complete = true;
        } else {
            snapshot.last_error = Some("context_incomplete".to_owned());
        }
        drop(snapshot);

        let status = self.status();
        self.sync_gauges(&status);
        self.metrics.set_ready(status.ready);

        Ok(PollOutcome {
            ready: success,
            assignments: seeds.len(),
            reason: problem,
            not_modified,
        })
    }

    /// Persist a failure and keep the in-process snapshot honest.
    async fn record_failure(&self, error: &PollFailure) -> String {
        self.counters.poll_errors.inc();
        let message = error_code(error).to_owned();
        if let Err(db_error) = sqlx::query(
            "UPDATE indexer_state SET last_attempt_at = now(), last_error = $1 \
             WHERE singleton",
        )
        .bind(&message)
        .execute(&self.pool)
        .await
        {
            self.counters.db_errors.inc();
            tracing::warn!(error = %db_error, "failed to record indexer error");
        }
        {
            let mut snapshot = self
                .snapshot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snapshot.last_attempt_at = Some(Utc::now());
            snapshot.last_error = Some(message.clone());
        }
        let status = self.status();
        self.metrics.set_ready(status.ready);
        self.sync_gauges(&status);
        message
    }

    fn sync_gauges(&self, status: &crate::status::IndexerStatus) {
        self.gauges.epoch.set(status.epoch.max(0) as u64);
        self.gauges.tick.set(status.tick.max(0) as u64);
        self.gauges
            .assignments
            .set(status.assignments.max(0) as u64);
        self.gauges.live.set(status.live.max(0) as u64);
        self.gauges
            .should_mine_for
            .set(status.should_mine_for.max(0) as u64);
        self.gauges.qualified.set(status.qualified.max(0) as u64);
        self.gauges
            .tenant_float
            .set(status.tenant_float.unwrap_or(0).max(0) as u64);
        self.gauges.stale.set(u64::from(status.stale));
        self.gauges.ready.set(u64::from(status.ready));
    }

    async fn load_latest_context(&self) -> Result<Option<StoredContext>, sqlx::Error> {
        let row = sqlx::query("SELECT raw, etag FROM epoch_contexts ORDER BY epoch DESC LIMIT 1")
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let raw: serde_json::Value = row.try_get("raw")?;
        let etag: Option<String> = row.try_get("etag")?;
        let value: Context = serde_json::from_value(raw).map_err(|error| {
            sqlx::Error::Decode(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error,
            )))
        })?;
        Ok(Some(StoredContext { value, etag }))
    }

    async fn load_tree_cursors(
        &self,
        epoch: i64,
        identities: &[String],
    ) -> Result<HashMap<String, Option<i64>>, sqlx::Error> {
        if identities.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = sqlx::query(
            "SELECT identity, next_cursor FROM tree_sync WHERE epoch = $1 AND identity = ANY($2)",
        )
        .bind(epoch)
        .bind(identities)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    row.get::<String, _>("identity"),
                    row.get::<Option<i64>, _>("next_cursor"),
                )
            })
            .collect())
    }

    async fn load_receipt_ids(&self, limit: usize) -> Result<Vec<String>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT dedup_id FROM submissions
             WHERE dedup_id IS NOT NULL
             ORDER BY updated_at DESC
             LIMIT $1",
        )
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
    }

    /// Persisted inventory for the current epoch plus optional-feed errors.
    pub async fn inventory(&self) -> Result<crate::status::IndexerInventory, sqlx::Error> {
        let snapshot = self.snapshot();
        let epoch: Option<i64> = sqlx::query_scalar(
            "SELECT COALESCE(
                (SELECT epoch FROM indexer_state WHERE singleton),
                (SELECT max(epoch) FROM pool_assignments)
             )",
        )
        .fetch_one(&self.pool)
        .await?;
        let epoch = epoch.unwrap_or(0);
        let assignments = sqlx::query(
            "SELECT count(*) AS total,
                    count(*) FILTER (WHERE live) AS live,
                    count(*) FILTER (WHERE should_mine_for) AS should_mine_for,
                    count(*) FILTER (WHERE qualified) AS qualified
               FROM pool_assignments WHERE epoch = $1",
        )
        .bind(epoch)
        .fetch_one(&self.pool)
        .await?;
        let balances = sqlx::query(
            "SELECT count(*) FILTER (WHERE balance_qu IS NOT NULL) AS reported,
                    COALESCE(sum(balance_qu), 0)::bigint AS total
               FROM identity_balances WHERE epoch = $1",
        )
        .bind(epoch)
        .fetch_one(&self.pool)
        .await?;
        let counts = sqlx::query(
            "SELECT
                (SELECT count(*) FROM provider_roots WHERE epoch = $1) AS roots,
                (SELECT count(*) FROM tree_nodes WHERE epoch = $1) AS tree_nodes,
                (SELECT count(*) FROM parent_anns WHERE epoch = $1) AS parent_anns,
                (SELECT count(*) FROM computors WHERE epoch = $1) AS computors",
        )
        .bind(epoch)
        .fetch_one(&self.pool)
        .await?;
        let assignment_total: i64 = assignments.get("total");
        let reported: i64 = balances.get("reported");
        Ok(crate::status::IndexerInventory {
            epoch,
            assignments: assignment_total,
            live: assignments.get("live"),
            should_mine_for: assignments.get("should_mine_for"),
            qualified: assignments.get("qualified"),
            balances_reported: reported,
            balances_missing: (assignment_total - reported).max(0),
            total_balance_qu: balances.get("total"),
            roots_indexed: counts.get("roots"),
            tree_nodes: counts.get("tree_nodes"),
            parent_anns: counts.get("parent_anns"),
            computor_count: counts.get("computors"),
            batch_count: snapshot.batch_count,
            last_errors: snapshot.inventory_errors,
        })
    }

    async fn persist(&self, bundle: PersistBundle<'_>) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        persist_bundle(&mut tx, &bundle).await?;
        tx.commit().await
    }
}

struct StoredContext {
    value: Context,
    etag: Option<String>,
}

async fn persist_bundle(
    tx: &mut Transaction<'_, Postgres>,
    bundle: &PersistBundle<'_>,
) -> Result<(), sqlx::Error> {
    let context = bundle.context.as_ref();
    let epoch = context
        .map(|context| context.value.epoch)
        .unwrap_or(bundle.assignments.epoch);

    if let Some(context) = context {
        let value = context.value;
        let nonce_rules =
            serde_json::to_value(&value.nonce_rules).unwrap_or(serde_json::Value::Null);
        let raw: serde_json::Value =
            serde_json::from_slice(context.raw).unwrap_or(serde_json::Value::Null);
        sqlx::query(
            "INSERT INTO epoch_contexts (
                epoch, network_epoch, tick, initial_tick, threshold,
                advance_threshold, population_threshold, freshness_window,
                spectrum_digest, topology_hash, data_hash, nonce_rules, raw,
                raw_bytes, raw_sha256, etag, fetched_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14::bytea,$15,$16,now())
             ON CONFLICT (epoch) DO UPDATE SET
                network_epoch = EXCLUDED.network_epoch,
                tick = EXCLUDED.tick,
                initial_tick = EXCLUDED.initial_tick,
                threshold = EXCLUDED.threshold,
                advance_threshold = EXCLUDED.advance_threshold,
                population_threshold = EXCLUDED.population_threshold,
                freshness_window = EXCLUDED.freshness_window,
                spectrum_digest = EXCLUDED.spectrum_digest,
                topology_hash = EXCLUDED.topology_hash,
                data_hash = EXCLUDED.data_hash,
                nonce_rules = EXCLUDED.nonce_rules,
                raw = EXCLUDED.raw,
                raw_bytes = EXCLUDED.raw_bytes,
                raw_sha256 = EXCLUDED.raw_sha256,
                etag = EXCLUDED.etag,
                fetched_at = now()",
        )
        .bind(value.epoch)
        .bind(value.network_epoch)
        .bind(value.tick)
        .bind(value.initial_tick)
        .bind(value.threshold)
        .bind(value.advance_threshold)
        .bind(value.population_threshold)
        .bind(value.freshness_window_ticks)
        .bind(&value.spectrum_digest)
        .bind(&value.topology_hash)
        .bind(&value.data_hash)
        .bind(nonce_rules)
        .bind(raw)
        .bind(context.raw.to_vec())
        .bind(sha256_hex(context.raw))
        .bind(context.etag)
        .execute(&mut **tx)
        .await?;
    }

    let assignments = bundle.assignments;
    let wallets = serde_json::to_value(&assignments.wallets).unwrap_or(serde_json::Value::Null);
    let assignments_raw: serde_json::Value =
        serde_json::from_slice(bundle.assignments_raw).unwrap_or(serde_json::Value::Null);
    sqlx::query(
        "INSERT INTO pool_snapshots (
            epoch, tenant, mining_limit, qualified_indexed, wallets, raw,
            raw_bytes, raw_sha256, fetched_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
         ON CONFLICT (epoch) DO UPDATE SET
            tenant = EXCLUDED.tenant,
            mining_limit = EXCLUDED.mining_limit,
            qualified_indexed = EXCLUDED.qualified_indexed,
            wallets = EXCLUDED.wallets,
            raw = EXCLUDED.raw,
            raw_bytes = EXCLUDED.raw_bytes,
            raw_sha256 = EXCLUDED.raw_sha256,
            fetched_at = now()",
    )
    .bind(assignments.epoch)
    .bind(&assignments.tenant)
    .bind(assignments.mining_limit)
    .bind(assignments.qualified_indexed)
    .bind(wallets)
    .bind(assignments_raw)
    .bind(bundle.assignments_raw.to_vec())
    .bind(sha256_hex(bundle.assignments_raw))
    .execute(&mut **tx)
    .await?;

    let positions: HashMap<&str, Option<i64>> = bundle
        .prediction
        .and_then(|(prediction, _)| prediction.identities.as_deref())
        .map(|identities| {
            identities
                .iter()
                .map(|identity| (identity.identity.as_str(), identity.next_epoch_position))
                .collect()
        })
        .unwrap_or_default();

    let seeds = assignments.seeds.as_deref().unwrap_or_default();
    let identities: Vec<String> = seeds.iter().map(|seed| seed.identity.clone()).collect();
    sqlx::query("DELETE FROM pool_assignments WHERE epoch = $1 AND identity <> ALL($2)")
        .bind(assignments.epoch)
        .bind(&identities)
        .execute(&mut **tx)
        .await?;

    for seed in seeds {
        let raw = serde_json::to_value(seed).unwrap_or(serde_json::Value::Null);
        sqlx::query(
            "INSERT INTO identities (identity, public_key, alias, tenant)
             VALUES ($1,$2,$3,$4)
             ON CONFLICT (identity) DO UPDATE SET
                public_key = EXCLUDED.public_key,
                alias = EXCLUDED.alias,
                tenant = EXCLUDED.tenant,
                updated_at = now()",
        )
        .bind(&seed.identity)
        .bind(&seed.public_key)
        .bind(&seed.alias)
        .bind(&seed.tenant)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            "INSERT INTO pool_assignments (
                epoch, identity, provider_id, public_key, alias, tenant, live,
                should_mine_for, priority, qualified, qualified_indexed,
                effective_bc_score, next_epoch_position, node, raw, fetched_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,now())
             ON CONFLICT (epoch, identity) DO UPDATE SET
                provider_id = EXCLUDED.provider_id,
                public_key = EXCLUDED.public_key,
                alias = EXCLUDED.alias,
                tenant = EXCLUDED.tenant,
                live = EXCLUDED.live,
                should_mine_for = EXCLUDED.should_mine_for,
                priority = EXCLUDED.priority,
                qualified = EXCLUDED.qualified,
                qualified_indexed = EXCLUDED.qualified_indexed,
                effective_bc_score = EXCLUDED.effective_bc_score,
                next_epoch_position = EXCLUDED.next_epoch_position,
                node = EXCLUDED.node,
                raw = EXCLUDED.raw,
                fetched_at = now()",
        )
        .bind(assignments.epoch)
        .bind(&seed.identity)
        .bind(&seed.id)
        .bind(&seed.public_key)
        .bind(&seed.alias)
        .bind(&seed.tenant)
        .bind(seed.live)
        .bind(seed.should_mine_for)
        .bind(seed.priority)
        .bind(seed.qualified)
        .bind(assignments.qualified_indexed)
        .bind(seed.effective_bc_score)
        .bind(positions.get(seed.identity.as_str()).copied().flatten())
        .bind(&seed.node)
        .bind(raw)
        .execute(&mut **tx)
        .await?;
    }

    let tenant_raw: serde_json::Value =
        serde_json::from_slice(bundle.tenant_raw).unwrap_or(serde_json::Value::Null);
    sqlx::query(
        "INSERT INTO tenants (tenant, float, source, raw, raw_bytes, raw_sha256, fetched_at)
         VALUES ($1,$2,$3,$4,$5,$6,now())
         ON CONFLICT (tenant) DO UPDATE SET
            float = EXCLUDED.float,
            source = EXCLUDED.source,
            raw = EXCLUDED.raw,
            raw_bytes = EXCLUDED.raw_bytes,
            raw_sha256 = EXCLUDED.raw_sha256,
            fetched_at = now()",
    )
    .bind(&bundle.tenant.tenant)
    .bind(bundle.tenant.float)
    .bind(&bundle.tenant.source)
    .bind(tenant_raw)
    .bind(bundle.tenant_raw.to_vec())
    .bind(sha256_hex(bundle.tenant_raw))
    .execute(&mut **tx)
    .await?;

    if let Some((anchor, raw_bytes, etag)) = bundle.anchor {
        let raw: serde_json::Value =
            serde_json::from_slice(raw_bytes).unwrap_or(serde_json::Value::Null);
        if let Some(tick) = anchor.tick {
            sqlx::query(
                "INSERT INTO anchors (
                    epoch, tick, status, digest, raw, raw_bytes, raw_sha256, etag, fetched_at
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
                 ON CONFLICT (epoch, tick) DO UPDATE SET
                    status = EXCLUDED.status,
                    digest = EXCLUDED.digest,
                    raw = EXCLUDED.raw,
                    raw_bytes = EXCLUDED.raw_bytes,
                    raw_sha256 = EXCLUDED.raw_sha256,
                    etag = EXCLUDED.etag,
                    fetched_at = now()",
            )
            .bind(anchor.epoch)
            .bind(tick)
            .bind(&anchor.status)
            .bind(&anchor.digest)
            .bind(raw)
            .bind(raw_bytes.to_vec())
            .bind(sha256_hex(raw_bytes))
            .bind(etag)
            .execute(&mut **tx)
            .await?;
        }
    }

    if let Some((task, raw_bytes)) = bundle.task {
        let raw: serde_json::Value =
            serde_json::from_slice(raw_bytes).unwrap_or(serde_json::Value::Null);
        let data_hash = context.map(|context| context.value.data_hash.as_str());
        sqlx::query(
            "INSERT INTO task_data (
                epoch, anchor_tick, valid, tick, base_hour, shift_limit, targets,
                data_hash, payload_hash, raw, raw_bytes, fetched_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now())
             ON CONFLICT (epoch, anchor_tick) DO UPDATE SET
                valid = EXCLUDED.valid,
                tick = EXCLUDED.tick,
                base_hour = EXCLUDED.base_hour,
                shift_limit = EXCLUDED.shift_limit,
                targets = EXCLUDED.targets,
                data_hash = COALESCE(EXCLUDED.data_hash, task_data.data_hash),
                payload_hash = EXCLUDED.payload_hash,
                raw = EXCLUDED.raw,
                raw_bytes = EXCLUDED.raw_bytes,
                fetched_at = now()",
        )
        .bind(task.epoch)
        .bind(task.anchor_tick)
        .bind(task.valid)
        .bind(task.tick)
        .bind(task.base_hour)
        .bind(task.shift_limit)
        .bind(&task.targets)
        .bind(data_hash)
        .bind(sha256_hex(raw_bytes))
        .bind(raw)
        .bind(raw_bytes.to_vec())
        .execute(&mut **tx)
        .await?;
    }

    if let Some((prediction, raw_bytes)) = bundle.prediction {
        let identities = prediction.identities.as_deref().unwrap_or_default();
        let ids: Vec<String> = identities
            .iter()
            .map(|identity| identity.identity.clone())
            .collect();
        sqlx::query("DELETE FROM prediction_identities WHERE epoch = $1 AND identity <> ALL($2)")
            .bind(prediction.epoch)
            .bind(&ids)
            .execute(&mut **tx)
            .await?;
        for identity in identities {
            let identity_raw = serde_json::to_value(identity).unwrap_or(serde_json::Value::Null);
            sqlx::query(
                "INSERT INTO prediction_identities (
                    epoch, identity, qualified, next_epoch_position, observed_tick,
                    raw, raw_bytes, raw_sha256, fetched_at
                 ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
                 ON CONFLICT (epoch, identity) DO UPDATE SET
                    qualified = EXCLUDED.qualified,
                    next_epoch_position = EXCLUDED.next_epoch_position,
                    observed_tick = EXCLUDED.observed_tick,
                    raw = EXCLUDED.raw,
                    raw_bytes = EXCLUDED.raw_bytes,
                    raw_sha256 = EXCLUDED.raw_sha256,
                    fetched_at = now()",
            )
            .bind(prediction.epoch)
            .bind(&identity.identity)
            .bind(identity.qualified)
            .bind(identity.next_epoch_position)
            .bind(identity.observed_tick)
            .bind(identity_raw)
            .bind(raw_bytes.to_vec())
            .bind(sha256_hex(raw_bytes))
            .execute(&mut **tx)
            .await?;
        }
    }

    for fetched in bundle.roots {
        let root = &fetched.value;
        let raw: serde_json::Value =
            serde_json::from_slice(&fetched.raw).unwrap_or(serde_json::Value::Null);
        let ann_sha256 = root
            .ann_hex
            .as_deref()
            .and_then(decode_hex)
            .map(|bytes| sha256_hex(&bytes));
        sqlx::query(
            "INSERT INTO provider_roots (
                epoch, identity, status, ann_bytes, ann_sha256, ann_hex,
                raw_sha256, raw_bytes, raw, fetched_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,now())
             ON CONFLICT (epoch, identity) DO UPDATE SET
                status = EXCLUDED.status,
                ann_bytes = EXCLUDED.ann_bytes,
                ann_sha256 = EXCLUDED.ann_sha256,
                ann_hex = EXCLUDED.ann_hex,
                raw_sha256 = EXCLUDED.raw_sha256,
                raw_bytes = EXCLUDED.raw_bytes,
                raw = EXCLUDED.raw,
                fetched_at = now()",
        )
        .bind(root.epoch)
        .bind(&root.identity)
        .bind(&root.status)
        .bind(root.ann_bytes)
        .bind(ann_sha256)
        .bind(&root.ann_hex)
        .bind(sha256_hex(&fetched.raw))
        .bind(&fetched.raw)
        .bind(raw)
        .execute(&mut **tx)
        .await?;
    }

    for fetched in bundle.balances {
        let balance = &fetched.value;
        let raw: serde_json::Value =
            serde_json::from_slice(&fetched.raw).unwrap_or(serde_json::Value::Null);
        sqlx::query(
            "INSERT INTO identity_balances (
                epoch, identity, balance_qu, deposit_qu, source, raw, raw_sha256, fetched_at
             ) VALUES ($1,$2,$3,NULL,'provider',$4,$5,now())
             ON CONFLICT (epoch, identity) DO UPDATE SET
                balance_qu = EXCLUDED.balance_qu,
                deposit_qu = COALESCE(EXCLUDED.deposit_qu, identity_balances.deposit_qu),
                source = EXCLUDED.source,
                raw = EXCLUDED.raw,
                raw_sha256 = EXCLUDED.raw_sha256,
                fetched_at = now()",
        )
        .bind(balance.epoch)
        .bind(&balance.identity)
        .bind(balance.balance)
        .bind(raw)
        .bind(sha256_hex(&fetched.raw))
        .execute(&mut **tx)
        .await?;
    }

    if let Some(fetched) = bundle.computors {
        let mine = &fetched.value;
        let identities = mine.identities.as_deref().unwrap_or_default();
        let ids: Vec<String> = identities
            .iter()
            .map(|identity| identity.identity.clone())
            .collect();
        sqlx::query("DELETE FROM computors WHERE epoch = $1 AND identity <> ALL($2)")
            .bind(mine.epoch)
            .bind(&ids)
            .execute(&mut **tx)
            .await?;
        for identity in identities {
            let raw = serde_json::to_value(identity).unwrap_or(serde_json::Value::Null);
            sqlx::query(
                "INSERT INTO computors (epoch, identity, seat_index, raw, fetched_at)
                 VALUES ($1,$2,NULL,$3,now())
                 ON CONFLICT (epoch, identity) DO UPDATE SET
                    seat_index = EXCLUDED.seat_index,
                    raw = EXCLUDED.raw,
                    fetched_at = now()",
            )
            .bind(mine.epoch)
            .bind(&identity.identity)
            .bind(raw)
            .execute(&mut **tx)
            .await?;
        }
    }

    for tree in bundle.trees {
        for page in &tree.pages {
            let epoch = page.value.epoch;
            for node in page.value.nodes.iter().flatten() {
                let raw = serde_json::to_value(node).unwrap_or(serde_json::Value::Null);
                let raw_bytes = serde_json::to_vec(node).unwrap_or_else(|_| Vec::new());
                sqlx::query(
                    "INSERT INTO tree_nodes (
                        epoch, identity, self_tick, self_index, parent_tick, parent_index,
                        anchor_tick, depth, score, shift, child_count, nonce,
                        raw, raw_bytes, raw_sha256, fetched_at
                     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,now())
                     ON CONFLICT (epoch, identity, self_tick, self_index) DO UPDATE SET
                        parent_tick = EXCLUDED.parent_tick,
                        parent_index = EXCLUDED.parent_index,
                        anchor_tick = EXCLUDED.anchor_tick,
                        depth = EXCLUDED.depth,
                        score = EXCLUDED.score,
                        shift = EXCLUDED.shift,
                        child_count = EXCLUDED.child_count,
                        nonce = EXCLUDED.nonce,
                        raw = EXCLUDED.raw,
                        raw_bytes = EXCLUDED.raw_bytes,
                        raw_sha256 = EXCLUDED.raw_sha256,
                        fetched_at = now()",
                )
                .bind(epoch)
                .bind(&tree.identity)
                .bind(node.self_tick)
                .bind(node.self_index)
                .bind(node.parent_tick)
                .bind(node.parent_index)
                .bind(node.anchor_tick)
                .bind(node.depth)
                .bind(node.score)
                .bind(node.shift)
                .bind(node.child_count)
                .bind(&node.nonce)
                .bind(raw)
                .bind(&raw_bytes)
                .bind(sha256_hex(&raw_bytes))
                .execute(&mut **tx)
                .await?;
            }
        }
    }

    for fetched in bundle.parent_anns {
        let ann = &fetched.value;
        let raw: serde_json::Value =
            serde_json::from_slice(&fetched.raw).unwrap_or(serde_json::Value::Null);
        let ann_sha256 = ann
            .ann_hex
            .as_deref()
            .and_then(decode_hex)
            .map(|bytes| sha256_hex(&bytes));
        sqlx::query(
            "INSERT INTO parent_anns (
                epoch, tick, index, status, ann_bytes, ann_sha256, ann_hex,
                raw_sha256, raw_bytes, raw, fetched_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now())
             ON CONFLICT (epoch, tick, index) DO UPDATE SET
                status = EXCLUDED.status,
                ann_bytes = EXCLUDED.ann_bytes,
                ann_sha256 = EXCLUDED.ann_sha256,
                ann_hex = EXCLUDED.ann_hex,
                raw_sha256 = EXCLUDED.raw_sha256,
                raw_bytes = EXCLUDED.raw_bytes,
                raw = EXCLUDED.raw,
                fetched_at = now()",
        )
        .bind(ann.epoch)
        .bind(ann.parent_tick)
        .bind(ann.parent_index)
        .bind(&ann.status)
        .bind(ann.ann_bytes)
        .bind(ann_sha256)
        .bind(&ann.ann_hex)
        .bind(sha256_hex(&fetched.raw))
        .bind(&fetched.raw)
        .bind(raw)
        .execute(&mut **tx)
        .await?;
    }

    for sync in bundle.tree_sync {
        sqlx::query(
            "INSERT INTO tree_sync (
                epoch, identity, next_cursor, last_success_at, last_error
             ) VALUES ($1,$2,$3,CASE WHEN $4 THEN now() ELSE NULL END,$5)
             ON CONFLICT (epoch, identity) DO UPDATE SET
                next_cursor = EXCLUDED.next_cursor,
                last_success_at = CASE
                    WHEN $4 THEN now() ELSE tree_sync.last_success_at END,
                last_error = EXCLUDED.last_error",
        )
        .bind(epoch)
        .bind(&sync.identity)
        .bind(sync.next_cursor)
        .bind(sync.fetched)
        .bind(&sync.error)
        .execute(&mut **tx)
        .await?;
    }

    for fetched in bundle.receipts {
        let solution = &fetched.value;
        let raw: serde_json::Value =
            serde_json::from_slice(&fetched.raw).unwrap_or(serde_json::Value::Null);
        let onchain = serde_json::to_value(&solution.onchain).unwrap_or(serde_json::Value::Null);
        sqlx::query(
            "INSERT INTO solution_receipts (
                dedup_id, epoch, identity, status, nonce, computed_score,
                computed_shift, reject_reason, onchain, raw, raw_bytes,
                raw_sha256, fetched_at
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now())
             ON CONFLICT (dedup_id) DO UPDATE SET
                epoch = EXCLUDED.epoch,
                identity = EXCLUDED.identity,
                status = EXCLUDED.status,
                nonce = EXCLUDED.nonce,
                computed_score = EXCLUDED.computed_score,
                computed_shift = EXCLUDED.computed_shift,
                reject_reason = EXCLUDED.reject_reason,
                onchain = EXCLUDED.onchain,
                raw = EXCLUDED.raw,
                raw_bytes = EXCLUDED.raw_bytes,
                raw_sha256 = EXCLUDED.raw_sha256,
                fetched_at = now()",
        )
        .bind(&solution.dedup_id)
        .bind(solution.epoch)
        .bind(&solution.identity)
        .bind(&solution.status)
        .bind(&solution.nonce)
        .bind(solution.computed_score)
        .bind(solution.computed_shift)
        .bind(&solution.reject_reason)
        .bind(onchain)
        .bind(raw)
        .bind(&fetched.raw)
        .bind(sha256_hex(&fetched.raw))
        .execute(&mut **tx)
        .await?;
    }

    let (next_epoch, next_tick) = if bundle.success {
        (Some(epoch), context.map(|context| context.value.tick))
    } else {
        (None, None)
    };
    sqlx::query(
        "UPDATE indexer_state SET
            epoch = COALESCE($1, epoch),
            tick = COALESCE($2, tick),
            last_attempt_at = now(),
            last_error = $3,
            context_etag = COALESCE($4, context_etag),
            last_success_at = CASE WHEN $5 THEN now() ELSE last_success_at END,
            source = 'provider'
         WHERE singleton",
    )
    .bind(next_epoch)
    .bind(next_tick)
    .bind(bundle.error)
    .bind(context.and_then(|context| context.etag))
    .bind(bundle.success)
    .execute(&mut **tx)
    .await?;

    Ok(())
}

fn context_problem(context: &Context) -> Option<String> {
    if context.epoch <= 0 {
        return Some("context epoch is not positive".to_owned());
    }
    if context.tick <= 0 {
        return Some("context tick is not positive".to_owned());
    }
    if context.initial_tick.unwrap_or(0) <= 0 {
        return Some("context initialTick is not positive".to_owned());
    }
    if context.threshold <= 0 {
        return Some("context threshold is not positive".to_owned());
    }
    if context.advance_threshold <= 0 {
        return Some("context advanceThreshold is not positive".to_owned());
    }
    if context.population_threshold <= 0 {
        return Some("context populationThreshold is not positive".to_owned());
    }
    if context.freshness_window_ticks <= 0 {
        return Some("context freshnessWindowTicks is not positive".to_owned());
    }
    for (name, digest) in [
        ("spectrumDigest", &context.spectrum_digest),
        ("topologyHash", &context.topology_hash),
        ("dataHash", &context.data_hash),
    ] {
        if !is_hex_64(digest) {
            return Some(format!("context {name} is not 64 hex characters"));
        }
    }
    if context.nonce_rules.algo_byte <= 0 {
        return Some("context nonceRules.algoByte is not positive".to_owned());
    }
    None
}

fn is_hex_64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Record an optional-feed failure as a stable code, bounded for the status
/// endpoint. Optional feeds never change readiness.
fn note_optional_error(errors: &mut Vec<String>, code: &'static str) {
    if errors.len() < 10 && !errors.iter().any(|existing| existing == code) {
        errors.push(code.to_owned());
    }
}

/// Stable, sanitized error code for a provider failure.
fn provider_error_code(provider: &ProviderError) -> &'static str {
    match provider {
        ProviderError::Unauthorized => "provider_unauthorized",
        ProviderError::Forbidden(_) => "provider_forbidden",
        ProviderError::Status { status: 429, .. } => "provider_rate_limited",
        ProviderError::Status { status, .. } if *status >= 500 => "provider_unavailable",
        ProviderError::Status { .. } => "provider_rejected",
        ProviderError::Decode(_) => "provider_malformed_json",
        ProviderError::Transport(_) => "provider_transport",
        ProviderError::Config(_) => "provider_config",
        ProviderError::InvalidArgument(_) => "provider_invalid_argument",
    }
}

/// Stable, sanitized error code for status and the DB cursor.
fn error_code(error: &PollFailure) -> &'static str {
    match error {
        PollFailure::Provider(provider) => provider_error_code(provider),
        PollFailure::Database(_) => "database_error",
        PollFailure::Incomplete(_) => "context_incomplete",
    }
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

fn sanitized_failure(error: &PollFailure) -> String {
    let message = error.to_string();
    let mut sanitized: String = message
        .chars()
        .map(|character| {
            if character.is_control() && character != ' ' {
                ' '
            } else {
                character
            }
        })
        .collect();
    if sanitized.chars().count() > 300 {
        sanitized = sanitized.chars().take(300).collect();
        sanitized.push('…');
    }
    sanitized
}

pub fn router(state: IndexerState) -> Router {
    Router::new()
        .route("/v1/indexer/status", get(status_handler))
        .route("/v1/indexer/inventory", get(inventory_handler))
        .with_state(state)
}

async fn status_handler(State(state): State<IndexerState>) -> Json<crate::status::IndexerStatus> {
    Json(state.status())
}

async fn inventory_handler(
    State(state): State<IndexerState>,
) -> Result<Json<crate::status::IndexerInventory>, StatusCode> {
    state.inventory().await.map(Json).map_err(|error| {
        tracing::warn!(%error, "failed to read indexer inventory");
        StatusCode::SERVICE_UNAVAILABLE
    })
}
