//! Indexer configuration derived from the environment.

use std::{env, time::Duration};

use anyhow::{Context, Result};
use glyph_pool_provider::ProviderConfig;

pub const DEFAULT_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_STALENESS_SECS: u64 = 180;
/// How many scheduler-eligible identities get a root ANN fetched per poll;
/// 0 means all. Scheduler leases join `provider_roots` with
/// `should_mine_for=true`, so all is the production default.
pub const DEFAULT_ROOT_SAMPLE: usize = 0;
/// How many assignments get a balance read per poll; 0 means all.
pub const DEFAULT_BALANCE_SAMPLE: usize = 0;
/// Balance reads are issued in bounded chunks, with a short pause between
/// chunks, so a full inventory does not burst the provider.
pub const DEFAULT_BALANCE_BATCH: usize = 20;
pub const DEFAULT_BALANCE_PAUSE_MS: u64 = 50;
/// How many identities get a recent tree page ingested per poll.
pub const DEFAULT_TREE_SAMPLE: usize = 20;
pub const DEFAULT_TREE_PAGES: usize = 1;
/// Upper bound on parent ANN reads in one poll.
pub const DEFAULT_PARENT_ANN_SAMPLE: usize = 20;
/// Upper bound on solution receipts refreshed from `submissions` per poll.
pub const DEFAULT_RECEIPT_SAMPLE: usize = 20;

#[derive(Debug, Clone)]
pub struct IndexerConfig {
    pub database_url: String,
    pub provider: ProviderConfig,
    pub interval: Duration,
    pub stale_after: Duration,
    /// Identities whose root ANN is fetched per poll; 0 means every
    /// scheduler-eligible identity.
    pub root_sample: usize,
    /// Assignments whose balance is read per poll; 0 means all.
    pub balance_sample: usize,
    /// Balance reads per paced chunk; 0 disables pacing.
    pub balance_batch: usize,
    pub balance_pause: Duration,
    /// Identities whose recent tree pages are ingested per poll.
    pub tree_sample: usize,
    /// Tree pages read per identity per poll.
    pub tree_pages: usize,
    /// Parent ANNs read per poll.
    pub parent_ann_sample: usize,
    /// Submissions whose receipts are refreshed per poll.
    pub receipt_sample: usize,
}

impl IndexerConfig {
    pub fn new(
        database_url: impl Into<String>,
        provider: ProviderConfig,
        interval: Duration,
        stale_after: Duration,
    ) -> Self {
        Self {
            database_url: database_url.into(),
            provider,
            interval,
            stale_after,
            root_sample: DEFAULT_ROOT_SAMPLE,
            balance_sample: DEFAULT_BALANCE_SAMPLE,
            balance_batch: DEFAULT_BALANCE_BATCH,
            balance_pause: Duration::from_millis(DEFAULT_BALANCE_PAUSE_MS),
            tree_sample: DEFAULT_TREE_SAMPLE,
            tree_pages: DEFAULT_TREE_PAGES,
            parent_ann_sample: DEFAULT_PARENT_ANN_SAMPLE,
            receipt_sample: DEFAULT_RECEIPT_SAMPLE,
        }
    }

    pub fn with_root_sample(mut self, root_sample: usize) -> Self {
        self.root_sample = root_sample;
        self
    }

    pub fn with_balance_sample(mut self, balance_sample: usize) -> Self {
        self.balance_sample = balance_sample;
        self
    }

    pub fn with_tree_sample(mut self, tree_sample: usize) -> Self {
        self.tree_sample = tree_sample;
        self
    }

    pub fn from_env() -> Result<Self> {
        let database_url = env::var("DATABASE_URL")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .context("DATABASE_URL is required for the live indexer")?;
        let provider = ProviderConfig::from_env()?;
        let interval = Duration::from_secs(
            env_u64("INDEXER_INTERVAL_SECS")?
                .unwrap_or(DEFAULT_INTERVAL_SECS)
                .max(1),
        );
        let stale_after = match env_u64("INDEXER_STALENESS_SECS")? {
            Some(secs) => Duration::from_secs(secs.max(1)),
            None => Duration::from_secs(
                DEFAULT_STALENESS_SECS.max(interval.as_secs().saturating_mul(3)),
            ),
        };
        let root_sample = env_usize("INDEXER_ROOT_SAMPLE")?.unwrap_or(DEFAULT_ROOT_SAMPLE);
        let balance_sample = env_usize("INDEXER_BALANCE_SAMPLE")?.unwrap_or(DEFAULT_BALANCE_SAMPLE);
        let balance_batch = env_usize("INDEXER_BALANCE_BATCH")?
            .unwrap_or(DEFAULT_BALANCE_BATCH)
            .max(1);
        let balance_pause = Duration::from_millis(
            env_u64("INDEXER_BALANCE_PAUSE_MS")?.unwrap_or(DEFAULT_BALANCE_PAUSE_MS),
        );
        let tree_sample = env_usize("INDEXER_TREE_SAMPLE")?.unwrap_or(DEFAULT_TREE_SAMPLE);
        let tree_pages = env_usize("INDEXER_TREE_PAGES")?
            .unwrap_or(DEFAULT_TREE_PAGES)
            .max(1);
        let parent_ann_sample =
            env_usize("INDEXER_PARENT_ANN_SAMPLE")?.unwrap_or(DEFAULT_PARENT_ANN_SAMPLE);
        let receipt_sample = env_usize("INDEXER_RECEIPT_SAMPLE")?.unwrap_or(DEFAULT_RECEIPT_SAMPLE);
        Ok(Self {
            root_sample,
            balance_sample,
            balance_batch,
            balance_pause,
            tree_sample,
            tree_pages,
            parent_ann_sample,
            receipt_sample,
            ..Self::new(database_url, provider, interval, stale_after)
        })
    }
}

fn env_u64(name: &str) -> Result<Option<u64>> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => {
            let parsed = value
                .trim()
                .parse()
                .with_context(|| format!("invalid {name} value {value:?}"))?;
            Ok(Some(parsed))
        }
        _ => Ok(None),
    }
}

fn env_usize(name: &str) -> Result<Option<usize>> {
    Ok(env_u64(name)?.map(|value| value as usize))
}
