//! Indexer configuration derived from the environment.

use std::{env, time::Duration};

use anyhow::{Context, Result};
use glyph_pool_provider::ProviderConfig;

pub const DEFAULT_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_STALENESS_SECS: u64 = 180;
/// How many identities get a root ANN fetched per poll; 0 means all.
pub const DEFAULT_ROOT_SAMPLE: usize = 10;

#[derive(Debug, Clone)]
pub struct IndexerConfig {
    pub database_url: String,
    pub provider: ProviderConfig,
    pub interval: Duration,
    pub stale_after: Duration,
    /// Identities whose root ANN is fetched per poll; 0 means every identity.
    pub root_sample: usize,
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
        }
    }

    pub fn with_root_sample(mut self, root_sample: usize) -> Self {
        self.root_sample = root_sample;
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
        let root_sample = env_u64("INDEXER_ROOT_SAMPLE")?
            .map(|value| value as usize)
            .unwrap_or(DEFAULT_ROOT_SAMPLE);
        Ok(Self::new(database_url, provider, interval, stale_after).with_root_sample(root_sample))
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
