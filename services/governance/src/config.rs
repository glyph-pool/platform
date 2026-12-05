//! Governance service configuration derived from the environment.

use std::{env, time::Duration};

use anyhow::{Context, Result};
use url::Url;

/// Public Glyph API used when `GLYPH_BASE_URL` is unset.
pub const DEFAULT_BASE_URL: &str = "https://api.glyphq.org";
/// Background refresh cadence when `GOVERNANCE_REFRESH_SECS` is unset.
pub const DEFAULT_REFRESH_SECS: u64 = 120;

/// Maximum number of proposal indices read from one contract per run.
pub const MAX_INDICES_PER_CONTRACT: usize = 64;

#[derive(Debug, Clone)]
pub struct GovernanceConfig {
    /// Glyph API base, always ending in `/`.
    pub glyph_base_url: Url,
    /// Postgres connection string. The service still serves public reads and
    /// reports status when this is absent; ingestion is then disabled.
    pub database_url: Option<String>,
    /// Background refresh cadence. `None` disables the background loop and is
    /// produced by `GOVERNANCE_REFRESH_SECS=0`.
    pub refresh_interval: Option<Duration>,
    /// Token required by `POST /v1/governance/refresh`. `None` disables the
    /// route with `503`.
    pub token: Option<String>,
}

impl GovernanceConfig {
    pub fn new(
        base_url: &str,
        database_url: Option<String>,
        refresh_interval: Option<Duration>,
        token: Option<String>,
    ) -> Result<Self> {
        let mut glyph_base_url = Url::parse(base_url.trim())
            .with_context(|| format!("invalid GLYPH_BASE_URL {base_url:?}"))?;
        if !glyph_base_url.path().ends_with('/') {
            let path = format!("{}/", glyph_base_url.path());
            glyph_base_url.set_path(&path);
        }
        Ok(Self {
            glyph_base_url,
            database_url: non_empty(database_url),
            refresh_interval: refresh_interval.filter(|interval| !interval.is_zero()),
            token: non_empty(token),
        })
    }

    pub fn from_env() -> Result<Self> {
        let base_url = env::var("GLYPH_BASE_URL")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_owned());
        let database_url = env::var("DATABASE_URL").ok();
        let refresh_secs = match env::var("GOVERNANCE_REFRESH_SECS") {
            Ok(value) if !value.trim().is_empty() => value
                .trim()
                .parse::<u64>()
                .with_context(|| format!("invalid GOVERNANCE_REFRESH_SECS value {value:?}"))?,
            _ => DEFAULT_REFRESH_SECS,
        };
        let refresh_interval = (refresh_secs > 0).then(|| Duration::from_secs(refresh_secs));
        let token = env::var("GOVERNANCE_TOKEN").ok();
        Self::new(&base_url, database_url, refresh_interval, token)
    }
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}
