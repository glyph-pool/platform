//! Submitter configuration and the canary policy.

use std::{collections::BTreeSet, env, fmt};

use glyph_pool_provider_write::SecretToken;
use serde::Serialize;
use thiserror::Error;

/// `SUBMITTER_MODE` values. Default is `disabled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SubmitterMode {
    Disabled,
    Canary,
    Live,
}

impl SubmitterMode {
    pub fn parse(value: &str) -> Result<Self, ConfigError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "disabled" => Ok(Self::Disabled),
            "canary" => Ok(Self::Canary),
            "live" => Ok(Self::Live),
            other => Err(ConfigError(format!(
                "invalid SUBMITTER_MODE {other:?}; expected disabled|canary|live"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Canary => "canary",
            Self::Live => "live",
        }
    }

    pub fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

/// Canary gate: only listed identities, at most `max_per_run` submissions.
#[derive(Debug, Clone)]
pub struct CanaryPolicy {
    identities: Vec<String>,
    max_per_run: usize,
}

impl CanaryPolicy {
    pub fn empty() -> Self {
        Self {
            identities: Vec::new(),
            max_per_run: 1,
        }
    }

    pub fn from_csv(csv: &str, max_per_run: usize) -> Result<Self, ConfigError> {
        if max_per_run == 0 {
            return Err(ConfigError("CANARY_MAX must be at least 1".to_owned()));
        }
        let mut seen = BTreeSet::new();
        let mut identities = Vec::new();
        for value in csv.split(',') {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            if seen.insert(value.to_owned()) {
                identities.push(value.to_owned());
            }
        }
        Ok(Self {
            identities,
            max_per_run,
        })
    }

    pub fn identities(&self) -> &[String] {
        &self.identities
    }

    pub fn max_per_run(&self) -> usize {
        self.max_per_run
    }

    pub fn allows(&self, identity: &str) -> bool {
        self.identities.iter().any(|value| value == identity)
    }

    pub fn is_empty(&self) -> bool {
        self.identities.is_empty()
    }
}

#[derive(Debug, Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

/// Submitter configuration. The internal API token is redacted in `Debug`.
#[derive(Clone)]
pub struct SubmitterConfig {
    pub mode: SubmitterMode,
    pub token: Option<SecretToken>,
    pub canary: CanaryPolicy,
    /// Consecutive transient/409 failures that open the breaker in one run.
    pub breaker_threshold: u32,
    /// Candidates claimed per pass. Bounds the durable attempt batch.
    pub batch: usize,
    /// Concurrent upstream POSTs. One permit per in-flight write.
    pub max_inflight: usize,
    /// Concurrent receipt GETs. Bounds provider read amplification.
    pub poll_concurrency: usize,
}

impl fmt::Debug for SubmitterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmitterConfig")
            .field("mode", &self.mode)
            .field("token", &self.token)
            .field("canary", &self.canary)
            .field("breaker_threshold", &self.breaker_threshold)
            .field("batch", &self.batch)
            .field("max_inflight", &self.max_inflight)
            .field("poll_concurrency", &self.poll_concurrency)
            .finish()
    }
}

impl SubmitterConfig {
    pub fn new(
        mode: SubmitterMode,
        token: Option<SecretToken>,
        canary: CanaryPolicy,
        breaker_threshold: u32,
    ) -> Self {
        Self {
            mode,
            token,
            canary,
            breaker_threshold: breaker_threshold.max(1),
            batch: 50,
            max_inflight: 8,
            poll_concurrency: 8,
        }
    }

    /// Override the throughput/backpressure knobs. Values are clamped to at
    /// least one so a zero can never stall a pass.
    pub fn with_limits(
        mut self,
        batch: usize,
        max_inflight: usize,
        poll_concurrency: usize,
    ) -> Self {
        self.batch = batch.max(1);
        self.max_inflight = max_inflight.max(1);
        self.poll_concurrency = poll_concurrency.max(1);
        self
    }

    /// Read the submitter's own knobs. Provider credentials are read by the
    /// client crates so the token never lives in this struct.
    pub fn from_env() -> Result<Self, ConfigError> {
        let mode = env::var("SUBMITTER_MODE")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .map(|value| SubmitterMode::parse(&value))
            .transpose()?
            .unwrap_or(SubmitterMode::Disabled);

        let token = env::var("SUBMITTER_TOKEN")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .map(SecretToken::new);

        let max = env::var("CANARY_MAX")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .map(|value| {
                value
                    .parse::<usize>()
                    .map_err(|_| ConfigError(format!("invalid CANARY_MAX {value:?}")))
            })
            .transpose()?
            .unwrap_or(1);
        let csv = env::var("CANARY_IDENTITIES").unwrap_or_default();
        let canary = CanaryPolicy::from_csv(&csv, max)?;

        if mode == SubmitterMode::Canary {
            if canary.is_empty() {
                return Err(ConfigError(
                    "CANARY_IDENTITIES is required in canary mode".to_owned(),
                ));
            }
            if canary.max_per_run() != 1 {
                return Err(ConfigError(
                    "CANARY_MAX must be 1 in canary mode".to_owned(),
                ));
            }
        }

        let breaker_threshold = match env::var("SUBMITTER_BREAKER_THRESHOLD") {
            Ok(value) if !value.trim().is_empty() => value.trim().parse().map_err(|_| {
                ConfigError(format!("invalid SUBMITTER_BREAKER_THRESHOLD {value:?}"))
            })?,
            _ => 3,
        };

        let batch = env_limit("SUBMITTER_BATCH", 50)?;
        let max_inflight = env_limit("SUBMITTER_MAX_INFLIGHT", 8)?;
        let poll_concurrency = env_limit("SUBMITTER_POLL_CONCURRENCY", 8)?;

        Ok(Self {
            mode,
            token,
            canary,
            breaker_threshold: breaker_threshold.max(1),
            batch,
            max_inflight,
            poll_concurrency,
        })
    }
}

fn env_limit(name: &str, default: usize) -> Result<usize, ConfigError> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<usize>()
            .map(|value| value.max(1))
            .map_err(|_| ConfigError(format!("invalid {name} value {value:?}"))),
        _ => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_parsing_is_strict() {
        assert_eq!(
            SubmitterMode::parse("disabled").unwrap(),
            SubmitterMode::Disabled
        );
        assert_eq!(
            SubmitterMode::parse(" CANARY ").unwrap(),
            SubmitterMode::Canary
        );
        assert_eq!(SubmitterMode::parse("live").unwrap(), SubmitterMode::Live);
        assert!(SubmitterMode::parse("on").is_err());
    }

    #[test]
    fn limits_are_clamped_to_a_stall_free_minimum() {
        let config = SubmitterConfig::new(
            SubmitterMode::Live,
            None,
            CanaryPolicy::from_csv("", 1).unwrap(),
            3,
        );
        assert_eq!(
            (config.batch, config.max_inflight, config.poll_concurrency),
            (50, 8, 8)
        );
        let config = config.with_limits(0, 0, 0);
        assert_eq!(
            (config.batch, config.max_inflight, config.poll_concurrency),
            (1, 1, 1)
        );
    }

    #[test]
    fn canary_requires_one_and_filters_identity() {
        let policy = CanaryPolicy::from_csv("A, A ,B", 1).unwrap();
        assert_eq!(policy.identities(), &["A".to_owned(), "B".to_owned()]);
        assert_eq!(policy.max_per_run(), 1);
        assert!(policy.allows("A"));
        assert!(!policy.allows("C"));
        assert!(CanaryPolicy::from_csv("A", 0).is_err());
        assert!(CanaryPolicy::from_csv(" , ", 1).unwrap().is_empty());
    }
}
