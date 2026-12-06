//! Startup configuration and external-token admission.
//!
//! This service never accepts a provider credential. The only credentials it
//! knows are the pool-issued tokens an operator puts in `POOL_WIRE_TOKENS`;
//! those are bound to internal worker tokens that the gateway independently
//! issues. A configured entry is either a raw token or `sha256:<hex digest>`,
//! so deployments can avoid plaintext tokens in the environment.

use std::{env, sync::Arc, time::Duration};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

/// Longest accepted external token. QLI/Jetski send a bearer JWT here.
pub const MAX_TOKEN_CHARS: usize = 4096;
/// Shortest raw token an operator may configure.
pub const MIN_RAW_TOKEN_CHARS: usize = 8;

#[derive(Clone, Default)]
pub struct TokenStore {
    digests: Arc<Vec<[u8; 32]>>,
}

impl TokenStore {
    /// Parse a comma-separated token spec.
    ///
    /// Each item is either `sha256:<64 hex characters>` or a raw token. Raw
    /// tokens are hashed immediately and never retained.
    pub fn from_spec(spec: &str) -> Result<Self> {
        let mut digests = Vec::new();
        for item in spec.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let digest = match item
                .strip_prefix("sha256:")
                .or_else(|| item.strip_prefix("SHA256:"))
            {
                Some(hex_digest) => {
                    parse_digest(hex_digest).with_context(|| "invalid sha256 token entry")?
                }
                None => {
                    if item.chars().count() < MIN_RAW_TOKEN_CHARS {
                        bail!(
                            "raw token entries must be at least {MIN_RAW_TOKEN_CHARS} characters"
                        );
                    }
                    if item.chars().count() > MAX_TOKEN_CHARS {
                        bail!("raw token entries must be at most {MAX_TOKEN_CHARS} characters");
                    }
                    hash_token(item)
                }
            };
            digests.push(digest);
        }
        if digests.is_empty() {
            bail!("no external tokens configured");
        }
        Ok(Self {
            digests: Arc::new(digests),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.digests.is_empty()
    }

    /// Return the stable key for an admitted token, or `None`.
    ///
    /// Every configured digest is compared so timing does not reveal which
    /// entry matched (or how many entries exist).
    pub fn authorize(&self, token: &str) -> Option<String> {
        if token.is_empty() || token.chars().count() > MAX_TOKEN_CHARS {
            return None;
        }
        let digest = hash_token(token);
        let mut matched = 0u8;
        for candidate in self.digests.iter() {
            let mut diff = 0u8;
            for (left, right) in digest.iter().zip(candidate.iter()) {
                diff |= left ^ right;
            }
            matched |= u8::from(diff == 0);
        }
        (matched == 1).then(|| hex(&digest))
    }
}

fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn parse_digest(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("sha256 digest must be 64 hex characters");
    }
    let mut out = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks(2).enumerate() {
        out[index] = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Runtime limits for the compatibility surface.
#[derive(Clone)]
pub struct Config {
    /// Internal gateway HTTP contract, e.g. `http://gateway:8080`.
    pub gateway_url: String,
    pub tokens: TokenStore,
    /// Largest accepted WebSocket message. Also bounds every JSON field.
    pub max_message_bytes: usize,
    pub max_sessions: usize,
    pub max_sessions_per_ip: usize,
    pub max_sessions_per_token: usize,
    pub auth_attempts: u32,
    pub auth_timeout: Duration,
    pub messages_per_sec: f64,
    pub message_burst: u32,
    pub submits_per_sec: f64,
    pub submit_burst: u32,
    /// Minimum distance between internal lease pulls for one session.
    pub task_min_interval: Duration,
    pub max_submits_per_task: u64,
    pub replay_ttl: Duration,
    pub replay_capacity: usize,
    pub max_keep_seconds: u64,
    pub http_timeout: Duration,
    /// Largest internal gateway response the adapter will buffer.
    pub max_backend_bytes: usize,
    pub max_cached_workers: usize,
    /// Trust `X-Forwarded-For` / `X-Real-IP` for per-IP limits. Only enable
    /// when the listener is behind a proxy that overwrites those headers.
    pub trust_proxy: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            gateway_url: "http://127.0.0.1:8080".to_owned(),
            tokens: TokenStore::default(),
            max_message_bytes: 64 * 1024,
            max_sessions: 1024,
            max_sessions_per_ip: 64,
            max_sessions_per_token: 16,
            auth_attempts: 3,
            auth_timeout: Duration::from_secs(15),
            messages_per_sec: 100.0,
            message_burst: 200,
            submits_per_sec: 50.0,
            submit_burst: 100,
            task_min_interval: Duration::from_millis(1_000),
            max_submits_per_task: 1024,
            replay_ttl: Duration::from_secs(3_600),
            replay_capacity: 100_000,
            max_keep_seconds: 300,
            http_timeout: Duration::from_secs(5),
            max_backend_bytes: 2 * 1024 * 1024,
            max_cached_workers: 4_096,
            trust_proxy: false,
        }
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let mut config = Self::default();
        if let Ok(value) = env::var("POOL_WIRE_GATEWAY_URL") {
            if !value.trim().is_empty() {
                config.gateway_url = value.trim().to_owned();
            }
        }
        let tokens = env::var("POOL_WIRE_TOKENS")
            .context("POOL_WIRE_TOKENS must list at least one external token")?;
        config.tokens = TokenStore::from_spec(&tokens)?;

        set_usize(&mut config.max_message_bytes, "POOL_WIRE_MAX_MESSAGE_BYTES")?;
        set_usize(&mut config.max_sessions, "POOL_WIRE_MAX_SESSIONS")?;
        set_usize(
            &mut config.max_sessions_per_ip,
            "POOL_WIRE_MAX_SESSIONS_PER_IP",
        )?;
        set_usize(
            &mut config.max_sessions_per_token,
            "POOL_WIRE_MAX_SESSIONS_PER_TOKEN",
        )?;
        set_u32(&mut config.auth_attempts, "POOL_WIRE_AUTH_ATTEMPTS")?;
        set_duration_secs(&mut config.auth_timeout, "POOL_WIRE_AUTH_TIMEOUT_SECS")?;
        set_f64(&mut config.messages_per_sec, "POOL_WIRE_MESSAGES_PER_SEC")?;
        set_u32(&mut config.message_burst, "POOL_WIRE_MESSAGE_BURST")?;
        set_f64(&mut config.submits_per_sec, "POOL_WIRE_SUBMITS_PER_SEC")?;
        set_u32(&mut config.submit_burst, "POOL_WIRE_SUBMIT_BURST")?;
        set_duration_ms(
            &mut config.task_min_interval,
            "POOL_WIRE_TASK_MIN_INTERVAL_MS",
        )?;
        set_u64(
            &mut config.max_submits_per_task,
            "POOL_WIRE_MAX_SUBMITS_PER_TASK",
        )?;
        set_duration_secs(&mut config.replay_ttl, "POOL_WIRE_REPLAY_TTL_SECS")?;
        set_usize(&mut config.replay_capacity, "POOL_WIRE_REPLAY_CAPACITY")?;
        set_u64(&mut config.max_keep_seconds, "POOL_WIRE_MAX_KEEP_SECS")?;
        set_duration_ms(&mut config.http_timeout, "POOL_WIRE_HTTP_TIMEOUT_MS")?;
        set_usize(&mut config.max_backend_bytes, "POOL_WIRE_MAX_BACKEND_BYTES")?;
        set_usize(&mut config.max_cached_workers, "POOL_WIRE_MAX_WORKERS")?;
        if let Ok(value) = env::var("POOL_WIRE_TRUST_PROXY") {
            config.trust_proxy = matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            );
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.gateway_url.trim().is_empty() {
            bail!("gateway URL must not be empty");
        }
        if self.tokens.is_empty() {
            bail!("no external tokens configured");
        }
        if !(512..=4 * 1024 * 1024).contains(&self.max_message_bytes) {
            bail!("max message size must be between 512 and 4194304 bytes");
        }
        if self.max_sessions == 0 {
            bail!("max sessions must be positive");
        }
        if self.max_sessions_per_ip == 0 || self.max_sessions_per_token == 0 {
            bail!("per-IP and per-token session limits must be positive");
        }
        if self.auth_attempts == 0 {
            bail!("auth attempts must be positive");
        }
        if self.auth_timeout.is_zero() {
            bail!("auth timeout must be positive");
        }
        if !self.messages_per_sec.is_finite() || self.messages_per_sec <= 0.0 {
            bail!("message rate must be positive");
        }
        if !self.submits_per_sec.is_finite() || self.submits_per_sec <= 0.0 {
            bail!("submit rate must be positive");
        }
        if self.message_burst == 0 || self.submit_burst == 0 {
            bail!("token-bucket bursts must be positive");
        }
        if self.max_submits_per_task == 0 {
            bail!("max submits per task must be positive");
        }
        if self.replay_capacity == 0 {
            bail!("replay capacity must be positive");
        }
        if self.http_timeout.is_zero() || self.max_backend_bytes < 1024 {
            bail!("internal transport limits must be positive");
        }
        if self.max_keep_seconds == 0 {
            bail!("max keep duration must be positive");
        }
        Ok(())
    }
}

fn env_value(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn set_usize(target: &mut usize, name: &str) -> Result<()> {
    if let Some(value) = env_value(name) {
        *target = value.parse().with_context(|| format!("invalid {name}"))?;
    }
    Ok(())
}

fn set_u32(target: &mut u32, name: &str) -> Result<()> {
    if let Some(value) = env_value(name) {
        *target = value.parse().with_context(|| format!("invalid {name}"))?;
    }
    Ok(())
}

fn set_u64(target: &mut u64, name: &str) -> Result<()> {
    if let Some(value) = env_value(name) {
        *target = value.parse().with_context(|| format!("invalid {name}"))?;
    }
    Ok(())
}

fn set_f64(target: &mut f64, name: &str) -> Result<()> {
    if let Some(value) = env_value(name) {
        *target = value.parse().with_context(|| format!("invalid {name}"))?;
    }
    Ok(())
}

fn set_duration_secs(target: &mut Duration, name: &str) -> Result<()> {
    if let Some(value) = env_value(name) {
        let secs: u64 = value.parse().with_context(|| format!("invalid {name}"))?;
        *target = Duration::from_secs(secs);
    }
    Ok(())
}

fn set_duration_ms(target: &mut Duration, name: &str) -> Result<()> {
    if let Some(value) = env_value(name) {
        let millis: u64 = value.parse().with_context(|| format!("invalid {name}"))?;
        *target = Duration::from_millis(millis);
    }
    Ok(())
}
