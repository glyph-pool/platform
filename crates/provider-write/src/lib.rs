//! The single upstream write path for the Glyph Pool.
//!
//! This crate can do exactly one thing: `POST /v1/ant/solutions` with the
//! provider's documented solution body. It has no claim, release, payout or
//! any other mutating method, so a caller cannot reach another write endpoint
//! through this type.
//!
//! The bearer token is held in a [`SecretToken`] whose `Debug` and `Display`
//! implementations are redacted. Request/response headers are never logged,
//! and error details are bounded, control-character-free excerpts.

use std::{env, fmt, time::Duration};

use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const SOLUTIONS_PATH: &str = "v1/ant/solutions";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(2);
const MAX_ERROR_DETAIL_CHARS: usize = 200;

/// A bearer token that refuses to reveal itself.
#[derive(Clone)]
pub struct SecretToken(String);

impl SecretToken {
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    fn expose(&self) -> &str {
        &self.0
    }

    /// Constant-time comparison for an internal bearer check. The token
    /// itself is never returned to the caller.
    pub fn matches(&self, candidate: &[u8]) -> bool {
        let expected = self.0.as_bytes();
        if expected.len() != candidate.len() {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(candidate) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Configuration for the write client.
#[derive(Debug, Clone)]
pub struct WriteConfig {
    pub base_url: Url,
    pub token: SecretToken,
    pub timeout: Duration,
    pub connect_timeout: Duration,
    /// Re-POSTs of the identical, upstream-deduped body after transient
    /// failures. Non-retryable responses (401/403/409/4xx) never retry.
    pub max_retries: u32,
}

impl WriteConfig {
    pub fn new(base_url: impl AsRef<str>, token: impl Into<String>) -> Result<Self, WriteError> {
        let base_url = parse_base_url(base_url.as_ref())?;
        let token = SecretToken::new(token);
        Ok(Self {
            base_url,
            token,
            timeout: DEFAULT_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_retries: 2,
        })
    }

    /// Read `PROVIDER_BASE_URL`/`PROVIDER_TOKEN` plus the same optional
    /// timeout and retry knobs the read-only provider uses.
    pub fn from_env() -> Result<Self, WriteError> {
        let base_url = required_env("PROVIDER_BASE_URL")?;
        let token = required_env("PROVIDER_TOKEN")?;
        let mut config = Self::new(base_url, token)?;
        if let Some(secs) = env_seconds("PROVIDER_TIMEOUT_SECS")? {
            config.timeout = secs;
        }
        if let Some(secs) = env_seconds("PROVIDER_CONNECT_TIMEOUT_SECS")? {
            config.connect_timeout = secs;
        }
        if let Ok(value) = env::var("PROVIDER_MAX_RETRIES") {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                config.max_retries = trimmed.parse().map_err(|_| {
                    WriteError::Config(format!("invalid PROVIDER_MAX_RETRIES {value:?}"))
                })?;
            }
        }
        Ok(config)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }
}

fn required_env(name: &str) -> Result<String, WriteError> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| WriteError::Config(format!("{name} is required")))
}

fn env_seconds(name: &str) -> Result<Option<Duration>, WriteError> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => {
            let secs: u64 = value
                .trim()
                .parse()
                .map_err(|_| WriteError::Config(format!("invalid {name} value {value:?}")))?;
            Ok(Some(Duration::from_secs(secs)))
        }
        _ => Ok(None),
    }
}

fn parse_base_url(value: &str) -> Result<Url, WriteError> {
    let mut url = Url::parse(value.trim())
        .map_err(|error| WriteError::Config(format!("invalid base URL: {error}")))?;
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

/// The exact documented submission body. Field order is irrelevant to JSON
/// parsers, but the names must be exactly these camelCase keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolutionSubmission {
    pub epoch: i64,
    pub identity: String,
    pub parent_tick: i64,
    pub parent_index: i64,
    pub anchor_tick: i64,
    pub claimed_score: i64,
    pub nonce: String,
}

impl SolutionSubmission {
    pub fn to_body(&self) -> Result<Vec<u8>, WriteError> {
        serde_json::to_vec(self).map_err(WriteError::from)
    }
}

/// `AntVerdictBody` as documented by the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntVerdictBody {
    pub mode: String,
    pub dedup_id: String,
    pub status: String,
    pub verdict: String,
    pub verdict_code: i64,
    pub epoch: i64,
    pub received_tick: i64,
    pub hosted: bool,
}

impl AntVerdictBody {
    /// Terminal at the verdict level: accepted, rejected or expired. A
    /// pending receipt still needs polling.
    pub fn is_terminal(&self) -> bool {
        matches!(self.status.as_str(), "accepted" | "rejected" | "expired")
    }
}

/// Provider write failure. Messages carry no headers or tokens, and only a
/// bounded, sanitized slice of an upstream error body.
#[derive(Debug, Error)]
pub enum WriteError {
    #[error("provider authentication failed (HTTP 401)")]
    Unauthorized,
    #[error("provider request forbidden (HTTP 403)")]
    Forbidden,
    #[error("provider epoch is stale (HTTP 409): {detail}")]
    Conflict { detail: String },
    #[error("provider responded with HTTP {status}: {detail}")]
    Status { status: u16, detail: String },
    #[error("provider returned malformed JSON: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("provider request failed: {0}")]
    Transport(String),
    #[error("invalid provider write configuration: {0}")]
    Config(String),
}

impl WriteError {
    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Self::Unauthorized)
    }

    pub fn is_forbidden(&self) -> bool {
        matches!(self, Self::Forbidden)
    }

    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict { .. })
    }

    /// Transient failures where re-POSTing the identical body is safe because
    /// the provider dedupes the body.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Unauthorized | Self::Forbidden | Self::Conflict { .. } | Self::Config(_) => false,
            Self::Status { status, .. } => *status == 429 || *status >= 500,
            Self::Decode(_) => true,
            Self::Transport(_) => true,
        }
    }
}

/// Upstream solution writer.
#[derive(Clone)]
pub struct ProviderWriter {
    http: reqwest::Client,
    base: Url,
    token: SecretToken,
    max_retries: u32,
}

impl fmt::Debug for ProviderWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderWriter")
            .field("base", &self.base)
            .field("token", &self.token)
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl ProviderWriter {
    pub fn new(config: WriteConfig) -> Result<Self, WriteError> {
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .connect_timeout(config.connect_timeout)
            .user_agent(concat!("glyph-pool-submitter/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| WriteError::Config(format!("HTTP client: {error}")))?;
        Ok(Self {
            http,
            base: config.base_url,
            token: config.token,
            max_retries: config.max_retries,
        })
    }

    /// `POST /v1/ant/solutions`. The body is serialized once and the identical
    /// bytes are re-sent on a bounded transient retry.
    pub async fn submit(
        &self,
        submission: &SolutionSubmission,
    ) -> Result<AntVerdictBody, WriteError> {
        let url = self
            .base
            .join(SOLUTIONS_PATH)
            .map_err(|error| WriteError::Config(format!("invalid endpoint path: {error}")))?;
        let body = submission.to_body()?;

        let mut attempt = 0;
        loop {
            let request = self
                .http
                .post(url.clone())
                .bearer_auth(self.token.expose())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.clone());

            match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    if status == StatusCode::UNAUTHORIZED {
                        return Err(WriteError::Unauthorized);
                    }
                    if status == StatusCode::FORBIDDEN {
                        return Err(WriteError::Forbidden);
                    }
                    let retryable =
                        status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error();
                    if retryable && attempt < self.max_retries {
                        attempt += 1;
                        sleep_backoff(attempt).await;
                        continue;
                    }
                    let body = response.bytes().await.map_err(transport_error)?.to_vec();
                    if status == StatusCode::CONFLICT {
                        return Err(WriteError::Conflict {
                            detail: error_detail(&body),
                        });
                    }
                    if !status.is_success() {
                        return Err(WriteError::Status {
                            status: status.as_u16(),
                            detail: error_detail(&body),
                        });
                    }
                    return serde_json::from_slice(&body).map_err(WriteError::from);
                }
                Err(error) => {
                    let retryable = error.is_timeout() || error.is_connect();
                    if retryable && attempt < self.max_retries {
                        attempt += 1;
                        sleep_backoff(attempt).await;
                        continue;
                    }
                    return Err(transport_error(error));
                }
            }
        }
    }
}

fn transport_error(error: reqwest::Error) -> WriteError {
    WriteError::Transport(sanitize(&error.to_string()))
}

async fn sleep_backoff(attempt: u32) {
    let base = Duration::from_millis(200);
    let delay = base
        .saturating_mul(1 << attempt.min(4))
        .min(MAX_RETRY_DELAY);
    tokio::time::sleep(delay).await;
}

fn error_detail(body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct Problem {
        title: Option<String>,
        detail: Option<String>,
        errors: Option<Vec<ProblemField>>,
    }
    #[derive(Deserialize)]
    struct ProblemField {
        location: Option<String>,
        message: Option<String>,
    }
    if let Ok(problem) = serde_json::from_slice::<Problem>(body) {
        if let Some(detail) = problem.detail {
            return sanitize(&detail);
        }
        // Provider 422s carry the actionable text in `errors[]` (one entry per
        // rejected field); a generic `title` would otherwise hide it.
        if let Some(field) = problem.errors.as_deref().and_then(|errors| errors.first()) {
            let text = match (&field.location, &field.message) {
                (Some(location), Some(message)) => format!("{location}: {message}"),
                (Some(location), None) => location.clone(),
                (None, Some(message)) => message.clone(),
                (None, None) => String::new(),
            };
            if !text.is_empty() {
                return sanitize(&text);
            }
        }
        if let Some(title) = problem.title {
            return sanitize(&title);
        }
    }
    let text = String::from_utf8_lossy(body);
    if text.trim().is_empty() {
        "empty error body".to_owned()
    } else {
        sanitize(text.trim())
    }
}

fn sanitize(value: &str) -> String {
    let mut sanitized: String = value
        .chars()
        .map(|character| {
            if character.is_control() && character != ' ' {
                ' '
            } else {
                character
            }
        })
        .collect();
    if sanitized.chars().count() > MAX_ERROR_DETAIL_CHARS {
        sanitized = sanitized.chars().take(MAX_ERROR_DETAIL_CHARS).collect();
        sanitized.push('…');
    }
    sanitized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_terminality() {
        let mut body = AntVerdictBody {
            mode: "live".into(),
            dedup_id: "ant-1".into(),
            status: "pending".into(),
            verdict: "pending".into(),
            verdict_code: -1,
            epoch: 242,
            received_tick: 0,
            hosted: false,
        };
        assert!(!body.is_terminal());
        body.status = "accepted".into();
        assert!(body.is_terminal());
    }

    #[test]
    fn token_is_redacted() {
        let config = WriteConfig::new("http://127.0.0.1:9/", "super-secret").unwrap();
        assert!(!format!("{config:?}").contains("super-secret"));
        let writer = ProviderWriter::new(config).unwrap();
        assert!(!format!("{writer:?}").contains("super-secret"));
    }
}
