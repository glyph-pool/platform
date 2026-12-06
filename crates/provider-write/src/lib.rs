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

use std::{
    env, fmt,
    time::{Duration, Instant},
};

use reqwest::{
    header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER},
    StatusCode, Url,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const SOLUTIONS_PATH: &str = "v1/ant/solutions";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_RETRY_BUDGET: Duration = Duration::from_secs(20);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(2);
/// Bound on an error response body drained to keep the connection reusable.
const MAX_DRAIN_BYTES: usize = 16 * 1024;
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
    /// Hard ceiling on one `submit` call, covering every attempt and backoff.
    /// A single attempt is never cut below [`Self::timeout`], so the effective
    /// ceiling is `max(retry_budget, timeout)`.
    pub retry_budget: Duration,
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
            retry_budget: DEFAULT_RETRY_BUDGET,
        })
    }

    /// Read `PROVIDER_BASE_URL`/`PROVIDER_TOKEN` plus the same optional
    /// timeout, retry and retry-budget knobs the read-only provider uses.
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
        if let Some(secs) = env_seconds("PROVIDER_RETRY_BUDGET_SECS")? {
            config.retry_budget = secs;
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

    pub fn with_retry_budget(mut self, retry_budget: Duration) -> Self {
        self.retry_budget = retry_budget;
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
    endpoint: Url,
    base: Url,
    token: SecretToken,
    headers: HeaderMap,
    timeout: Duration,
    max_retries: u32,
    retry_budget: Duration,
}

impl fmt::Debug for ProviderWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderWriter")
            .field("base", &self.base)
            .field("token", &self.token)
            .field("max_retries", &self.max_retries)
            .field("retry_budget", &self.retry_budget)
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
        let endpoint = config
            .base_url
            .join(SOLUTIONS_PATH)
            .map_err(|error| WriteError::Config(format!("invalid endpoint path: {error}")))?;
        let mut authorization = HeaderValue::from_str(&format!("Bearer {}", config.token.expose()))
            .map_err(|_| {
                WriteError::Config("PROVIDER_TOKEN is not a valid HTTP header value".to_owned())
            })?;
        authorization.set_sensitive(true);
        let mut headers = HeaderMap::with_capacity(2);
        headers.insert(AUTHORIZATION, authorization);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(Self {
            http,
            endpoint,
            base: config.base_url,
            token: config.token,
            headers,
            timeout: config.timeout,
            max_retries: config.max_retries,
            retry_budget: config.retry_budget,
        })
    }

    /// `POST /v1/ant/solutions`. The body is serialized once and the identical
    /// bytes are re-sent on a bounded transient retry. Every attempt shares
    /// one keep-alive pool, and the whole call is capped by the retry budget.
    pub async fn submit(
        &self,
        submission: &SolutionSubmission,
    ) -> Result<AntVerdictBody, WriteError> {
        let body = submission.to_body()?;
        // A single attempt is always allowed its full timeout; the budget only
        // bounds what happens after an attempt completes or times out.
        let deadline = Instant::now() + self.retry_budget.max(self.timeout);
        let mut attempt = 0u32;
        let mut last_error = None;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(last_error.unwrap_or_else(|| {
                    WriteError::Transport("provider retry budget exhausted".to_owned())
                }));
            }
            let attempt_timeout = remaining.min(self.timeout);
            let mut request = self
                .http
                .post(self.endpoint.clone())
                .headers(self.headers.clone())
                .body(body.clone());
            // The client-level timeout already covers the full attempt; only
            // install a shorter per-request timer when the budget cuts it.
            if attempt_timeout < self.timeout {
                request = request.timeout(attempt_timeout);
            }

            match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    if status == StatusCode::UNAUTHORIZED {
                        return Err(WriteError::Unauthorized);
                    }
                    if status == StatusCode::FORBIDDEN {
                        return Err(WriteError::Forbidden);
                    }
                    if status == StatusCode::CONFLICT {
                        let bytes = response.bytes().await.map_err(transport_error)?;
                        return Err(WriteError::Conflict {
                            detail: error_detail(&bytes),
                        });
                    }
                    if !status.is_success() {
                        if is_retryable_status(status) && attempt < self.max_retries {
                            let delay = retry_delay(&response, attempt + 1);
                            // Drain a bounded prefix of the error body so hyper
                            // can return this keep-alive connection to the pool.
                            let drained = drain_retry_body(response).await;
                            attempt += 1;
                            let error = WriteError::Status {
                                status: status.as_u16(),
                                detail: error_detail(&drained),
                            };
                            if delay >= deadline.saturating_duration_since(Instant::now()) {
                                return Err(error);
                            }
                            last_error = Some(error);
                            tokio::time::sleep(delay).await;
                            continue;
                        }
                        let bytes = response.bytes().await.map_err(transport_error)?;
                        return Err(WriteError::Status {
                            status: status.as_u16(),
                            detail: error_detail(&bytes),
                        });
                    }

                    let bytes = match response.bytes().await {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            let retryable = is_retryable_transport(&error);
                            let error = transport_error(error);
                            if retryable && attempt < self.max_retries {
                                let delay = backoff_delay(attempt + 1);
                                attempt += 1;
                                if delay >= deadline.saturating_duration_since(Instant::now()) {
                                    return Err(error);
                                }
                                last_error = Some(error);
                                tokio::time::sleep(delay).await;
                                continue;
                            }
                            return Err(error);
                        }
                    };
                    match serde_json::from_slice(&bytes) {
                        Ok(verdict) => return Ok(verdict),
                        Err(error) => {
                            let error = WriteError::from(error);
                            if attempt < self.max_retries {
                                let delay = backoff_delay(attempt + 1);
                                attempt += 1;
                                if delay >= deadline.saturating_duration_since(Instant::now()) {
                                    return Err(error);
                                }
                                last_error = Some(error);
                                tokio::time::sleep(delay).await;
                                continue;
                            }
                            return Err(error);
                        }
                    }
                }
                Err(error) => {
                    let retryable = is_retryable_transport(&error);
                    let error = transport_error(error);
                    if retryable && attempt < self.max_retries {
                        let delay = backoff_delay(attempt + 1);
                        attempt += 1;
                        if delay >= deadline.saturating_duration_since(Instant::now()) {
                            return Err(error);
                        }
                        last_error = Some(error);
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    }
}

fn transport_error(error: reqwest::Error) -> WriteError {
    WriteError::Transport(sanitize(&error.to_string()))
}

/// A request whose response was lost is safe to repeat: the provider dedupes
/// the identical body.
fn is_retryable_transport(error: &reqwest::Error) -> bool {
    error.is_timeout() || error.is_connect() || error.is_request() || error.is_body()
}

fn is_retryable_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

fn backoff_delay(attempt: u32) -> Duration {
    let base = Duration::from_millis(200);
    base.saturating_mul(1 << attempt.min(4))
        .min(MAX_RETRY_DELAY)
}

/// Honor a numeric `Retry-After` (clamped to the maximum backoff); fall back
/// to exponential backoff when it is absent or an HTTP date.
fn retry_delay(response: &reqwest::Response, attempt: u32) -> Duration {
    response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|seconds| Duration::from_secs(seconds).min(MAX_RETRY_DELAY))
        .unwrap_or_else(|| backoff_delay(attempt))
}

/// Read a bounded prefix of a retryable error body. Reading it lets hyper
/// reuse the connection; the cap stops a hostile body from stalling the retry.
async fn drain_retry_body(mut response: reqwest::Response) -> Vec<u8> {
    let mut drained = Vec::new();
    while drained.len() < MAX_DRAIN_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let room = MAX_DRAIN_BYTES - drained.len();
                drained.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            _ => break,
        }
    }
    drained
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
