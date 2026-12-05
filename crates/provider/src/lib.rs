//! A typed, read-only HTTP client for the upstream provider.
//!
//! The public surface only exposes reads. There is no submit, claim or release
//! method, and the single POST in this crate is the documented read-only batch
//! solution lookup, kept behind its own helper. That is the structural
//! guarantee that the indexer cannot write upstream.
//!
//! The bearer token is held in a [`SecretToken`] whose `Debug` and `Display`
//! implementations are redacted; it is never serialized or logged.

pub mod types;

pub use types::*;

use std::{env, fmt, time::Duration};

use reqwest::{
    header::{HeaderMap, ETAG, IF_NONE_MATCH},
    Method, StatusCode, Url,
};
use serde::de::DeserializeOwned;
use thiserror::Error;

const CONTEXT_PATH: &str = "v1/ant/context";
const ASSIGNMENTS_PATH: &str = "v1/pool/assignments";
const TENANT_PATH: &str = "v1/tenant";
const ANCHOR_PATH: &str = "v1/ant/anchor";
const TASK_DATA_PATH: &str = "v1/ant/task-data";
const ROOTS_PATH: &str = "v1/ant/roots";
const TREE_PATH: &str = "v1/ant/tree";
const PARENTS_PATH: &str = "v1/ant/parents";
const SOLUTIONS_PATH: &str = "v1/ant/solutions";
const PREDICTION_IDENTITIES_PATH: &str = "v1/ant/prediction/identities";
const BALANCE_PATH: &str = "v1/ant/balance";
const COMPUTORS_MINE_PATH: &str = "computors/mine";
const IDS_BATCHES_PATH: &str = "v1/ids/batches";
const STATUS_PATH: &str = "v1/status";

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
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

/// Configuration for the provider client.
#[derive(Debug, Clone)]
pub struct ProviderConfig {
    pub base_url: Url,
    pub token: Option<SecretToken>,
    pub timeout: Duration,
    pub connect_timeout: Duration,
    /// Number of retries after the first attempt for idempotent GETs.
    pub max_retries: u32,
}

impl ProviderConfig {
    pub fn new(base_url: impl AsRef<str>, token: Option<&str>) -> Result<Self, ProviderError> {
        let base_url = parse_base_url(base_url.as_ref())?;
        Ok(Self {
            base_url,
            token: token
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(SecretToken::new),
            timeout: DEFAULT_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_retries: 2,
        })
    }

    /// Read `PROVIDER_BASE_URL`, `PROVIDER_TOKEN` and the optional timeout and
    /// retry knobs from the environment.
    pub fn from_env() -> Result<Self, ProviderError> {
        let base_url = env::var("PROVIDER_BASE_URL")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ProviderError::Config("PROVIDER_BASE_URL is required".to_owned()))?;
        let token = env::var("PROVIDER_TOKEN")
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| ProviderError::Config("PROVIDER_TOKEN is required".to_owned()))?;
        let mut config = Self::new(base_url, Some(&token))?;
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
                    ProviderError::Config(format!("invalid PROVIDER_MAX_RETRIES {value:?}"))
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

fn env_seconds(name: &str) -> Result<Option<Duration>, ProviderError> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => {
            let secs: u64 = value
                .trim()
                .parse()
                .map_err(|_| ProviderError::Config(format!("invalid {name} value {value:?}")))?;
            Ok(Some(Duration::from_secs(secs)))
        }
        _ => Ok(None),
    }
}

fn parse_base_url(value: &str) -> Result<Url, ProviderError> {
    let mut url = Url::parse(value.trim())
        .map_err(|error| ProviderError::Config(format!("invalid base URL: {error}")))?;
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

/// Provider failure. Messages are sanitized: no headers or tokens, and only a
/// bounded slice of any provider error body.
#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("provider authentication failed (HTTP 401)")]
    Unauthorized,
    #[error("provider request forbidden (HTTP {0})")]
    Forbidden(u16),
    #[error("provider responded with HTTP {status}: {detail}")]
    Status { status: u16, detail: String },
    #[error("provider returned malformed JSON: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("provider request failed: {0}")]
    Transport(String),
    #[error("invalid provider configuration: {0}")]
    Config(String),
    #[error("invalid provider argument: {0}")]
    InvalidArgument(String),
}

impl ProviderError {
    /// True when the provider rejected our credentials.
    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Self::Unauthorized)
    }

    /// True when the failure is transient and a later poll may succeed.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Unauthorized
            | Self::Forbidden(_)
            | Self::Config(_)
            | Self::InvalidArgument(_) => false,
            Self::Status { status, .. } => *status == 429 || *status >= 500,
            Self::Decode(_) => false,
            Self::Transport(_) => true,
        }
    }
}

/// A successful 200 read with the raw body preserved for audit.
#[derive(Debug, Clone)]
pub struct Fetched<T> {
    pub value: T,
    pub raw: Vec<u8>,
    pub etag: Option<String>,
    pub ant_tick: Option<i64>,
}

/// A conditional read: either a new body or a 304.
#[derive(Debug, Clone)]
pub enum FetchedOrNotModified<T> {
    Fetched(Fetched<T>),
    NotModified {
        etag: Option<String>,
        ant_tick: Option<i64>,
    },
}

struct RawResponse {
    status: StatusCode,
    body: Vec<u8>,
    etag: Option<String>,
    ant_tick: Option<i64>,
}

/// Read-only provider client.
#[derive(Clone)]
pub struct ProviderClient {
    http: reqwest::Client,
    base: Url,
    token: Option<SecretToken>,
    max_retries: u32,
}

impl fmt::Debug for ProviderClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderClient")
            .field("base", &self.base)
            .field("token", &self.token)
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl ProviderClient {
    pub fn new(config: ProviderConfig) -> Result<Self, ProviderError> {
        let http = reqwest::Client::builder()
            .timeout(config.timeout)
            .connect_timeout(config.connect_timeout)
            .user_agent(concat!("glyph-pool-indexer/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| ProviderError::Config(format!("HTTP client: {error}")))?;
        Ok(Self {
            http,
            base: config.base_url,
            token: config.token,
            max_retries: config.max_retries,
        })
    }

    /// `GET /v1/ant/context`, conditional on the previous ETag.
    pub async fn context(
        &self,
        if_none_match: Option<&str>,
    ) -> Result<FetchedOrNotModified<Context>, ProviderError> {
        self.get_json(CONTEXT_PATH, &[], if_none_match).await
    }

    /// `GET /v1/pool/assignments`.
    pub async fn assignments(&self) -> Result<Fetched<PoolAssignments>, ProviderError> {
        self.get_typed(ASSIGNMENTS_PATH, &[]).await
    }

    /// `GET /v1/tenant`.
    pub async fn tenant(&self) -> Result<Fetched<Tenant>, ProviderError> {
        self.get_typed(TENANT_PATH, &[]).await
    }

    /// `GET /v1/ant/anchor`.
    pub async fn anchor(&self, tick: Option<i64>) -> Result<Fetched<Anchor>, ProviderError> {
        let query: Vec<(&str, String)> = tick
            .map(|tick| vec![("tick", tick.to_string())])
            .unwrap_or_default();
        self.get_typed(ANCHOR_PATH, &query).await
    }

    /// `GET /v1/ant/task-data`.
    pub async fn task_data(&self, anchor_tick: i64) -> Result<Fetched<TaskData>, ProviderError> {
        self.get_typed(TASK_DATA_PATH, &[("anchorTick", anchor_tick.to_string())])
            .await
    }

    /// `GET /v1/ant/roots/{identity}/ann`.
    pub async fn root_ann(&self, identity: &str) -> Result<Fetched<RootAnn>, ProviderError> {
        let identity = valid_identity(identity)?;
        self.get_typed(&format!("{ROOTS_PATH}/{identity}/ann"), &[])
            .await
    }

    /// `GET /v1/ant/tree/{identity}`, conditional on the previous ETag.
    pub async fn tree(
        &self,
        identity: &str,
        cursor: Option<i64>,
        if_none_match: Option<&str>,
    ) -> Result<FetchedOrNotModified<Tree>, ProviderError> {
        let identity = valid_identity(identity)?;
        let query: Vec<(&str, String)> = cursor
            .map(|cursor| vec![("cursor", cursor.to_string())])
            .unwrap_or_default();
        self.get_json(&format!("{TREE_PATH}/{identity}"), &query, if_none_match)
            .await
    }

    /// `GET /v1/ant/parents/{tick}/{index}/ann`.
    pub async fn parent_ann(
        &self,
        tick: i64,
        index: i64,
    ) -> Result<Fetched<ParentAnn>, ProviderError> {
        if tick < 0 || index < 0 {
            return Err(ProviderError::InvalidArgument(
                "tick and index must be non-negative".to_owned(),
            ));
        }
        self.get_typed(&format!("{PARENTS_PATH}/{tick}/{index}/ann"), &[])
            .await
    }

    /// `GET /v1/ant/prediction/identities` — the seat projection.
    pub async fn prediction_identities(
        &self,
        answers: bool,
    ) -> Result<Fetched<PredictionIdentities>, ProviderError> {
        self.get_typed(
            PREDICTION_IDENTITIES_PATH,
            &[("answers", answers.to_string())],
        )
        .await
    }

    /// `GET /v1/ant/balance/{identity}`.
    pub async fn balance(&self, identity: &str) -> Result<Fetched<Balance>, ProviderError> {
        let identity = valid_identity(identity)?;
        self.get_typed(&format!("{BALANCE_PATH}/{identity}"), &[])
            .await
    }

    /// `GET /computors/mine` — stage and liveness for every identity.
    pub async fn computors_mine(&self) -> Result<Fetched<ComputorMine>, ProviderError> {
        self.get_typed(COMPUTORS_MINE_PATH, &[]).await
    }

    /// `GET /v1/ids/batches` — batches minted or claimed this epoch.
    pub async fn ids_batches(&self) -> Result<Fetched<IdsBatches>, ProviderError> {
        self.get_typed(IDS_BATCHES_PATH, &[]).await
    }

    /// `GET /v1/ids/batches/{label}` — one batch's public identities.
    pub async fn ids_batch(
        &self,
        label: &str,
    ) -> Result<Fetched<IdsBatchIdentities>, ProviderError> {
        let label = valid_batch_label(label)?;
        self.get_typed(&format!("{IDS_BATCHES_PATH}/{label}"), &[])
            .await
    }

    /// `GET /v1/ant/solutions/{dedupId}`.
    pub async fn solution(&self, dedup_id: &str) -> Result<Fetched<Solution>, ProviderError> {
        let dedup_id = valid_dedup_id(dedup_id)?;
        self.get_typed(&format!("{SOLUTIONS_PATH}/{dedup_id}"), &[])
            .await
    }

    /// `POST /v1/ant/solutions/lookup` — a documented read-only batch query.
    /// This is the only POST this client can issue.
    pub async fn lookup_solutions(
        &self,
        request: &SolutionLookupRequest,
    ) -> Result<Fetched<SolutionLookup>, ProviderError> {
        let body = serde_json::to_vec(request)?;
        let raw = self
            .execute(
                Method::POST,
                &format!("{SOLUTIONS_PATH}/lookup"),
                &[],
                None,
                Some(body),
            )
            .await?;
        if raw.status != StatusCode::OK {
            return Err(ProviderError::Status {
                status: raw.status.as_u16(),
                detail: error_detail(&raw.body),
            });
        }
        let value = serde_json::from_slice(&raw.body)?;
        Ok(Fetched {
            value,
            raw: raw.body,
            etag: raw.etag,
            ant_tick: raw.ant_tick,
        })
    }

    /// `GET /v1/status` — which provider mode answered.
    pub async fn status(&self) -> Result<Fetched<ServiceStatus>, ProviderError> {
        self.get_typed(STATUS_PATH, &[]).await
    }

    async fn get_typed<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Fetched<T>, ProviderError> {
        match self.get_json(path, query, None).await? {
            FetchedOrNotModified::Fetched(fetched) => Ok(fetched),
            FetchedOrNotModified::NotModified { .. } => Err(ProviderError::Status {
                status: 304,
                detail: "unexpected not-modified response".to_owned(),
            }),
        }
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
        if_none_match: Option<&str>,
    ) -> Result<FetchedOrNotModified<T>, ProviderError> {
        let raw = self
            .execute(Method::GET, path, query, if_none_match, None)
            .await?;
        if raw.status == StatusCode::NOT_MODIFIED {
            return Ok(FetchedOrNotModified::NotModified {
                etag: raw.etag,
                ant_tick: raw.ant_tick,
            });
        }
        if raw.status != StatusCode::OK {
            return Err(ProviderError::Status {
                status: raw.status.as_u16(),
                detail: error_detail(&raw.body),
            });
        }
        let value = serde_json::from_slice(&raw.body)?;
        Ok(FetchedOrNotModified::Fetched(Fetched {
            value,
            raw: raw.body,
            etag: raw.etag,
            ant_tick: raw.ant_tick,
        }))
    }

    async fn execute(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        if_none_match: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<RawResponse, ProviderError> {
        let mut url = self
            .base
            .join(path.trim_start_matches('/'))
            .map_err(|error| ProviderError::Config(format!("invalid endpoint path: {error}")))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }

        let mut attempt = 0;
        loop {
            let mut request = self.http.request(method.clone(), url.clone());
            if let Some(token) = &self.token {
                request = request.bearer_auth(token.expose());
            }
            if let Some(etag) = if_none_match {
                request = request.header(IF_NONE_MATCH, etag);
            }
            if let Some(body) = &body {
                request = request
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body.clone());
            }

            match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    let headers = response.headers().clone();
                    if status == StatusCode::UNAUTHORIZED {
                        return Err(ProviderError::Unauthorized);
                    }
                    if status == StatusCode::FORBIDDEN {
                        return Err(ProviderError::Forbidden(status.as_u16()));
                    }
                    let retryable =
                        status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error();
                    if retryable && attempt < self.max_retries {
                        attempt += 1;
                        sleep_backoff(attempt).await;
                        continue;
                    }
                    let body = response.bytes().await.map_err(transport_error)?.to_vec();
                    return Ok(RawResponse {
                        status,
                        body,
                        etag: header_string(&headers, ETAG),
                        ant_tick: header_i64(&headers, "x-ant-tick"),
                    });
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

fn transport_error(error: reqwest::Error) -> ProviderError {
    ProviderError::Transport(sanitize(&error.to_string()))
}

async fn sleep_backoff(attempt: u32) {
    let base = Duration::from_millis(200);
    let delay = base
        .saturating_mul(1 << attempt.min(4))
        .min(MAX_RETRY_DELAY);
    tokio::time::sleep(delay).await;
}

fn header_string(headers: &HeaderMap, name: reqwest::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn header_i64(headers: &HeaderMap, name: &str) -> Option<i64> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse().ok())
}

fn error_detail(body: &[u8]) -> String {
    #[derive(serde::Deserialize)]
    struct Problem {
        title: Option<String>,
        detail: Option<String>,
    }
    if let Ok(problem) = serde_json::from_slice::<Problem>(body) {
        if let Some(detail) = problem.detail {
            return sanitize(&detail);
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

fn valid_identity(identity: &str) -> Result<&str, ProviderError> {
    let identity = identity.trim();
    if identity.len() == 60
        && identity
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        Ok(identity)
    } else {
        Err(ProviderError::InvalidArgument(
            "identity must be 60 URL-safe characters".to_owned(),
        ))
    }
}

fn valid_dedup_id(dedup_id: &str) -> Result<&str, ProviderError> {
    let dedup_id = dedup_id.trim();
    if !dedup_id.is_empty()
        && dedup_id.len() <= 64
        && dedup_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        Ok(dedup_id)
    } else {
        Err(ProviderError::InvalidArgument(
            "dedup id must be URL-safe".to_owned(),
        ))
    }
}

/// Validate and percent-encode a batch label as one path segment. Labels are
/// provider-owned strings, so anything except control characters is accepted
/// and encoded; `.` and `..` are refused because they are path navigation.
fn valid_batch_label(label: &str) -> Result<String, ProviderError> {
    let label = label.trim();
    let valid = !label.is_empty()
        && label.len() <= 200
        && label != "."
        && label != ".."
        && !label.chars().any(char::is_control);
    if !valid {
        return Err(ProviderError::InvalidArgument(
            "batch label must be 1-200 non-control characters".to_owned(),
        ));
    }
    let mut encoded = String::with_capacity(label.len());
    for byte in label.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut encoded, "%{byte:02X}");
        }
    }
    Ok(encoded)
}
