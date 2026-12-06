//! Client for the internal gateway lease/candidate contract.
//!
//! The adapter never talks to a provider. It registers an internal worker,
//! pulls one lease at a time, and submits candidates with the internal bearer
//! token the gateway issued. External tokens are never forwarded.

use std::time::Duration;

use glyph_pool_protocol::{
    CandidateSubmitRequest, CandidateSubmitResponse, Lease, LeasePullRequest, LeasePullResponse,
    WorkerRegisterRequest, WorkerRegisterResponse,
};
use reqwest::{Client, Response, StatusCode};
use serde::de::DeserializeOwned;

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("internal transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("internal gateway returned {status}: {code}")]
    Status { status: u16, code: String },
    #[error("internal gateway response is malformed: {0}")]
    Malformed(&'static str),
}

impl GatewayError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct GatewayClient {
    base: String,
    http: Client,
    max_body: usize,
}

impl GatewayClient {
    pub fn new(base_url: &str, timeout: Duration, max_body: usize) -> anyhow::Result<Self> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(2).min(timeout))
            .timeout(timeout)
            .pool_max_idle_per_host(16)
            .build()?;
        Ok(Self {
            base: base_url.trim_end_matches('/').to_owned(),
            http,
            max_body: max_body.max(1024),
        })
    }

    pub async fn register(
        &self,
        name: &str,
        version: &str,
    ) -> Result<WorkerRegisterResponse, GatewayError> {
        let response = self
            .http
            .post(format!("{}/v1/workers/register", self.base))
            .json(&WorkerRegisterRequest {
                name: name.to_owned(),
                version: version.to_owned(),
                // The external protocol carries a trainer type but no thread
                // or GPU count. Registering as legacy keeps the scheduler on
                // its documented default budgets instead of inventing a
                // capability the client did not report.
                device_mode: None,
                cpu_threads: None,
                gpu_count: None,
                engine: None,
                variant: None,
            })
            .send()
            .await?;
        read_json(response, self.max_body).await
    }

    /// Pull the worker's open lease. `Ok(None)` means the gateway/scheduler has
    /// no work right now (404); transport and 5xx failures stay errors.
    pub async fn pull(
        &self,
        worker_id: &str,
        worker_token: &str,
    ) -> Result<Option<Lease>, GatewayError> {
        let response = self
            .http
            .post(format!("{}/v1/leases:pull", self.base))
            .bearer_auth(worker_token)
            .json(&LeasePullRequest {
                worker_id: worker_id.to_owned(),
                max_leases: 1,
            })
            .send()
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let pull: LeasePullResponse = read_json(response, self.max_body).await?;
        Ok(Some(pull.lease))
    }

    pub async fn submit(
        &self,
        worker_token: &str,
        request: &CandidateSubmitRequest,
    ) -> Result<CandidateSubmitResponse, GatewayError> {
        let response = self
            .http
            .post(format!("{}/v1/candidates", self.base))
            .bearer_auth(worker_token)
            .json(request)
            .send()
            .await?;
        read_json(response, self.max_body).await
    }
}

async fn read_json<T: DeserializeOwned>(
    response: Response,
    max_body: usize,
) -> Result<T, GatewayError> {
    let status = response.status();
    if let Some(length) = response.content_length() {
        if length as usize > max_body {
            return Err(GatewayError::Malformed("response body too large"));
        }
    }
    let body = response.bytes().await?;
    if body.len() > max_body {
        return Err(GatewayError::Malformed("response body too large"));
    }
    if !status.is_success() {
        let code = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| {
                value
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| format!("http_{}", status.as_u16()));
        return Err(GatewayError::Status {
            status: status.as_u16(),
            code,
        });
    }
    serde_json::from_slice(&body).map_err(|_| GatewayError::Malformed("invalid JSON"))
}
