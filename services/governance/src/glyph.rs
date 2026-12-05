//! Read-only client for the public Glyph API.
//!
//! Only the two read endpoints needed by the ingester are exposed: contract
//! queries and the live status document. There is deliberately no transaction
//! broadcast, claim, release or vote-casting path.

use serde::Deserialize;
use thiserror::Error;
use url::Url;

use crate::decode::{hex_decode, hex_encode};

/// The GQMPROP governance contract index.
pub const GQMPROP_CONTRACT: u16 = 6;
/// The CCF governance contract index.
pub const CCF_CONTRACT: u16 = 8;

const QUERY_TIMEOUT_SECS: u64 = 20;

#[derive(Debug, Error)]
pub enum GlyphError {
    #[error("glyph request failed: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("glyph responded with HTTP {status}: {detail}")]
    Status { status: u16, detail: String },
    #[error("glyph response is not valid JSON")]
    MalformedResponse,
    #[error("glyph response is missing data.output")]
    MissingOutput,
    #[error("glyph output is not valid hex")]
    InvalidOutputHex,
    #[error("glyph output length mismatch: expected {expected} bytes, got {actual}")]
    LengthMismatch { expected: usize, actual: usize },
}

/// Current chain epoch/tick plus the current epoch boundary when Glyph knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveStatus {
    pub epoch: i64,
    pub tick: i64,
    pub epoch_start_tick: Option<i64>,
    pub epoch_ticks: Option<i64>,
}

impl LiveStatus {
    /// Whether `tick` falls inside the current epoch, when the boundary is
    /// known. An unknown boundary never claims a tick is current.
    pub fn contains_tick(&self, tick: i64) -> bool {
        match (self.epoch_start_tick, self.epoch_ticks) {
            (Some(start), Some(length)) if length > 0 => tick >= start && tick < start + length,
            _ => false,
        }
    }
}

#[derive(Clone)]
pub struct GlyphClient {
    http: reqwest::Client,
    base: Url,
}

impl std::fmt::Debug for GlyphClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GlyphClient")
            .field("base", &self.base)
            .finish()
    }
}

impl GlyphClient {
    pub fn new(base: Url) -> Result<Self, GlyphError> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(QUERY_TIMEOUT_SECS))
            .user_agent(concat!("glyph-pool-governance/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(GlyphError::Transport)?;
        Ok(Self { http, base })
    }

    /// `POST /v1/live/contracts/{contract}/query` with an empty or binary input.
    pub async fn contract_query(
        &self,
        contract: u16,
        input_type: u16,
        input: &[u8],
    ) -> Result<Vec<u8>, GlyphError> {
        let url = self
            .base
            .join(&format!("v1/live/contracts/{contract}/query"))
            .map_err(|_| GlyphError::MalformedResponse)?;
        let body = serde_json::json!({
            "input_type": input_type,
            "input": hex_encode(input),
        });
        let response = self.http.post(url).json(&body).send().await?;
        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            return Err(GlyphError::Status {
                status: status.as_u16(),
                detail: sanitize_detail(&text),
            });
        }
        let envelope: QueryEnvelope =
            serde_json::from_str(&text).map_err(|_| GlyphError::MalformedResponse)?;
        let data = envelope.data.ok_or(GlyphError::MissingOutput)?;
        let raw = hex_decode(&data.output).map_err(|_| GlyphError::InvalidOutputHex)?;
        if let Some(expected) = data.bytes {
            if expected != raw.len() {
                return Err(GlyphError::LengthMismatch {
                    expected,
                    actual: raw.len(),
                });
            }
        }
        Ok(raw)
    }

    /// `GET /v1/status` reduced to the epoch/tick fields the ingester needs.
    pub async fn live_status(&self) -> Result<LiveStatus, GlyphError> {
        let url = self
            .base
            .join("v1/status")
            .map_err(|_| GlyphError::MalformedResponse)?;
        let response = self.http.get(url).send().await?;
        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            return Err(GlyphError::Status {
                status: status.as_u16(),
                detail: sanitize_detail(&text),
            });
        }
        let envelope: StatusEnvelope =
            serde_json::from_str(&text).map_err(|_| GlyphError::MalformedResponse)?;
        let data = envelope.data.ok_or(GlyphError::MalformedResponse)?;
        let head = data.head.ok_or(GlyphError::MalformedResponse)?;
        let backfill = data.backfill;
        Ok(LiveStatus {
            epoch: head.epoch,
            tick: head.tick,
            epoch_start_tick: backfill.as_ref().and_then(|item| item.initial_tick),
            epoch_ticks: backfill.as_ref().and_then(|item| item.epoch_ticks),
        })
    }
}

#[derive(Debug, Deserialize)]
struct QueryEnvelope {
    #[serde(default)]
    data: Option<QueryData>,
}

#[derive(Debug, Deserialize)]
struct QueryData {
    #[serde(default)]
    bytes: Option<usize>,
    output: String,
}

#[derive(Debug, Deserialize)]
struct StatusEnvelope {
    #[serde(default)]
    data: Option<StatusData>,
}

#[derive(Debug, Deserialize)]
struct StatusData {
    #[serde(default)]
    head: Option<StatusHead>,
    #[serde(default)]
    backfill: Option<StatusBackfill>,
}

#[derive(Debug, Deserialize)]
struct StatusHead {
    epoch: i64,
    tick: i64,
}

#[derive(Debug, Deserialize)]
struct StatusBackfill {
    #[serde(default)]
    initial_tick: Option<i64>,
    #[serde(default)]
    epoch_ticks: Option<i64>,
}

/// Keep error bodies short and free of control characters. Glyph error bodies
/// never contain our credentials (the client sends none).
pub fn sanitize_detail(value: &str) -> String {
    let mut detail: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(240)
        .collect();
    detail = detail.trim().to_owned();
    if detail.is_empty() {
        "<empty>".to_owned()
    } else {
        detail
    }
}
