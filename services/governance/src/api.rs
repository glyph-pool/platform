//! Public HTTP surface of the governance service.

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use crate::ingest::{sanitize_message, IngestError, IngestReport};
use crate::state::{GovernanceCounts, GovernanceState, GovernanceStatus};

pub fn router(state: GovernanceState) -> Router {
    Router::new()
        .route("/v1/governance/proposals", get(proposals_handler))
        .route("/v1/governance/status", get(status_handler))
        .route("/v1/governance/refresh", post(refresh_handler))
        .with_state(state)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalsResponse {
    pub proposals: Vec<PublicProposal>,
    pub count: usize,
}

/// Public proposal evidence. No tokens, headers or internal ids are exposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicProposal {
    pub proposal_id: String,
    pub contract: String,
    pub index: i64,
    pub proposal_tick: i64,
    pub url: String,
    pub title: String,
    pub status: String,
    pub epoch: i64,
    pub kind: String,
    pub proposal_type: Option<String>,
    pub proposer: Option<String>,
    pub results: Option<PublicResults>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicResults {
    pub index: i64,
    pub option_count: i64,
    pub proposal_tick: i64,
    pub total_votes_authorized: i64,
    pub total_votes_casted: i64,
    pub option_counts: Vec<u32>,
    pub raw: String,
}

async fn proposals_handler(State(state): State<GovernanceState>) -> Response {
    match load_proposals(&state).await {
        Ok(proposals) => Json(ProposalsResponse {
            count: proposals.len(),
            proposals,
        })
        .into_response(),
        Err(error) => {
            tracing::warn!(%error, "failed to read governance proposals");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "error": "database_unavailable",
                    "detail": sanitize_message(&error.to_string()),
                })),
            )
                .into_response()
        }
    }
}

async fn status_handler(State(state): State<GovernanceState>) -> Json<GovernanceStatus> {
    let snapshot = state.snapshot();
    let counts = match load_counts(&state).await {
        Ok(counts) => counts,
        Err(error) => {
            tracing::debug!(%error, "failed to read governance counts");
            GovernanceCounts::default()
        }
    };
    Json(GovernanceStatus {
        service: "governance".to_owned(),
        database_configured: state.pool.is_some(),
        refresh_enabled: state.config.token.is_some(),
        last_refresh_at: snapshot.last_refresh_at,
        last_success_at: snapshot.last_success_at,
        counts,
        last_error: snapshot.last_error,
    })
}

async fn refresh_handler(State(state): State<GovernanceState>, headers: HeaderMap) -> Response {
    let Some(expected) = state.config.token.as_deref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "refresh_disabled",
            "GOVERNANCE_TOKEN is not configured",
        );
    };
    if !token_matches(&headers, expected) {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or invalid governance token",
        );
    }
    match state.refresh().await {
        Ok(report) => (
            StatusCode::OK,
            Json(RefreshResponse {
                status: "ok",
                report,
            }),
        )
            .into_response(),
        Err(error) => {
            let (status, code) = match &error {
                IngestError::DatabaseNotConfigured => {
                    (StatusCode::SERVICE_UNAVAILABLE, "database_not_configured")
                }
                IngestError::Glyph(_) => (StatusCode::BAD_GATEWAY, "upstream_failed"),
                IngestError::Database(_) => {
                    (StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
                }
            };
            tracing::warn!(%error, "governance refresh failed");
            error_response(status, code, &error.to_string())
        }
    }
}

#[derive(Debug, Serialize)]
struct RefreshResponse<'a> {
    status: &'a str,
    #[serde(flatten)]
    report: IngestReport,
}

fn error_response(status: StatusCode, code: &str, detail: &str) -> Response {
    (
        status,
        Json(json!({"error": code, "detail": sanitize_message(detail)})),
    )
        .into_response()
}

fn token_matches(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get("x-governance-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(parse_bearer)
                .map(str::to_owned)
        });
    provided.is_some_and(|provided| constant_time_eq(provided.as_bytes(), expected.as_bytes()))
}

fn parse_bearer(value: &str) -> Option<&str> {
    let (scheme, token) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty()).then_some(token)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in left.iter().zip(right.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

async fn load_proposals(state: &GovernanceState) -> Result<Vec<PublicProposal>, sqlx::Error> {
    let Some(pool) = state.pool.as_ref() else {
        return Ok(Vec::new());
    };
    let rows = sqlx::query(
        "SELECT
             p.proposal_id, p.contract, p.proposal_index, p.proposal_tick,
             p.description, p.title, p.status, p.epoch, p.kind,
             p.proposal_type, p.proposer,
             r.proposal_index AS result_index,
             r.option_count, r.proposal_tick AS result_tick,
             r.total_votes_authorized, r.total_votes_casted,
             r.option_counts, r.raw AS result_raw
         FROM proposals p
         LEFT JOIN governance_results r ON r.proposal_id = p.proposal_id
         WHERE p.contract IN ('6', '8')
         ORDER BY p.contract, p.proposal_index, p.proposal_tick",
    )
    .fetch_all(pool)
    .await?;

    let mut proposals = Vec::with_capacity(rows.len());
    for row in rows {
        let result_index: Option<i64> = row.try_get("result_index")?;
        let results = result_index.map(|index| {
            let counts: Option<Value> = row.try_get("option_counts").unwrap_or(None);
            PublicResults {
                index,
                option_count: row
                    .try_get::<Option<i32>, _>("option_count")
                    .unwrap_or(None)
                    .unwrap_or(0) as i64,
                proposal_tick: row
                    .try_get::<Option<i64>, _>("result_tick")
                    .unwrap_or(None)
                    .unwrap_or(0),
                total_votes_authorized: row
                    .try_get::<Option<i64>, _>("total_votes_authorized")
                    .unwrap_or(None)
                    .unwrap_or(0),
                total_votes_casted: row
                    .try_get::<Option<i64>, _>("total_votes_casted")
                    .unwrap_or(None)
                    .unwrap_or(0),
                option_counts: counts
                    .and_then(|value| value.as_array().cloned())
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.as_u64())
                            .map(|item| item as u32)
                            .collect()
                    })
                    .unwrap_or_default(),
                raw: row
                    .try_get::<Option<String>, _>("result_raw")
                    .unwrap_or(None)
                    .unwrap_or_default(),
            }
        });
        proposals.push(PublicProposal {
            proposal_id: row.try_get("proposal_id")?,
            contract: row.try_get("contract")?,
            index: row
                .try_get::<Option<i64>, _>("proposal_index")?
                .unwrap_or(0),
            proposal_tick: row.try_get::<Option<i64>, _>("proposal_tick")?.unwrap_or(0),
            url: row.try_get("description")?,
            title: row.try_get("title")?,
            status: row.try_get("status")?,
            epoch: row.try_get("epoch")?,
            kind: row.try_get("kind")?,
            proposal_type: row.try_get("proposal_type")?,
            proposer: row.try_get("proposer")?,
            results,
        });
    }
    Ok(proposals)
}

async fn load_counts(state: &GovernanceState) -> Result<GovernanceCounts, sqlx::Error> {
    let Some(pool) = state.pool.as_ref() else {
        return Ok(GovernanceCounts::default());
    };
    let row = sqlx::query(
        "SELECT
             (SELECT count(*) FROM proposals WHERE contract IN ('6', '8')) AS proposals,
             (SELECT count(*) FROM proposals WHERE contract = '6') AS contract_6,
             (SELECT count(*) FROM proposals WHERE contract = '8') AS contract_8,
             (SELECT count(*) FROM governance_results) AS results",
    )
    .fetch_one(pool)
    .await?;
    Ok(GovernanceCounts {
        proposals: row.try_get("proposals")?,
        contract_6: row.try_get("contract_6")?,
        contract_8: row.try_get("contract_8")?,
        results: row.try_get("results")?,
    })
}
