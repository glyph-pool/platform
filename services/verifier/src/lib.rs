//! Verifier service surface: fixture replay and DB-bound live root-child
//! replay behind one `POST /v1/verify` route.

pub mod live;
pub mod verify;

use std::sync::Arc;

use axum::{body::Bytes, extract::State, http::StatusCode, routing::post, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use live::LiveRequest;
use verify::{Failure, Service, Verdict, VerifyRequest};

#[derive(Debug, Deserialize)]
struct VerifyBody {
    fixture: Option<String>,
    lease_id: Option<String>,
    nonce_hex: Option<String>,
    claimed_score: Option<u32>,
    claimed_shift: Option<u32>,
    claimed_ann_hash: Option<String>,
}

/// Router for the verifier service. Tests mount the same routes.
pub fn app(state: Arc<Service>) -> Router {
    Router::new()
        .route("/v1/verify", post(verify_handler))
        .with_state(state)
}

async fn verify_handler(
    State(service): State<Arc<Service>>,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let body: VerifyBody = match serde_json::from_slice(&body) {
        Ok(body) => body,
        Err(_) => return api_error(StatusCode::UNPROCESSABLE_ENTITY, "malformed_request"),
    };

    if body.fixture.is_some() {
        if body.lease_id.is_some() || body.nonce_hex.is_some() {
            return api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "fixture and live fields are mutually exclusive",
            );
        }
        let request = VerifyRequest {
            fixture: body.fixture,
            claimed_score: body.claimed_score,
            claimed_shift: body.claimed_shift,
            claimed_ann_hash: body.claimed_ann_hash,
        };
        let service = Arc::clone(&service);
        return match tokio::task::spawn_blocking(move || verify::verify(&service, &request)).await {
            Ok(Ok(verdict)) => json_ok(verdict),
            Ok(Err(Failure::NotConfigured)) => not_configured(),
            Ok(Err(Failure::Rejected { reason, detail })) => (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "status": "rejected",
                    "reason": reason.code(),
                    "detail": detail,
                })),
            ),
            Ok(Err(Failure::Internal(detail))) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "status": "rejected",
                    "reason": "S_INTERNAL",
                    "detail": detail,
                })),
            ),
            Err(_) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "S_INTERNAL"),
        };
    }

    let (Some(lease_id), Some(nonce_hex)) = (body.lease_id, body.nonce_hex) else {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "body must contain fixture or lease_id + nonce_hex",
        );
    };
    let request = LiveRequest {
        lease_id,
        nonce_hex,
        claimed_score: body.claimed_score,
        claimed_shift: body.claimed_shift,
        claimed_ann_hash: body.claimed_ann_hash,
    };
    match live::verify(&service, &request).await {
        Ok(verdict) => json_ok(verdict),
        Err(Failure::NotConfigured) => not_configured(),
        Err(Failure::Rejected { reason, detail }) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "status": "rejected",
                "reason": reason.code(),
                "detail": detail,
            })),
        ),
        Err(Failure::Internal(detail)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "status": "rejected",
                "reason": "S_INTERNAL",
                "detail": detail,
            })),
        ),
    }
}

fn json_ok(verdict: Verdict) -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(to_json(verdict)))
}

fn not_configured() -> (StatusCode, Json<Value>) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(to_json(Verdict::not_configured())),
    )
}

fn api_error(status: StatusCode, detail: &'static str) -> (StatusCode, Json<Value>) {
    (
        status,
        Json(json!({
            "status": "rejected",
            "reason": "S_SCHEMA",
            "detail": detail,
        })),
    )
}

fn to_json(verdict: Verdict) -> Value {
    serde_json::to_value(verdict)
        .unwrap_or_else(|_| json!({"status": "rejected", "reason": "S_INTERNAL"}))
}
