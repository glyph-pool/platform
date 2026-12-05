// Deployment marker: parent-score lease field and verified ANN hand-off.
// Deployment marker: verified ANN hand-off is enabled with the scheduler parent-score gate.
//! Verifier service surface: fixture replay and DB-bound live root-child
//! replay behind one `POST /v1/verify` route.

pub mod live;
pub mod verify;

use std::sync::Arc;
use std::time::Instant;

use axum::{body::Bytes, extract::State, http::StatusCode, routing::post, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use live::LiveRequest;
use verify::{Failure, Reason, Service, Status, Verdict, VerifyRequest};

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
    let started = Instant::now();
    let body: VerifyBody = match serde_json::from_slice(&body) {
        Ok(body) => body,
        Err(_) => {
            service
                .metrics
                .record(Status::Rejected(Reason::Schema), started.elapsed());
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                error_body("malformed_request"),
            );
        }
    };
    let (status, payload, outcome) = dispatch(&service, body).await;
    service.metrics.record(outcome, started.elapsed());
    (status, payload)
}

async fn dispatch(service: &Arc<Service>, body: VerifyBody) -> (StatusCode, Json<Value>, Status) {
    if body.fixture.is_some() {
        if body.lease_id.is_some() || body.nonce_hex.is_some() {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                error_body("fixture and live fields are mutually exclusive"),
                Status::Rejected(Reason::Schema),
            );
        }
        let request = VerifyRequest {
            fixture: body.fixture,
            claimed_score: body.claimed_score,
            claimed_shift: body.claimed_shift,
            claimed_ann_hash: body.claimed_ann_hash,
        };
        let service = Arc::clone(service);
        return match tokio::task::spawn_blocking(move || verify::verify(&service, &request)).await {
            Ok(Ok(verdict)) => {
                let reason = verdict_reason(&verdict);
                (StatusCode::OK, Json(to_json(verdict)), reason)
            }
            Ok(Err(failure)) => failure_response(failure),
            Err(_) => internal_response("S_INTERNAL".to_owned()),
        };
    }

    let (Some(lease_id), Some(nonce_hex)) = (body.lease_id, body.nonce_hex) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            error_body("body must contain fixture or lease_id + nonce_hex"),
            Status::Rejected(Reason::Schema),
        );
    };
    let request = LiveRequest {
        lease_id,
        nonce_hex,
        claimed_score: body.claimed_score,
        claimed_shift: body.claimed_shift,
        claimed_ann_hash: body.claimed_ann_hash,
    };
    match live::verify(service, &request).await {
        Ok(verdict) => {
            let reason = verdict_reason(&verdict);
            (StatusCode::OK, Json(to_json(verdict)), reason)
        }
        Err(failure) => failure_response(failure),
    }
}

fn verdict_reason(verdict: &Verdict) -> Status {
    if verdict.status == "accepted" {
        return Status::Ok;
    }
    Status::Rejected(Reason::from_code(&verdict.reason).unwrap_or(Reason::Internal))
}

fn failure_response(failure: Failure) -> (StatusCode, Json<Value>, Status) {
    match failure {
        Failure::NotConfigured => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(to_json(Verdict::not_configured())),
            Status::Rejected(Reason::NotConfigured),
        ),
        Failure::Rejected { reason, detail } => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "status": "rejected",
                "reason": reason.code(),
                "detail": detail,
            })),
            Status::Rejected(reason),
        ),
        Failure::Internal(detail) => internal_response(detail),
    }
}

fn internal_response(detail: String) -> (StatusCode, Json<Value>, Status) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({
            "status": "rejected",
            "reason": "S_INTERNAL",
            "detail": detail,
        })),
        Status::Rejected(Reason::Internal),
    )
}

fn error_body(detail: &'static str) -> Json<Value> {
    Json(json!({
        "status": "rejected",
        "reason": "S_SCHEMA",
        "detail": detail,
    }))
}

fn to_json(verdict: Verdict) -> Value {
    serde_json::to_value(verdict)
        .unwrap_or_else(|_| json!({"status": "rejected", "reason": "S_INTERNAL"}))
}
