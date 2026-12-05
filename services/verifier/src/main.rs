mod verify;

use std::path::PathBuf;
use std::sync::Arc;

use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use glyph_pool_common::{service_name, Metrics};
use serde_json::{json, Value};

use verify::{Service, Verdict, VerifyRequest};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("verifier");
    let metrics = Metrics::new(&service);
    let fixtures = std::env::var("VERIFIER_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("crates/scorer/tests/data"));
    let state = Arc::new(Service {
        fixtures: Arc::new(fixtures),
    });
    let app = Router::new()
        .route("/v1/verify", post(verify))
        .with_state(state);

    glyph_pool_common::serve_with_metrics(service, app, metrics).await
}

/// Replay one candidate. Live jobs need indexer-bound epoch/task/parent state;
/// until that is wired every live request is `not_configured`. Golden fixtures
/// are resolved server-side by id and replayed against pinned values.
async fn verify(
    State(service): State<Arc<Service>>,
    Json(request): Json<VerifyRequest>,
) -> (StatusCode, Json<Value>) {
    let service = Arc::clone(&service);
    let outcome = tokio::task::spawn_blocking(move || verify::verify(&service, &request)).await;
    match outcome {
        Ok(Ok(verdict)) => json_ok(verdict),
        Ok(Err(verify::Failure::NotConfigured)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(to_json(Verdict::not_configured())),
        ),
        Ok(Err(verify::Failure::Rejected { reason, detail })) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "status": "rejected",
                "reason": reason.code(),
                "detail": detail,
            })),
        ),
        Ok(Err(verify::Failure::Internal(detail))) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "status": "rejected",
                "reason": "S_INTERNAL",
                "detail": detail,
            })),
        ),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"status": "rejected", "reason": "S_INTERNAL"})),
        ),
    }
}

fn json_ok(verdict: Verdict) -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(to_json(verdict)))
}

fn to_json(verdict: Verdict) -> Value {
    serde_json::to_value(verdict)
        .unwrap_or_else(|_| json!({"status": "rejected", "reason": "S_INTERNAL"}))
}
