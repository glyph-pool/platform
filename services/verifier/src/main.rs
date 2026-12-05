use axum::{http::StatusCode, routing::post, Json, Router};
use glyph_pool_common::{service_name, Metrics};
use serde_json::{json, Value};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("verifier");
    let metrics = Metrics::new(&service);
    let app = Router::new().route("/v1/verify", post(verify));

    glyph_pool_common::serve_with_metrics(service, app, metrics).await
}

/// bpp9000 replay verification is not implemented in this scaffold.
async fn verify() -> (StatusCode, Json<Value>) {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(json!({"status": "not_implemented"})),
    )
}
