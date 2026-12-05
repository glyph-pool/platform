use axum::{routing::get, Json, Router};
use glyph_pool_common::{service_name, Metrics};
use serde_json::{json, Value};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("submitter");
    let metrics = Metrics::new(&service);
    let app = Router::new().route("/v1/submitter/status", get(status));

    glyph_pool_common::serve_with_metrics(service, app, metrics).await
}

async fn status() -> Json<Value> {
    Json(json!({"status": "not_implemented", "service": "submitter"}))
}
