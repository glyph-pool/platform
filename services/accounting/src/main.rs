use axum::{routing::get, Json, Router};
use glyph_pool_common::{service_name, Metrics};
use serde_json::{json, Value};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("accounting");
    let metrics = Metrics::new(&service);
    let app = Router::new().route("/v1/accounting/summary", get(summary));

    glyph_pool_common::serve_with_metrics(service, app, metrics).await
}

async fn summary() -> Json<Value> {
    Json(json!({"status": "not_implemented", "service": "accounting"}))
}
