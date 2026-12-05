use std::path::PathBuf;
use std::sync::Arc;

use glyph_pool_common::{service_name, Metrics};
use glyph_pool_verifier::{app, verify::Service};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("verifier");
    let metrics = Metrics::new(&service);
    let fixtures = std::env::var("VERIFIER_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("crates/scorer/tests/data"));
    let database = std::env::var("DATABASE_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
        .and_then(|url| {
            match PgPoolOptions::new()
                .max_connections(4)
                .connect_lazy(url.trim())
            {
                Ok(pool) => Some(pool),
                Err(error) => {
                    tracing::warn!(%error, "invalid DATABASE_URL; live verification disabled");
                    None
                }
            }
        });
    let state = Arc::new(Service::with_metrics(fixtures, database, metrics.clone()));
    let app = app(state);

    glyph_pool_common::serve_with_metrics(service, app, metrics).await
}
