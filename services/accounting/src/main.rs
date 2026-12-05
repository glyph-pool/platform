use std::sync::Arc;
use std::time::Duration;

use glyph_pool_accounting::{app, Service};
use glyph_pool_common::{service_name, Metrics};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("accounting");
    let metrics = Metrics::new(&service);
    let database = std::env::var("DATABASE_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
        .map(|url| {
            PgPoolOptions::new()
                .max_connections(5)
                .acquire_timeout(Duration::from_secs(2))
                .connect_lazy(url.trim())
        })
        .transpose()?;
    let state = Arc::new(Service::from_env(database));
    glyph_pool_common::serve_with_metrics(service, app(state), metrics).await
}
