use std::sync::Arc;
use std::time::Duration;

use glyph_pool_common::{service_name, Metrics};
use glyph_pool_payout::{app, Service};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("payout");
    let metrics = Metrics::new(&service);
    // The payout service cannot plan or approve without Postgres, but it can
    // still answer /healthz while a pool is configured lazily. `/readyz`
    // reports ready once listening, matching the other control-plane
    // services; every endpoint returns a typed 503 when the database is down.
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
