use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result};
use glyph_pool_common::{service_name, Metrics};
use glyph_pool_indexer::{router, IndexerConfig, IndexerState};
use glyph_pool_provider::ProviderClient;
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<()> {
    let config = Arc::new(IndexerConfig::from_env()?);
    let service = service_name("indexer");
    let metrics = Metrics::new(&service);

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .context("failed to connect to Postgres")?;
    let provider = ProviderClient::new(config.provider.clone())?;
    let state = IndexerState::new(pool, provider, Arc::clone(&config), metrics.clone());

    let poller = state.clone();
    tokio::spawn(async move { poller.run().await });

    glyph_pool_common::serve_with_metrics_managed(service, router(state), metrics).await
}
