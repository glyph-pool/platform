use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result};
use glyph_pool_common::{service_name, Metrics};
use glyph_pool_governance::{router, spawn_background, GovernanceConfig, GovernanceState};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<()> {
    let config = Arc::new(GovernanceConfig::from_env()?);
    let service = service_name("governance");
    let metrics = Metrics::new(&service);

    let pool = match config.database_url.as_deref() {
        Some(url) => Some(
            PgPoolOptions::new()
                .max_connections(5)
                .acquire_timeout(Duration::from_secs(10))
                .connect(url)
                .await
                .context("failed to connect to Postgres")?,
        ),
        None => {
            tracing::warn!(
                database_configured = false,
                "governance ingest disabled; public reads return an empty set"
            );
            None
        }
    };

    let state = GovernanceState::new(Arc::clone(&config), pool)?;
    spawn_background(state.clone());

    // Readiness is independent of Glyph: the HTTP surface and stored reads
    // stay available even while upstream is failing.
    glyph_pool_common::serve_with_metrics(service, router(state), metrics).await
}
