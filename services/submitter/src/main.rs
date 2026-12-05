use glyph_pool_common::{service_name, Metrics};
use glyph_pool_provider::{ProviderClient, ProviderConfig};
use glyph_pool_provider_write::{ProviderWriter, WriteConfig};
use glyph_pool_submitter::{config::SubmitterConfig, router, spawn_background, SubmitterState};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("submitter");
    let metrics = Metrics::new(&service);
    let config = SubmitterConfig::from_env().map_err(anyhow::Error::msg)?;

    let mut state = SubmitterState::new(config.clone(), metrics.clone());

    if let Ok(database_url) = std::env::var("DATABASE_URL") {
        if !database_url.trim().is_empty() {
            let pool = PgPoolOptions::new()
                .max_connections(5)
                .acquire_timeout(std::time::Duration::from_secs(2))
                .connect_lazy(database_url.trim())?;
            state = state.with_database(pool);
        }
    }

    if config.mode.is_enabled() {
        let write = WriteConfig::from_env()?;
        let read = ProviderConfig::from_env()?;
        let writer = ProviderWriter::new(write)?;
        let reader = ProviderClient::new(read)?;
        state = state.with_providers(writer, reader);
    }

    if let Err(error) = state.initialize().await {
        tracing::warn!(%error, "could not persist submitter mode; status will report the database error");
    }

    spawn_background(state.clone());
    glyph_pool_common::serve_with_metrics(service, router(state), metrics).await
}
