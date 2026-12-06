use glyph_pool_common::{service_name, Metrics};
use glyph_pool_wire::{config::Config, router, AppState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("pool-wire");
    let metrics = Metrics::new(&service);
    let config = Config::from_env()?;
    let state = AppState::new(config, metrics.clone())?;
    glyph_pool_common::serve_with_metrics(service, router(state), metrics).await
}
