use std::{sync::Arc, time::Duration};

use anyhow::Result;
use glyph_pool_common::{service_name, Metrics};
use glyph_pool_coordinator::{router, Coordinator, CoordinatorConfig, Inventory, PgInventory};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<()> {
    let service = service_name("coordinator");
    let metrics = Metrics::new(&service);
    let config = CoordinatorConfig::from_env()?;

    // Lazy: a database outage must leave the coordinator up and unready so it
    // can report the outage instead of crash-looping.
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy(&config.database_url)?;
    let inventory: Arc<dyn Inventory> = Arc::new(PgInventory::new(pool));

    let coordinator = Coordinator::new(config, inventory, metrics.clone());
    let poller = coordinator.clone();
    tokio::spawn(async move { poller.run().await });

    glyph_pool_common::serve_with_metrics_managed(service, router(coordinator), metrics).await
}
