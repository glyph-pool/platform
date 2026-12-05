use std::time::Duration;

use glyph_pool_common::{service_name, Metrics};
use glyph_pool_gateway::{
    router, scheduler_from_env, spawn_pending_reaper, staleness_from_env, verifier_from_env,
    GatewayState,
};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("gateway");
    let metrics = Metrics::new(&service);
    let demo_leases = std::env::var("ALLOW_DEMO_LEASES")
        .map(|value| matches!(value.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false);
    let mut state = GatewayState::new(metrics.clone()).with_demo_leases(demo_leases);

    if let Ok(database_url) = std::env::var("DATABASE_URL") {
        if !database_url.trim().is_empty() {
            // Lazy: a database outage must not stop the demo path from booting.
            let pool = PgPoolOptions::new()
                .max_connections(5)
                .acquire_timeout(Duration::from_secs(2))
                .connect_lazy(database_url.trim())?;
            spawn_pending_reaper(pool.clone());
            state = state.with_database(pool, staleness_from_env());
        }
    }

    if let Some((url, token)) = scheduler_from_env() {
        state = state.with_scheduler(url, token);
    }
    if let Some(url) = verifier_from_env() {
        state = state.with_verifier(url);
    }

    glyph_pool_common::serve_with_metrics(service, router(state), metrics).await
}
