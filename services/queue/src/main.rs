use std::{sync::Arc, time::Duration};

use glyph_pool_common::{service_name, Metrics};
use glyph_pool_queue::{app, QueueStats, Service, Store};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tracing::warn;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("queue");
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
    let state = Arc::new(Service::from_env(database)?);
    if let Some(pool) = state.pool().cloned() {
        spawn_metrics_refresh(pool, metrics.clone());
    }
    glyph_pool_common::serve_with_metrics(service, app(state), metrics).await
}

/// Refresh queue gauges from Postgres every five seconds. No in-memory counter
/// is authoritative; a restart simply reloads the same numbers.
fn spawn_metrics_refresh(pool: PgPool, metrics: Metrics) {
    tokio::spawn(async move {
        let store = Store::new(pool);
        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        loop {
            ticker.tick().await;
            match store.stats().await {
                Ok(queues) => {
                    for stats in queues {
                        publish(&metrics, &stats);
                    }
                }
                Err(error) => warn!(error = ?error, "queue metrics refresh failed"),
            }
        }
    });
}

fn publish(metrics: &Metrics, stats: &QueueStats) {
    let queue = stats.queue.as_str();
    for (state, value) in [
        ("pending", stats.pending),
        ("leased", stats.leased),
        ("done", stats.done),
        ("dead", stats.dead),
        ("expired", stats.expired),
    ] {
        metrics
            .gauge(&format!("queue_{queue}_{state}"))
            .set(value.max(0) as u64);
    }
    metrics.gauge(&format!("queue_{queue}_oldest_seconds")).set(
        stats
            .oldest_pending_age_secs
            .max(stats.oldest_leased_age_secs)
            .max(0.0) as u64,
    );
    metrics
        .gauge(&format!("queue_{queue}_oldest_pending_seconds"))
        .set(stats.oldest_pending_age_secs.max(0.0) as u64);
    metrics
        .gauge(&format!("queue_{queue}_oldest_leased_seconds"))
        .set(stats.oldest_leased_age_secs.max(0.0) as u64);
    metrics
        .gauge(&format!("queue_{queue}_retries"))
        .set(stats.retries.max(0) as u64);
    metrics
        .gauge(&format!("queue_{queue}_reclaims"))
        .set(stats.reclaims.max(0) as u64);
    metrics
        .gauge(&format!("queue_{queue}_claims_acked"))
        .set(stats.claims.acked.max(0) as u64);
    metrics
        .gauge(&format!("queue_{queue}_claims_failed"))
        .set(stats.claims.failed.max(0) as u64);
    metrics
        .gauge(&format!("queue_{queue}_claims_expired"))
        .set(stats.claims.expired.max(0) as u64);
}
