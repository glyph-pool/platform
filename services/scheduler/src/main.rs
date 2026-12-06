// Deployment marker: re-anchored parents, focus fixes, and shift-aware band.
use std::time::Duration;

use glyph_pool_common::{service_name, Metrics};
use glyph_pool_scheduler::{router, SchedulerConfig, SchedulerState};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = service_name("scheduler");
    let metrics = Metrics::new(&service);
    let config = SchedulerConfig::from_env()?;
    // The scheduler cannot serve without its index, so connect eagerly and
    // fail fast instead of answering every grant with a database error.
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(2))
        .connect(&config.database_url)
        .await?;
    let state = SchedulerState::new(pool, config.token, config.staleness, &metrics)
        .with_identity_allowlist(config.identity_allowlist.clone())
        .with_nonce_count(config.nonce_count)
        .with_parent_nonce_count(config.parent_nonce_count)
        .with_cpu_nonce_count(config.cpu_nonce_count)
        .with_nonce_profile(config.nonce_l, config.nonce_k, config.randomize_nonce)
        .with_focus(
            config.safe_line,
            config.safe_line_margin,
            config.focus_size,
            config.root_attempts,
            config.parent_attempts,
            config.parent_score_band,
            config.arms.clone(),
            config.uct_c,
            config.successive_halving,
            config.seed_best_nonce,
        )
        .with_lease_ttl_ticks(config.lease_ttl_ticks)
        .with_seat_policy(
            config.seat_mode,
            config.explore_percent,
            config.frontier_top_n,
        )
        .with_ant_colony(config.ant_colony)
        .with_parent_freshness(
            config.parent_anchor_fresh_ticks,
            config.parent_anchor_max_ticks,
        )
        .with_phase_arms(config.phase_arms, config.arm_phases);
    glyph_pool_common::serve_with_metrics(service, router(state), metrics).await
}
