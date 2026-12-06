//! Read-only inventory probe.
//!
//! The coordinator never writes Postgres. This module exposes the small set of
//! derived counts it needs: eligible identities without an in-flight lease,
//! worker liveness, and open lease age. All values come from the indexer's
//! local mirror; no provider write path is linked.

use std::{future::Future, pin::Pin, time::Duration};

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};

/// One inventory observation derived from Postgres.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DbSnapshot {
    /// Epoch and tick the counts were taken at.
    pub epoch: i64,
    pub tick: i64,
    /// Last time the indexer persisted a complete provider snapshot.
    pub last_success_at: Option<DateTime<Utc>>,
    pub assignments: i64,
    pub live: i64,
    pub should_mine_for: i64,
    pub qualified: i64,
    /// Live, pool-eligible identities with no unexpired in-flight lease.
    pub free_identities: i64,
    pub workers_active: i64,
    /// `active` workers whose heartbeat is older than the worker window.
    pub workers_stale: i64,
    pub workers_disabled: i64,
    pub leases_active: i64,
    /// Age in seconds of the oldest unexpired open lease.
    pub oldest_lease_age_secs: i64,
    /// Open leases whose tick has already passed.
    pub expired_open: i64,
}

/// Async inventory source, injectable so the coordinator can be tested
/// without a database.
pub trait Inventory: Send + Sync {
    fn load<'a>(
        &'a self,
        worker_stale_after: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<DbSnapshot, String>> + Send + 'a>>;
}

/// Postgres-backed inventory. Every statement is a read.
pub struct PgInventory {
    pool: PgPool,
}

impl PgInventory {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn query(&self, worker_stale_after: Duration) -> Result<DbSnapshot, String> {
        let row = sqlx::query(
            "WITH s AS (
                 SELECT epoch, tick, last_success_at
                   FROM indexer_state
                  WHERE singleton
             )
             SELECT s.epoch,
                    s.tick,
                    s.last_success_at,
                    COALESCE((SELECT count(*) FROM pool_assignments a
                               WHERE a.epoch = s.epoch), 0) AS assignments,
                    COALESCE((SELECT count(*) FROM pool_assignments a
                               WHERE a.epoch = s.epoch AND a.live), 0) AS live,
                    COALESCE((SELECT count(*) FROM pool_assignments a
                               WHERE a.epoch = s.epoch AND a.should_mine_for), 0) AS should_mine_for,
                    COALESCE((SELECT count(*) FROM pool_assignments a
                               WHERE a.epoch = s.epoch AND a.qualified), 0) AS qualified,
                    COALESCE((SELECT count(*) FROM pool_assignments a
                               WHERE a.epoch = s.epoch
                                 AND a.live
                                 AND a.should_mine_for
                                 AND a.public_key IS NOT NULL
                                 AND EXISTS (
                                     SELECT 1 FROM provider_roots r
                                      WHERE r.epoch = a.epoch
                                        AND r.identity = a.identity
                                        AND r.ann_hex IS NOT NULL)
                                 AND NOT EXISTS (
                                     SELECT 1 FROM leases l
                                      WHERE l.epoch = a.epoch
                                        AND l.identity = a.identity
                                        AND l.status IN ('issued', 'active', 'submitted', 'settled')
                                        AND l.expires_at_tick > s.tick)
                                 AND NOT EXISTS (
                                     SELECT 1 FROM lease_reservations r
                                      WHERE r.epoch = a.epoch
                                        AND r.identity = a.identity
                                        AND r.expires_at_tick > s.tick)), 0) AS free_identities,
                    COALESCE((SELECT count(*) FROM workers w
                               WHERE w.status = 'active'
                                 AND w.last_seen_at > now() - ($1 * interval '1 second')), 0)
                        AS workers_active,
                    COALESCE((SELECT count(*) FROM workers w
                               WHERE w.status = 'active'
                                 AND w.last_seen_at <= now() - ($1 * interval '1 second')), 0)
                        AS workers_stale,
                    COALESCE((SELECT count(*) FROM workers w
                               WHERE w.status <> 'active'), 0) AS workers_disabled,
                    COALESCE((SELECT count(*) FROM leases l
                               WHERE l.epoch = s.epoch
                                 AND l.status IN ('issued', 'active', 'submitted')
                                 AND l.expires_at_tick > s.tick), 0) AS leases_active,
                    COALESCE((SELECT max(EXTRACT(EPOCH FROM (now() - l.created_at)))::bigint
                                FROM leases l
                               WHERE l.epoch = s.epoch
                                 AND l.status IN ('issued', 'active', 'submitted')
                                 AND l.expires_at_tick > s.tick), 0) AS oldest_lease_age_secs,
                    COALESCE((SELECT count(*) FROM leases l
                               WHERE l.epoch = s.epoch
                                 AND l.status IN ('issued', 'active', 'submitted')
                                 AND l.expires_at_tick <= s.tick), 0) AS expired_open
               FROM s",
        )
        .bind(i64::try_from(worker_stale_after.as_secs()).unwrap_or(i64::MAX))
        .fetch_optional(&self.pool)
        .await
        .map_err(db_error)?
        .ok_or_else(|| "index_snapshot_missing".to_owned())?;

        let epoch: Option<i64> = row.try_get("epoch").map_err(|_| "invalid_row")?;
        let tick: Option<i64> = row.try_get("tick").map_err(|_| "invalid_row")?;
        let (Some(epoch), Some(tick)) = (epoch, tick) else {
            return Err("index_snapshot_missing".to_owned());
        };
        Ok(DbSnapshot {
            epoch,
            tick,
            last_success_at: row.try_get("last_success_at").map_err(|_| "invalid_row")?,
            assignments: row.try_get("assignments").map_err(|_| "invalid_row")?,
            live: row.try_get("live").map_err(|_| "invalid_row")?,
            should_mine_for: row.try_get("should_mine_for").map_err(|_| "invalid_row")?,
            qualified: row.try_get("qualified").map_err(|_| "invalid_row")?,
            free_identities: row.try_get("free_identities").map_err(|_| "invalid_row")?,
            workers_active: row.try_get("workers_active").map_err(|_| "invalid_row")?,
            workers_stale: row.try_get("workers_stale").map_err(|_| "invalid_row")?,
            workers_disabled: row.try_get("workers_disabled").map_err(|_| "invalid_row")?,
            leases_active: row.try_get("leases_active").map_err(|_| "invalid_row")?,
            oldest_lease_age_secs: row
                .try_get("oldest_lease_age_secs")
                .map_err(|_| "invalid_row")?,
            expired_open: row.try_get("expired_open").map_err(|_| "invalid_row")?,
        })
    }
}

impl Inventory for PgInventory {
    fn load<'a>(
        &'a self,
        worker_stale_after: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<DbSnapshot, String>> + Send + 'a>> {
        Box::pin(async move { self.query(worker_stale_after).await })
    }
}

/// Stable, non-leaking error codes for the status endpoint.
fn db_error(error: sqlx::Error) -> String {
    match error {
        sqlx::Error::PoolTimedOut => "timeout",
        sqlx::Error::PoolClosed => "pool_closed",
        sqlx::Error::RowNotFound => "not_found",
        _ => "query_failed",
    }
    .to_owned()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use sqlx::postgres::PgPoolOptions;

    use super::*;

    static SCHEMA_COUNTER: AtomicU64 = AtomicU64::new(0);

    async fn test_pool() -> Option<PgPool> {
        let url = std::env::var("TEST_DATABASE_URL")
            .or_else(|_| std::env::var("DATABASE_URL"))
            .ok()?;
        if url.trim().is_empty() {
            return None;
        }
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(url.trim())
            .await
            .ok()?;
        let schema = format!(
            "coordinator_test_{}_{}",
            std::process::id(),
            SCHEMA_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&admin)
            .await
            .ok()?;
        let options = url
            .trim()
            .parse::<sqlx::postgres::PgConnectOptions>()
            .ok()?
            .options([("search_path", schema)]);
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await
            .ok()?;
        admin.close().await;
        Some(pool)
    }

    #[tokio::test]
    async fn counts_free_workers_and_lease_age() {
        let Some(pool) = test_pool().await else {
            return;
        };
        sqlx::raw_sql(
            "CREATE TABLE indexer_state (
                 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
                 epoch bigint,
                 tick bigint,
                 last_success_at timestamptz
             );
             CREATE TABLE workers (
                 id bigserial PRIMARY KEY,
                 status text NOT NULL,
                 last_seen_at timestamptz NOT NULL
             );
             CREATE TABLE pool_assignments (
                 epoch bigint NOT NULL,
                 identity text NOT NULL,
                 live boolean NOT NULL,
                 should_mine_for boolean NOT NULL,
                 qualified boolean NOT NULL,
                 public_key text,
                 PRIMARY KEY (epoch, identity)
             );
             CREATE TABLE provider_roots (
                 epoch bigint NOT NULL,
                 identity text NOT NULL,
                 status text NOT NULL,
                 ann_hex text,
                 PRIMARY KEY (epoch, identity)
             );
             CREATE TABLE leases (
                 id bigserial PRIMARY KEY,
                 epoch bigint NOT NULL,
                 identity text NOT NULL,
                 status text NOT NULL,
                 expires_at_tick bigint NOT NULL,
                 created_at timestamptz NOT NULL DEFAULT now()
             );
             CREATE TABLE lease_reservations (
                 epoch bigint NOT NULL,
                 identity text NOT NULL,
                 expires_at_tick bigint NOT NULL
             );
             INSERT INTO indexer_state (singleton, epoch, tick, last_success_at)
             VALUES (true, 242, 100, now());
             INSERT INTO pool_assignments VALUES
                 (242, 'free', true, true, true, 'pk'),
                 (242, 'leased', true, true, false, 'pk'),
                 (242, 'reserved', true, true, false, 'pk'),
                 (242, 'no-root', true, true, false, 'pk'),
                 (242, 'no-pubkey', true, true, false, null),
                 (242, 'not-eligible', false, false, false, 'pk');
             INSERT INTO provider_roots (epoch, identity, status, ann_hex) VALUES
                 (242, 'free', 'ok', 'aa'),
                 (242, 'leased', 'ok', 'aa'),
                 (242, 'reserved', 'ok', 'aa'),
                 (242, 'no-pubkey', 'ok', 'aa'),
                 (242, 'not-eligible', 'ok', 'aa');
             INSERT INTO workers (status, last_seen_at) VALUES
                 ('active', now()),
                 ('active', now() - interval '1 hour'),
                 ('disabled', now());
             INSERT INTO leases (epoch, identity, status, expires_at_tick, created_at) VALUES
                 (242, 'leased', 'issued', 200, now() - interval '42 seconds'),
                 (242, 'expired', 'issued', 50, now() - interval '500 seconds');
             INSERT INTO lease_reservations (epoch, identity, expires_at_tick)
             VALUES (242, 'reserved', 200);",
        )
        .execute(&pool)
        .await
        .unwrap();

        let snapshot = PgInventory::new(pool)
            .query(Duration::from_secs(120))
            .await
            .unwrap();
        assert_eq!(snapshot.epoch, 242);
        assert_eq!(snapshot.tick, 100);
        assert_eq!(snapshot.assignments, 6);
        assert_eq!(snapshot.live, 5);
        assert_eq!(snapshot.should_mine_for, 5);
        assert_eq!(snapshot.qualified, 1);
        assert_eq!(snapshot.free_identities, 1);
        assert_eq!(snapshot.workers_active, 1);
        assert_eq!(snapshot.workers_stale, 1);
        assert_eq!(snapshot.workers_disabled, 1);
        assert_eq!(snapshot.leases_active, 1);
        assert_eq!(snapshot.expired_open, 1);
        assert!((40..=45).contains(&snapshot.oldest_lease_age_secs));
        assert!(snapshot.last_success_at.is_some());
    }
}
