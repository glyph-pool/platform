use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::model::{
    Claim, ClaimOutcomes, DeliveryStart, EnqueueOutcome, EnqueueRequest, JobState, Queue,
    QueueStats,
};
use crate::QueueError;

const DEFAULT_MAX_ATTEMPTS: i32 = 8;
const MAX_LEASE_SECS: f64 = 86_400.0;
const MAX_BATCH: i64 = 256;
const MAX_ERROR_CHARS: usize = 512;
const MAX_RETRY_DELAY_SECS: f64 = 5.0;

/// Postgres-backed durable queue.
///
/// Every method is safe to call from several processes at once. Claims use
/// `FOR UPDATE SKIP LOCKED` plus a persisted uuid token and monotonic fence.
#[derive(Debug, Clone)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Underlying pool, for adapters that need to keep their own transaction.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Idempotently enqueue one unit of work.
    pub async fn enqueue(&self, request: &EnqueueRequest) -> Result<EnqueueOutcome, QueueError> {
        validate_enqueue(request)?;
        let queue = request.queue;
        let priority = request.priority.unwrap_or(0);
        let max_attempts = request.max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS);
        let payload = request.payload.clone().unwrap_or_else(|| json!({}));

        let mut tx = self.pool.begin().await?;

        // One lock per queue makes the `max_live` count and the insert atomic
        // without serializing other queues. 500 enqueues/hour is trivial.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1)::bigint)")
            .bind(format!("glyph-pool-queue:{}", queue.as_str()))
            .execute(&mut *tx)
            .await?;

        if let Some((id, state)) = find_duplicate(&mut tx, request).await? {
            tx.commit().await?;
            return Ok(EnqueueOutcome::Duplicate { id, state });
        }

        if let Some(max_live) = request.max_live {
            let live: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM queue_jobs
                  WHERE queue = $1 AND state IN ('pending', 'leased')",
            )
            .bind(queue.as_str())
            .fetch_one(&mut *tx)
            .await?;
            if live >= max_live {
                tx.rollback().await?;
                return Ok(EnqueueOutcome::Backpressure);
            }
        }

        let inserted: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO queue_jobs
                (queue, subject_id, identity, tick, epoch, priority, max_attempts,
                 expires_at, payload)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT DO NOTHING
             RETURNING id",
        )
        .bind(queue.as_str())
        .bind(&request.subject_id)
        .bind(request.identity.as_deref())
        .bind(request.tick)
        .bind(request.epoch)
        .bind(priority)
        .bind(max_attempts)
        .bind(request.expires_at)
        .bind(&payload)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(id) = inserted {
            tx.commit().await?;
            return Ok(EnqueueOutcome::Created(id));
        }

        // A conflict against the partial submit `(identity, tick)` index is a
        // duplicate even when the `(queue, subject_id)` lookup missed.
        let duplicate = find_duplicate(&mut tx, request).await?;
        tx.commit().await?;
        match duplicate {
            Some((id, state)) => Ok(EnqueueOutcome::Duplicate { id, state }),
            None => Err(QueueError::InvalidRequest("enqueue_conflict")),
        }
    }

    /// Reap expired leases and TTLs, then claim up to `limit` ready jobs.
    pub async fn claim(
        &self,
        queue: Queue,
        owner: &str,
        lease: Duration,
        limit: i64,
        aging: Duration,
    ) -> Result<Vec<Claim>, QueueError> {
        validate_claim(owner, lease, limit, aging)?;
        let lease_secs = lease.as_secs_f64();
        let aging_ms = aging.as_secs_f64() * 1_000.0;

        let mut tx = self.pool.begin().await?;
        reap_expired(&mut tx, queue).await?;

        let rows = sqlx::query(
            "SELECT j.id, j.subject_id, j.identity, j.tick, j.epoch,
                    j.attempts, j.max_attempts, j.payload, j.expires_at
               FROM queue_jobs j
              WHERE j.queue = $1
                AND j.state = 'pending'
                AND j.available_at <= now()
                AND j.attempts < j.max_attempts
                AND (j.expires_at IS NULL OR j.expires_at > now())
                AND (
                    $2 <> 'submit'
                    OR NOT EXISTS (
                        SELECT 1
                          FROM queue_jobs p
                         WHERE p.queue = 'submit'
                           AND p.identity = j.identity
                           AND p.state IN ('pending', 'leased')
                           AND (p.tick, p.created_at, p.id)
                               < (j.tick, j.created_at, j.id)
                    )
                )
              ORDER BY (
                    j.priority::double precision
                    + floor(
                        GREATEST(
                            extract(epoch FROM (now() - j.created_at)),
                            0
                        ) * 1000.0 / $4::double precision
                      )
                  ) DESC,
                  j.available_at, j.created_at, j.id
              LIMIT $3
              FOR UPDATE OF j SKIP LOCKED",
        )
        .bind(queue.as_str())
        .bind(queue.as_str())
        .bind(limit)
        .bind(aging_ms)
        .fetch_all(&mut *tx)
        .await?;

        let mut claims = Vec::with_capacity(rows.len());
        for row in rows {
            let job_id: Uuid = row.try_get("id")?;
            let updated = sqlx::query(
                "UPDATE queue_jobs
                    SET state = 'leased',
                        lease_owner = $2,
                        lease_token = gen_random_uuid(),
                        lease_fence = lease_fence + 1,
                        lease_expires_at = now() + make_interval(secs => $3),
                        leased_at = now(),
                        attempts = attempts + 1,
                        updated_at = now()
                  WHERE id = $1
                  RETURNING lease_token, lease_fence, lease_expires_at, attempts",
            )
            .bind(job_id)
            .bind(owner)
            .bind(lease_secs)
            .fetch_one(&mut *tx)
            .await?;

            let token: Uuid = updated.try_get("lease_token")?;
            let fence: i64 = updated.try_get("lease_fence")?;
            let lease_expires_at: DateTime<Utc> = updated.try_get("lease_expires_at")?;
            let attempts: i32 = updated.try_get("attempts")?;

            sqlx::query(
                "INSERT INTO queue_claims (job_id, queue, fence, owner, expires_at)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(job_id)
            .bind(queue.as_str())
            .bind(fence)
            .bind(owner)
            .bind(lease_expires_at)
            .execute(&mut *tx)
            .await?;

            claims.push(Claim {
                job_id,
                token,
                fence,
                queue,
                subject_id: row.try_get("subject_id")?,
                identity: row.try_get("identity")?,
                tick: row.try_get("tick")?,
                epoch: row.try_get("epoch")?,
                attempts,
                max_attempts: row.try_get("max_attempts")?,
                payload: row.try_get("payload")?,
                expires_at: row.try_get("expires_at")?,
            });
        }

        tx.commit().await?;
        Ok(claims)
    }

    /// Close a claim as done. Submit jobs require a `posted` delivery.
    pub async fn ack(
        &self,
        job_id: Uuid,
        token: Uuid,
        receipt_key: Option<String>,
    ) -> Result<(), QueueError> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT queue, identity, epoch, lease_fence
               FROM queue_jobs
              WHERE id = $1
                AND state = 'leased'
                AND lease_token = $2
                AND lease_expires_at > now()
              FOR UPDATE",
        )
        .bind(job_id)
        .bind(token)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(QueueError::StaleLease);
        };

        let queue_text: String = row.try_get("queue")?;
        let queue = parse_queue(&queue_text)?;
        let identity: Option<String> = row.try_get("identity")?;
        let epoch: Option<i64> = row.try_get("epoch")?;
        let fence: i64 = row.try_get("lease_fence")?;

        if queue == Queue::Submit {
            let delivery: Option<String> = sqlx::query_scalar(
                "SELECT state FROM queue_deliveries WHERE job_id = $1 FOR UPDATE",
            )
            .bind(job_id)
            .fetch_optional(&mut *tx)
            .await?;
            match delivery.as_deref() {
                None => return Err(QueueError::DeliveryNotStarted),
                Some("posted") => {}
                Some(_) => return Err(QueueError::UnresolvedDelivery),
            }
        }

        if receipt_key.is_some() && identity.is_none() {
            return Err(QueueError::InvalidRequest("receipt_requires_identity"));
        }

        let result = receipt_key
            .as_ref()
            .map(|key| json!({ "receipt_key": key }));
        sqlx::query(
            "UPDATE queue_jobs
                SET state = 'done',
                    lease_token = NULL,
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    result = COALESCE($2::jsonb, result),
                    completed_at = now(),
                    updated_at = now()
              WHERE id = $1",
        )
        .bind(job_id)
        .bind(result)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE queue_claims
                SET finished_at = now(), outcome = 'acked'
              WHERE job_id = $1 AND fence = $2 AND finished_at IS NULL",
        )
        .bind(job_id)
        .bind(fence)
        .execute(&mut *tx)
        .await?;

        if let Some(receipt_key) = receipt_key {
            sqlx::query(
                "INSERT INTO queue_jobs (queue, subject_id, identity, epoch)
                 VALUES ('receipt', $1, $2, $3)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&receipt_key)
            .bind(identity)
            .bind(epoch)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    /// Mark a claim failed. Non-retryable or exhausted work becomes `dead`.
    pub async fn fail(
        &self,
        job_id: Uuid,
        token: Uuid,
        error: &str,
        retryable: bool,
    ) -> Result<JobState, QueueError> {
        self.fail_inner(job_id, token, error, retryable, None).await
    }

    /// Release a claim with an explicit retry delay. Used by `Defer`.
    pub async fn defer(
        &self,
        job_id: Uuid,
        token: Uuid,
        error: &str,
        delay: Duration,
    ) -> Result<JobState, QueueError> {
        self.fail_inner(job_id, token, error, true, Some(delay))
            .await
    }

    async fn fail_inner(
        &self,
        job_id: Uuid,
        token: Uuid,
        error: &str,
        retryable: bool,
        delay: Option<Duration>,
    ) -> Result<JobState, QueueError> {
        let error = snippet(error);
        let delay_secs = delay.map(|delay| delay.as_secs_f64().clamp(0.0, MAX_RETRY_DELAY_SECS));

        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT queue, attempts, max_attempts, lease_fence
               FROM queue_jobs
              WHERE id = $1
                AND state = 'leased'
                AND lease_token = $2
                AND lease_expires_at > now()
              FOR UPDATE",
        )
        .bind(job_id)
        .bind(token)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(QueueError::StaleLease);
        };

        let queue = parse_queue(&row.try_get::<String, _>("queue")?)?;
        let attempts: i32 = row.try_get("attempts")?;
        let max_attempts: i32 = row.try_get("max_attempts")?;
        let fence: i64 = row.try_get("lease_fence")?;

        if queue == Queue::Submit {
            let delivery: Option<String> = sqlx::query_scalar(
                "SELECT state FROM queue_deliveries WHERE job_id = $1 FOR UPDATE",
            )
            .bind(job_id)
            .fetch_optional(&mut *tx)
            .await?;
            if matches!(delivery.as_deref(), Some("in_flight" | "unknown")) {
                return Err(QueueError::UnresolvedDelivery);
            }
        }

        let dead = !retryable || attempts >= max_attempts;
        let state = if dead {
            sqlx::query(
                "UPDATE queue_jobs
                    SET state = 'dead',
                        lease_token = NULL,
                        lease_owner = NULL,
                        lease_expires_at = NULL,
                        last_error = $2,
                        completed_at = now(),
                        updated_at = now()
                  WHERE id = $1",
            )
            .bind(job_id)
            .bind(&error)
            .execute(&mut *tx)
            .await?;
            JobState::Dead
        } else {
            sqlx::query(
                "UPDATE queue_jobs
                    SET state = 'pending',
                        lease_token = NULL,
                        lease_owner = NULL,
                        lease_expires_at = NULL,
                        last_error = $2,
                        completed_at = NULL,
                        available_at = now() + CASE
                            WHEN $3::double precision IS NULL THEN
                                LEAST(
                                    make_interval(
                                        secs => 0.25::double precision * power(
                                            2.0::double precision,
                                            GREATEST(attempts - 1, 0)::double precision
                                        )
                                    ),
                                    interval '5 seconds'
                                )
                            ELSE
                                make_interval(
                                    secs => LEAST(
                                        GREATEST($3::double precision, 0),
                                        5
                                    )
                                )
                        END,
                        updated_at = now()
                  WHERE id = $1",
            )
            .bind(job_id)
            .bind(&error)
            .bind(delay_secs)
            .execute(&mut *tx)
            .await?;
            JobState::Pending
        };

        sqlx::query(
            "UPDATE queue_claims
                SET finished_at = now(), outcome = 'failed', error = $3
              WHERE job_id = $1 AND fence = $2 AND finished_at IS NULL",
        )
        .bind(job_id)
        .bind(fence)
        .bind(&error)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(state)
    }

    /// Extend a live lease. Expired leases are stale even before the reaper
    /// rewrites them, so a late worker can never resurrect a token.
    pub async fn heartbeat(
        &self,
        job_id: Uuid,
        token: Uuid,
        lease: Duration,
    ) -> Result<(), QueueError> {
        if lease.is_zero() || lease.as_secs_f64() > MAX_LEASE_SECS {
            return Err(QueueError::InvalidRequest("invalid_lease"));
        }
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "UPDATE queue_jobs
                SET lease_expires_at = now() + make_interval(secs => $3),
                    updated_at = now()
              WHERE id = $1
                AND state = 'leased'
                AND lease_token = $2
                AND lease_expires_at > now()
              RETURNING lease_fence, lease_expires_at",
        )
        .bind(job_id)
        .bind(token)
        .bind(lease.as_secs_f64())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(QueueError::StaleLease);
        };
        let fence: i64 = row.try_get("lease_fence")?;
        let expires_at: DateTime<Utc> = row.try_get("lease_expires_at")?;
        sqlx::query(
            "UPDATE queue_claims
                SET expires_at = $3
              WHERE job_id = $1 AND fence = $2 AND finished_at IS NULL",
        )
        .bind(job_id)
        .bind(fence)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Begin the provider delivery for a submit claim.
    ///
    /// `Started` is the only answer that permits a POST. An unresolved row
    /// from an earlier fence returns `Reconcile`, so a crashed attempt can
    /// never be replaced by a second POST from a new claim.
    pub async fn begin_delivery(
        &self,
        job_id: Uuid,
        token: Uuid,
        idempotency_key: Option<&str>,
    ) -> Result<DeliveryStart, QueueError> {
        let mut tx = self.pool.begin().await?;
        let job = sqlx::query(
            "SELECT queue, subject_id, lease_fence
               FROM queue_jobs
              WHERE id = $1
                AND state = 'leased'
                AND lease_token = $2
                AND lease_expires_at > now()
              FOR UPDATE",
        )
        .bind(job_id)
        .bind(token)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(job) = job else {
            return Err(QueueError::StaleLease);
        };
        let queue = parse_queue(&job.try_get::<String, _>("queue")?)?;
        if queue != Queue::Submit {
            return Err(QueueError::NotSubmit);
        }
        let subject_id: String = job.try_get("subject_id")?;
        let fence: i64 = job.try_get("lease_fence")?;

        let delivery = sqlx::query(
            "SELECT idempotency_key, state, fence
               FROM queue_deliveries
              WHERE job_id = $1
              FOR UPDATE",
        )
        .bind(job_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(delivery) = delivery else {
            let key = idempotency_key.map(str::to_owned).unwrap_or(subject_id);
            if key.trim().is_empty() {
                return Err(QueueError::InvalidRequest("invalid_idempotency_key"));
            }
            insert_delivery(&mut tx, job_id, &key, fence).await?;
            tx.commit().await?;
            return Ok(DeliveryStart::Started);
        };

        let existing_key: String = delivery.try_get("idempotency_key")?;
        let delivery_state: String = delivery.try_get("state")?;
        let delivery_fence: i64 = delivery.try_get("fence")?;
        if let Some(provided) = idempotency_key {
            if provided != existing_key {
                return Err(QueueError::IdempotencyKeyMismatch);
            }
        }

        let start = match delivery_state.as_str() {
            "posted" => DeliveryStart::Posted,
            "in_flight" | "unknown" => {
                if delivery_fence == fence {
                    DeliveryStart::InFlight
                } else {
                    DeliveryStart::Reconcile
                }
            }
            "failed" => {
                sqlx::query(
                    "UPDATE queue_deliveries
                        SET state = 'in_flight',
                            fence = $2,
                            attempts = attempts + 1,
                            started_at = now(),
                            updated_at = now(),
                            detail = NULL
                      WHERE job_id = $1",
                )
                .bind(job_id)
                .bind(fence)
                .execute(&mut *tx)
                .await?;
                DeliveryStart::Started
            }
            other => return Err(QueueError::InvalidData(format!("delivery state {other:?}"))),
        };
        tx.commit().await?;
        Ok(start)
    }

    /// Record the outcome of a delivery attempt. The live claim token is the
    /// fence; a delivery begun by an earlier claim may be resolved by the
    /// current reconciler.
    pub async fn resolve_delivery(
        &self,
        job_id: Uuid,
        token: Uuid,
        posted: bool,
        detail: Option<Value>,
    ) -> Result<(), QueueError> {
        let mut tx = self.pool.begin().await?;
        let job = sqlx::query(
            "SELECT queue, lease_fence
               FROM queue_jobs
              WHERE id = $1
                AND state = 'leased'
                AND lease_token = $2
                AND lease_expires_at > now()
              FOR UPDATE",
        )
        .bind(job_id)
        .bind(token)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(job) = job else {
            return Err(QueueError::StaleLease);
        };
        let queue = parse_queue(&job.try_get::<String, _>("queue")?)?;
        if queue != Queue::Submit {
            return Err(QueueError::NotSubmit);
        }
        let fence: i64 = job.try_get("lease_fence")?;

        let state: Option<String> =
            sqlx::query_scalar("SELECT state FROM queue_deliveries WHERE job_id = $1 FOR UPDATE")
                .bind(job_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(state) = state else {
            return Err(QueueError::DeliveryNotStarted);
        };
        if !posted && state == "posted" {
            return Err(QueueError::AlreadyPosted);
        }

        let next = if posted { "posted" } else { "failed" };
        sqlx::query(
            "UPDATE queue_deliveries
                SET state = $2, fence = $3, updated_at = now(), detail = $4
              WHERE job_id = $1",
        )
        .bind(job_id)
        .bind(next)
        .bind(fence)
        .bind(detail)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Depth, oldest age, retries, reclaims and claim outcomes per queue.
    pub async fn stats(&self) -> Result<Vec<QueueStats>, QueueError> {
        let rows = sqlx::query(
            "WITH queue_names(queue) AS (
                VALUES ('verify'::text), ('submit'::text), ('receipt'::text)
             ),
             job_stats AS (
                SELECT j.queue,
                       count(*) FILTER (WHERE j.state = 'pending')::bigint AS pending,
                       count(*) FILTER (WHERE j.state = 'leased')::bigint AS leased,
                       count(*) FILTER (WHERE j.state = 'done')::bigint AS done,
                       count(*) FILTER (WHERE j.state = 'dead')::bigint AS dead,
                       count(*) FILTER (WHERE j.state = 'expired')::bigint AS expired,
                       COALESCE(
                           max(extract(epoch FROM (now() - j.created_at)))
                               FILTER (WHERE j.state = 'pending'),
                           0
                       )::double precision AS oldest_pending,
                       COALESCE(
                           max(extract(epoch FROM (now() - j.created_at)))
                               FILTER (WHERE j.state = 'leased'),
                           0
                       )::double precision AS oldest_leased,
                       count(*) FILTER (WHERE j.attempts > 1)::bigint AS retries,
                       count(*) FILTER (WHERE j.lease_fence > 1)::bigint AS reclaims
                  FROM queue_jobs j
                 GROUP BY j.queue
             ),
             claim_stats AS (
                SELECT c.queue,
                       count(*) FILTER (WHERE c.outcome = 'acked')::bigint AS acked,
                       count(*) FILTER (WHERE c.outcome = 'failed')::bigint AS failed,
                       count(*) FILTER (WHERE c.outcome = 'expired')::bigint AS expired
                  FROM queue_claims c
                 GROUP BY c.queue
             )
             SELECT n.queue,
                    COALESCE(js.pending, 0)::bigint AS pending,
                    COALESCE(js.leased, 0)::bigint AS leased,
                    COALESCE(js.done, 0)::bigint AS done,
                    COALESCE(js.dead, 0)::bigint AS dead,
                    COALESCE(js.expired, 0)::bigint AS expired,
                    COALESCE(js.oldest_pending, 0)::double precision AS oldest_pending,
                    COALESCE(js.oldest_leased, 0)::double precision AS oldest_leased,
                    COALESCE(js.retries, 0)::bigint AS retries,
                    COALESCE(js.reclaims, 0)::bigint AS reclaims,
                    COALESCE(cs.acked, 0)::bigint AS acked,
                    COALESCE(cs.failed, 0)::bigint AS failed,
                    COALESCE(cs.expired, 0)::bigint AS claim_expired
               FROM queue_names n
               LEFT JOIN job_stats js ON js.queue = n.queue
               LEFT JOIN claim_stats cs ON cs.queue = n.queue
              ORDER BY array_position(ARRAY['verify', 'submit', 'receipt'], n.queue)",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|row| {
                Ok(QueueStats {
                    queue: parse_queue(&row.try_get::<String, _>("queue")?)?,
                    pending: row.try_get("pending")?,
                    leased: row.try_get("leased")?,
                    done: row.try_get("done")?,
                    dead: row.try_get("dead")?,
                    expired: row.try_get("expired")?,
                    oldest_pending_age_secs: row.try_get("oldest_pending")?,
                    oldest_leased_age_secs: row.try_get("oldest_leased")?,
                    retries: row.try_get("retries")?,
                    reclaims: row.try_get("reclaims")?,
                    claims: ClaimOutcomes {
                        acked: row.try_get("acked")?,
                        failed: row.try_get("failed")?,
                        expired: row.try_get("claim_expired")?,
                    },
                })
            })
            .collect()
    }
}

/// Close expired-lease claims and deliveries, then move expired work back to
/// `pending`, `dead` or `expired`. Runs in the claim transaction.
async fn reap_expired(tx: &mut Transaction<'_, Postgres>, queue: Queue) -> Result<(), QueueError> {
    sqlx::query(
        "UPDATE queue_claims c
            SET finished_at = now(), outcome = 'expired'
           FROM queue_jobs j
          WHERE c.job_id = j.id
            AND c.fence = j.lease_fence
            AND c.finished_at IS NULL
            AND j.queue = $1
            AND j.state = 'leased'
            AND j.lease_expires_at <= now()",
    )
    .bind(queue.as_str())
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "UPDATE queue_deliveries d
            SET state = 'unknown', updated_at = now()
           FROM queue_jobs j
          WHERE d.job_id = j.id
            AND d.state = 'in_flight'
            AND j.queue = $1
            AND j.state = 'leased'
            AND j.lease_expires_at <= now()",
    )
    .bind(queue.as_str())
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "UPDATE queue_jobs
            SET state = CASE
                    WHEN expires_at IS NOT NULL AND expires_at <= now() THEN 'expired'
                    WHEN attempts >= max_attempts THEN 'dead'
                    ELSE 'pending'
                END,
                lease_token = NULL,
                lease_owner = NULL,
                lease_expires_at = NULL,
                updated_at = now()
          WHERE queue = $1
            AND state = 'leased'
            AND lease_expires_at <= now()",
    )
    .bind(queue.as_str())
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "UPDATE queue_jobs
            SET state = 'expired', updated_at = now()
          WHERE queue = $1
            AND state = 'pending'
            AND expires_at IS NOT NULL
            AND expires_at <= now()",
    )
    .bind(queue.as_str())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn insert_delivery(
    tx: &mut Transaction<'_, Postgres>,
    job_id: Uuid,
    key: &str,
    fence: i64,
) -> Result<(), QueueError> {
    match sqlx::query(
        "INSERT INTO queue_deliveries (job_id, idempotency_key, fence, state)
         VALUES ($1, $2, $3, 'in_flight')",
    )
    .bind(job_id)
    .bind(key)
    .bind(fence)
    .execute(&mut **tx)
    .await
    {
        Ok(_) => Ok(()),
        Err(error) if is_unique_violation(&error) => Err(QueueError::IdempotencyKeyMismatch),
        Err(error) => Err(QueueError::Database(error)),
    }
}

async fn find_duplicate(
    conn: &mut PgConnection,
    request: &EnqueueRequest,
) -> Result<Option<(Uuid, JobState)>, QueueError> {
    if let Some(row) =
        sqlx::query("SELECT id, state FROM queue_jobs WHERE queue = $1 AND subject_id = $2")
            .bind(request.queue.as_str())
            .bind(&request.subject_id)
            .fetch_optional(&mut *conn)
            .await?
    {
        let id: Uuid = row.try_get("id")?;
        let state = parse_state(&row.try_get::<String, _>("state")?)?;
        return Ok(Some((id, state)));
    }

    if request.queue == Queue::Submit {
        if let (Some(identity), Some(tick)) = (request.identity.as_deref(), request.tick) {
            if let Some(row) = sqlx::query(
                "SELECT id, state
                   FROM queue_jobs
                  WHERE queue = 'submit' AND identity = $1 AND tick = $2",
            )
            .bind(identity)
            .bind(tick)
            .fetch_optional(&mut *conn)
            .await?
            {
                let id: Uuid = row.try_get("id")?;
                let state = parse_state(&row.try_get::<String, _>("state")?)?;
                return Ok(Some((id, state)));
            }
        }
    }
    Ok(None)
}

fn validate_enqueue(request: &EnqueueRequest) -> Result<(), QueueError> {
    if request.subject_id.trim().is_empty() {
        return Err(QueueError::InvalidRequest("empty_subject_id"));
    }
    match request.queue {
        Queue::Submit => {
            if request.identity.as_deref().is_none_or(str::is_empty) || request.tick.is_none() {
                return Err(QueueError::InvalidRequest(
                    "submit_requires_identity_and_tick",
                ));
            }
        }
        Queue::Receipt => {
            if request.identity.as_deref().is_none_or(str::is_empty) {
                return Err(QueueError::InvalidRequest("receipt_requires_identity"));
            }
        }
        Queue::Verify => {}
    }
    if let Some(max_attempts) = request.max_attempts {
        if !(1..=128).contains(&max_attempts) {
            return Err(QueueError::InvalidRequest("invalid_max_attempts"));
        }
    }
    if let Some(max_live) = request.max_live {
        if max_live < 0 {
            return Err(QueueError::InvalidRequest("invalid_max_live"));
        }
    }
    Ok(())
}

fn validate_claim(
    owner: &str,
    lease: Duration,
    limit: i64,
    aging: Duration,
) -> Result<(), QueueError> {
    if owner.trim().is_empty() {
        return Err(QueueError::InvalidRequest("empty_owner"));
    }
    let lease_secs = lease.as_secs_f64();
    if lease_secs <= 0.0 || lease_secs > MAX_LEASE_SECS || !lease_secs.is_finite() {
        return Err(QueueError::InvalidRequest("invalid_lease"));
    }
    if !(1..=MAX_BATCH).contains(&limit) {
        return Err(QueueError::InvalidRequest("invalid_limit"));
    }
    let aging_secs = aging.as_secs_f64();
    if aging_secs <= 0.0 || !aging_secs.is_finite() {
        return Err(QueueError::InvalidRequest("invalid_aging"));
    }
    Ok(())
}

fn parse_queue(value: &str) -> Result<Queue, QueueError> {
    Queue::parse(value).ok_or_else(|| QueueError::InvalidData(format!("queue {value:?}")))
}

fn parse_state(value: &str) -> Result<JobState, QueueError> {
    JobState::parse(value).ok_or_else(|| QueueError::InvalidData(format!("state {value:?}")))
}

fn is_unique_violation(error: &sqlx::Error) -> bool {
    matches!(
        error,
        sqlx::Error::Database(database)
            if database.code().as_deref() == Some("23505")
    )
}

fn snippet(value: &str) -> String {
    value.chars().take(MAX_ERROR_CHARS).collect()
}
