// Deployment marker: parent-score lease field and verified ANN hand-off.
// Deployment marker: verified ANNs are published as soon as the receipt lands.
//! Postgres access for the submitter. All writes are local control-plane
//! writes; the only upstream write is the provider POST in `runner`.

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::config::SubmitterMode;

#[derive(Debug, Clone)]
pub struct StateRow {
    pub open: bool,
    pub reason: Option<String>,
    pub opened_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct SubmissionCounts {
    pub total: i64,
    pub pending: i64,
    pub accepted: i64,
    pub rejected: i64,
    pub expired: i64,
    pub retracted: i64,
    pub retryable: i64,
}

pub async fn initialize(pool: &PgPool, mode: SubmitterMode) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE submitter_state
            SET mode = $1, updated_at = now()
          WHERE singleton",
    )
    .bind(mode.as_str())
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn load_state(pool: &PgPool) -> Result<StateRow, sqlx::Error> {
    let row = sqlx::query(
        "SELECT open, reason, opened_at
           FROM submitter_state
          WHERE singleton",
    )
    .fetch_one(pool)
    .await?;
    Ok(StateRow {
        open: row.try_get("open")?,
        reason: row.try_get("reason")?,
        opened_at: row.try_get("opened_at")?,
    })
}

/// Never auto-closes. The first reason is preserved while the breaker is open.
pub async fn open_breaker(pool: &PgPool, reason: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE submitter_state
            SET open = true,
                reason = CASE WHEN open THEN reason ELSE $1 END,
                opened_at = COALESCE(opened_at, now()),
                updated_at = now()
          WHERE singleton",
    )
    .bind(reason)
    .execute(pool)
    .await?;
    Ok(())
}

/// Manual reset only (`POST /v1/submitter/reset`).
pub async fn reset_breaker(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE submitter_state
            SET open = false, reason = NULL, opened_at = NULL, updated_at = now()
          WHERE singleton",
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn counts(pool: &PgPool) -> Result<SubmissionCounts, sqlx::Error> {
    let row = sqlx::query(
        "SELECT count(*) AS total,
                count(*) FILTER (WHERE status IN ('queued', 'submitted', 'pending')) AS pending,
                count(*) FILTER (WHERE status = 'accepted') AS accepted,
                count(*) FILTER (WHERE status = 'rejected') AS rejected,
                count(*) FILTER (WHERE status = 'expired') AS expired,
                count(*) FILTER (WHERE status = 'retracted') AS retracted,
                count(*) FILTER (WHERE status = 'retryable') AS retryable
           FROM submissions",
    )
    .fetch_one(pool)
    .await?;
    Ok(SubmissionCounts {
        total: row.try_get("total")?,
        pending: row.try_get("pending")?,
        accepted: row.try_get("accepted")?,
        rejected: row.try_get("rejected")?,
        expired: row.try_get("expired")?,
        retracted: row.try_get("retracted")?,
        retryable: row.try_get("retryable")?,
    })
}

/// Non-terminal attempts for the canary identities. Used to keep the canary at
/// `CANARY_MAX` concurrent submissions, not just one per process run.
pub async fn inflight_count(
    pool: &PgPool,
    identities: Option<&[String]>,
    max_attempts: i64,
) -> Result<i64, sqlx::Error> {
    let filter = identities.map(<[String]>::to_vec);
    let row = sqlx::query(
        "SELECT count(*) AS count
           FROM submissions
          WHERE (status IN ('queued', 'submitted', 'pending')
                 OR (status = 'retryable' AND attempts < $2))
            AND ($1::text[] IS NULL OR identity = ANY($1))",
    )
    .bind(filter.as_deref())
    .bind(max_attempts)
    .fetch_one(pool)
    .await?;
    row.try_get("count")
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub id: Uuid,
    pub score: i64,
    pub nonce_hex: Option<String>,
    pub verifier: Option<Value>,
    pub epoch: i64,
    pub identity: String,
    pub anchor_tick: i64,
    pub parent_tick: Option<i64>,
    pub parent_index: Option<i64>,
    pub context_tick: i64,
    pub freshness_window: i64,
}

/// Canonical accepted/admissible candidates with no submission row yet, joined
/// to a lease whose epoch has an indexed context and which has not expired.
pub async fn select_candidates(
    pool: &PgPool,
    identities: Option<&[String]>,
    max_attempts: i64,
    limit: i64,
) -> Result<Vec<Candidate>, sqlx::Error> {
    let filter = identities.map(<[String]>::to_vec);
    let rows = sqlx::query(
        "SELECT picked.id, picked.score, picked.nonce_hex, picked.verifier,
                picked.epoch, picked.identity, picked.anchor_tick,
                picked.parent_tick, picked.parent_index,
                picked.context_tick, picked.freshness_window
           FROM (
                SELECT DISTINCT ON (l.identity)
                       c.id, c.score, c.nonce_hex, c.verifier,
                       l.epoch, l.identity, l.anchor_tick,
                       l.parent_tick, l.parent_index, l.created_at,
                       ctx.tick AS context_tick, ctx.freshness_window
                  FROM candidates c
                  JOIN leases l ON l.id = c.lease_id
                  JOIN epoch_contexts ctx ON ctx.epoch = l.epoch
                  JOIN indexer_state ist ON ist.epoch = l.epoch
                 WHERE c.status = 'accepted'
                   AND c.admissible IS TRUE
                   AND l.status NOT IN ('revoked', 'abandoned', 'expired')
                   AND l.expires_at_tick > ctx.tick
                   AND ist.last_success_at IS NOT NULL
                   AND ($1::text[] IS NULL OR l.identity = ANY($1))
                   -- A permanently invalid candidate must never take a slot in
                   -- the fixed-size window: filter it here instead of skipping
                   -- it after selection on every pass.
                   AND c.nonce_hex ~ '^[0-9A-Fa-f]{64}$'
                   AND l.identity ~ '^[A-Za-z0-9_-]{60}$'
                   AND c.score >= 0
                   AND l.anchor_tick > 0
                   AND l.anchor_tick <= ctx.tick
                   AND ctx.tick - l.anchor_tick <= ctx.freshness_window
                   AND (l.parent_tick IS NULL OR l.parent_tick BETWEEN 0 AND 4294967295)
                   AND (l.parent_tick IS NULL OR l.parent_tick = 0
                        OR (l.parent_index IS NOT NULL
                            AND l.parent_index BETWEEN 0 AND 4294967295))
                   -- One solution per identity per tick: never race a second
                   -- attempt for an identity that still has an open receipt.
                   AND NOT EXISTS (
                        SELECT 1 FROM submissions s
                         WHERE s.identity = l.identity
                           AND (s.status IN ('queued', 'submitted', 'pending')
                                OR (s.status = 'retryable' AND s.attempts < $3)))
                   AND NOT EXISTS (SELECT 1 FROM submissions s WHERE s.candidate_id = c.id)
                 ORDER BY l.identity, c.created_at, c.id
           ) picked
          ORDER BY picked.created_at, picked.id
          LIMIT $2",
    )
    .bind(filter.as_deref())
    .bind(limit)
    .bind(max_attempts)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(Candidate {
                id: row.try_get("id")?,
                score: row.try_get("score")?,
                nonce_hex: row.try_get("nonce_hex")?,
                verifier: row.try_get("verifier")?,
                epoch: row.try_get("epoch")?,
                identity: row.try_get("identity")?,
                anchor_tick: row.try_get("anchor_tick")?,
                parent_tick: row.try_get("parent_tick")?,
                parent_index: row.try_get("parent_index")?,
                context_tick: row.try_get("context_tick")?,
                freshness_window: row.try_get("freshness_window")?,
            })
        })
        .collect()
}

/// Inserts the durable attempt before the first POST. `None` means another
/// run already owns this candidate; the caller must not POST.
pub async fn insert_submission(
    pool: &PgPool,
    candidate: &Candidate,
    parent_tick: i64,
    parent_index: i64,
    nonce: &str,
    mode: SubmitterMode,
) -> Result<Option<Uuid>, sqlx::Error> {
    let row = sqlx::query(
        "INSERT INTO submissions
             (candidate_id, epoch, identity, parent_tick, parent_index, anchor_tick,
              nonce, claimed_score, mode, status, attempts)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'queued', 0)
         ON CONFLICT (candidate_id) DO NOTHING
         RETURNING id",
    )
    .bind(candidate.id)
    .bind(candidate.epoch)
    .bind(&candidate.identity)
    .bind(parent_tick)
    .bind(parent_index)
    .bind(candidate.anchor_tick)
    .bind(nonce)
    .bind(candidate.score)
    .bind(mode.as_str())
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| row.get("id")))
}

#[derive(Debug, Clone, Default)]
pub struct AppliedVerdict {
    pub dedup_id: Option<String>,
    pub status: String,
    pub verdict: Option<String>,
    pub verdict_code: Option<i64>,
    pub received_tick: Option<i64>,
    pub hosted: Option<bool>,
    pub onchain: Option<Value>,
    pub last_error: Option<String>,
}

/// Publish the verifier-retained ANN as an extendable parent immediately.
///
/// The indexer may lag by a poll; without this row the scheduler cannot extend
/// an accepted child until the provider tree catches up.
async fn persist_verified_ann(
    pool: &PgPool,
    submission_id: Uuid,
    onchain: &Value,
) -> Result<(), sqlx::Error> {
    let tick = onchain.get("tick").and_then(Value::as_i64);
    let index = onchain.get("index").and_then(Value::as_i64);
    let (Some(tick), Some(index)) = (tick, index) else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO parent_anns (
            epoch, tick, index, status, ann_bytes, ann_hex, ann_sha256,
            raw_sha256, raw_bytes, raw
         )
         SELECT s.epoch, $2, $3, 'ok',
                length(decode(c.verifier #>> '{recomputed,child_ann_hex}', 'hex')),
                c.verifier #>> '{recomputed,child_ann_hex}',
                encode(sha256(decode(c.verifier #>> '{recomputed,child_ann_hex}', 'hex')), 'hex'),
                encode(sha256('{}'::bytea), 'hex'),
                '{}'::bytea, '{}'::jsonb
           FROM submissions s
           JOIN candidates c ON c.id = s.candidate_id
          WHERE s.id = $1
            AND c.verifier #>> '{recomputed,child_ann_hex}' IS NOT NULL
         ON CONFLICT (epoch, tick, index) DO UPDATE
            SET status = EXCLUDED.status,
                ann_bytes = EXCLUDED.ann_bytes,
                ann_hex = EXCLUDED.ann_hex,
                ann_sha256 = EXCLUDED.ann_sha256,
                raw_sha256 = EXCLUDED.raw_sha256,
                fetched_at = now()",
    )
    .bind(submission_id)
    .bind(tick)
    .bind(index)
    .execute(pool)
    .await?;
    Ok(())
}

/// Updates a submission after a POST attempt (increments `attempts`).
pub async fn record_submit_result(
    pool: &PgPool,
    id: Uuid,
    applied: &AppliedVerdict,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE submissions
            SET dedup_id = COALESCE($2, dedup_id),
                status = $3,
                verdict = COALESCE($4, verdict),
                verdict_code = COALESCE($5, verdict_code),
                received_tick = COALESCE($6, received_tick),
                hosted = COALESCE($7, hosted),
                onchain = COALESCE($8, onchain),
                last_error = $9,
                attempts = attempts + 1,
                submitted_at = COALESCE(submitted_at, now()),
                updated_at = now()
          WHERE id = $1",
    )
    .bind(id)
    .bind(&applied.dedup_id)
    .bind(&applied.status)
    .bind(&applied.verdict)
    .bind(applied.verdict_code)
    .bind(applied.received_tick)
    .bind(applied.hosted)
    .bind(&applied.onchain)
    .bind(&applied.last_error)
    .execute(pool)
    .await?;
    if let Some(onchain) = applied.onchain.as_ref() {
        persist_verified_ann(pool, id, onchain).await?;
    }
    Ok(())
}

/// Updates a submission from a receipt poll (does not increment `attempts`).
pub async fn record_poll_result(
    pool: &PgPool,
    id: Uuid,
    applied: &AppliedVerdict,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE submissions
            SET dedup_id = COALESCE($2, dedup_id),
                status = $3,
                verdict = COALESCE($4, verdict),
                verdict_code = COALESCE($5, verdict_code),
                received_tick = COALESCE($6, received_tick),
                hosted = COALESCE($7, hosted),
                onchain = COALESCE($8, onchain),
                last_error = $9,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(id)
    .bind(&applied.dedup_id)
    .bind(&applied.status)
    .bind(&applied.verdict)
    .bind(applied.verdict_code)
    .bind(applied.received_tick)
    .bind(applied.hosted)
    .bind(&applied.onchain)
    .bind(&applied.last_error)
    .execute(pool)
    .await?;
    if let Some(onchain) = applied.onchain.as_ref() {
        persist_verified_ann(pool, id, onchain).await?;
    }
    Ok(())
}

pub async fn record_submit_error(
    pool: &PgPool,
    id: Uuid,
    status: &str,
    error: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE submissions
            SET status = $2, last_error = $3, attempts = attempts + 1, updated_at = now()
          WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Pollable {
    pub id: Uuid,
    pub dedup_id: String,
}

pub async fn select_pollable(pool: &PgPool, limit: i64) -> Result<Vec<Pollable>, sqlx::Error> {
    // Terminal rows (`accepted`/`rejected`/`expired`/`retracted`) are done:
    // polling them again only burns the fixed receipt budget. A receipt is
    // only worth polling while its anchor is still inside the indexed
    // freshness window, which also bounds rows the provider never finalizes.
    let rows = sqlx::query(
        "SELECT s.id, s.dedup_id
           FROM submissions s
           JOIN epoch_contexts ctx ON ctx.epoch = s.epoch
          WHERE s.dedup_id IS NOT NULL
            AND s.status IN ('queued', 'submitted', 'pending', 'retryable')
            AND s.anchor_tick > 0
            AND s.anchor_tick <= ctx.tick
            AND ctx.tick - s.anchor_tick <= ctx.freshness_window
          ORDER BY s.updated_at, s.id
          LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(Pollable {
                id: row.try_get("id")?,
                dedup_id: row.try_get("dedup_id")?,
            })
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct Retryable {
    pub id: Uuid,
    pub epoch: i64,
    pub identity: String,
    pub parent_tick: i64,
    pub parent_index: i64,
    pub anchor_tick: i64,
    pub nonce: String,
    pub claimed_score: i64,
}

/// Retractions (`publish_failed`) and expiries may be re-POSTed with the
/// identical body while the anchor is still inside the indexed freshness
/// window, up to the attempt cap. `parent_gone`/`publish_rejected` are never
/// selected because they are stored as terminal `rejected`.
pub async fn select_retryable(
    pool: &PgPool,
    identities: Option<&[String]>,
    max_attempts: i64,
    limit: i64,
) -> Result<Vec<Retryable>, sqlx::Error> {
    let filter = identities.map(<[String]>::to_vec);
    let rows = sqlx::query(
        "SELECT picked.id, picked.epoch, picked.identity, picked.parent_tick,
                picked.parent_index, picked.anchor_tick, picked.nonce, picked.claimed_score
           FROM (
                SELECT DISTINCT ON (s.identity)
                       s.id, s.epoch, s.identity, s.parent_tick, s.parent_index,
                       s.anchor_tick, s.nonce, s.claimed_score, s.updated_at
                  FROM submissions s
                  JOIN epoch_contexts ctx ON ctx.epoch = s.epoch
                 WHERE s.status IN ('queued', 'retryable', 'retracted', 'expired')
                   AND s.attempts < $1
                   AND s.anchor_tick > 0
                   AND s.anchor_tick <= ctx.tick
                   AND ctx.tick - s.anchor_tick <= ctx.freshness_window
                   AND ($2::text[] IS NULL OR s.identity = ANY($2))
                   -- One solution per identity per tick: an open receipt for
                   -- another candidate of the same identity wins.
                   AND NOT EXISTS (
                        SELECT 1 FROM submissions o
                         WHERE o.identity = s.identity
                           AND o.id <> s.id
                           AND o.status IN ('submitted', 'pending'))
                 ORDER BY s.identity, s.updated_at, s.id
           ) picked
          ORDER BY picked.updated_at, picked.id
          LIMIT $3",
    )
    .bind(max_attempts)
    .bind(filter.as_deref())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(Retryable {
                id: row.try_get("id")?,
                epoch: row.try_get("epoch")?,
                identity: row.try_get("identity")?,
                parent_tick: row.try_get("parent_tick")?,
                parent_index: row.try_get("parent_index")?,
                anchor_tick: row.try_get("anchor_tick")?,
                nonce: row.try_get("nonce")?,
                claimed_score: row.try_get("claimed_score")?,
            })
        })
        .collect()
}

pub async fn record_poll_error(pool: &PgPool, id: Uuid, error: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE submissions
            SET last_error = $2, updated_at = now()
          WHERE id = $1",
    )
    .bind(id)
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}
