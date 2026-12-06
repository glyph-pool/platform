-- Durable three-queue pipeline: verify, submit, receipt.
--
-- This migration is additive and safe to run beside the synchronous gateway and
-- submitter path. It creates new tables only; no existing table is altered.
-- Re-running the file is a no-op.

-- One row per unit of queued work. `subject_id` is stable per queue, so a
-- producer can enqueue the same candidate/submission as often as it likes.
CREATE TABLE IF NOT EXISTS queue_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    queue text NOT NULL CHECK (queue IN ('verify', 'submit', 'receipt')),
    subject_id text NOT NULL,
    identity text,
    -- Chain tick used for per-identity sequencing. Required for submit.
    tick bigint,
    epoch bigint,
    priority integer NOT NULL DEFAULT 0,
    state text NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'leased', 'done', 'dead', 'expired')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL DEFAULT 8
        CHECK (max_attempts BETWEEN 1 AND 128),
    available_at timestamptz NOT NULL DEFAULT now(),
    -- Work TTL. Pending work past this deadline terminalizes as `expired`
    -- instead of being claimed; null means no TTL.
    expires_at timestamptz,
    lease_owner text,
    lease_token uuid,
    lease_fence bigint NOT NULL DEFAULT 0,
    lease_expires_at timestamptz,
    leased_at timestamptz,
    last_error text,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    result jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz,
    UNIQUE (queue, subject_id),
    CHECK (queue <> 'submit' OR (identity IS NOT NULL AND tick IS NOT NULL)),
    CHECK (queue <> 'receipt' OR identity IS NOT NULL),
    -- A token exists exactly while the row is leased, and a lease always has
    -- an owner and a deadline.
    CHECK (state = 'leased' OR lease_token IS NULL),
    CHECK (state <> 'leased'
           OR (lease_token IS NOT NULL AND lease_owner IS NOT NULL
               AND lease_expires_at IS NOT NULL))
);

-- Claim scan: state/availability first, then priority and arrival order.
CREATE INDEX IF NOT EXISTS queue_jobs_claim_idx
    ON queue_jobs (queue, state, available_at, priority DESC, created_at);
-- Submit sequencing: one job per identity/tick and a cheap head lookup.
CREATE UNIQUE INDEX IF NOT EXISTS queue_jobs_submit_identity_tick_uidx
    ON queue_jobs (identity, tick) WHERE queue = 'submit';
CREATE INDEX IF NOT EXISTS queue_jobs_submit_order_idx
    ON queue_jobs (identity, tick, created_at) WHERE queue = 'submit';
-- Lease reaper and TTL reaper.
CREATE INDEX IF NOT EXISTS queue_jobs_lease_expiry_idx
    ON queue_jobs (lease_expires_at) WHERE state = 'leased';
CREATE INDEX IF NOT EXISTS queue_jobs_expiry_idx
    ON queue_jobs (expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS queue_jobs_queue_state_idx
    ON queue_jobs (queue, state);

-- Durable ownership audit: one row per claim fence. A stale holder cannot close
-- a later holder's row because (job_id, fence) is fixed at claim time.
CREATE TABLE IF NOT EXISTS queue_claims (
    id bigserial PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES queue_jobs (id) ON DELETE CASCADE,
    queue text NOT NULL CHECK (queue IN ('verify', 'submit', 'receipt')),
    fence bigint NOT NULL,
    owner text NOT NULL,
    claimed_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    finished_at timestamptz,
    outcome text CHECK (outcome IN ('acked', 'failed', 'expired')),
    error text,
    UNIQUE (job_id, fence)
);
CREATE INDEX IF NOT EXISTS queue_claims_open_idx
    ON queue_claims (job_id) WHERE finished_at IS NULL;
CREATE INDEX IF NOT EXISTS queue_claims_metrics_idx
    ON queue_claims (queue, outcome, claimed_at);

-- No-double-submit gate for submit jobs: the worker must begin a delivery
-- before the provider POST and resolve it afterwards. A crashed attempt leaves
-- `in_flight`, which the lease reaper rewrites to `unknown`; a later claim must
-- reconcile it instead of POSTing again.
CREATE TABLE IF NOT EXISTS queue_deliveries (
    job_id uuid PRIMARY KEY REFERENCES queue_jobs (id) ON DELETE CASCADE,
    idempotency_key text NOT NULL UNIQUE,
    fence bigint NOT NULL,
    state text NOT NULL DEFAULT 'in_flight'
        CHECK (state IN ('in_flight', 'unknown', 'posted', 'failed')),
    attempts integer NOT NULL DEFAULT 1 CHECK (attempts > 0),
    started_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    detail jsonb
);
CREATE INDEX IF NOT EXISTS queue_deliveries_state_idx
    ON queue_deliveries (state);
