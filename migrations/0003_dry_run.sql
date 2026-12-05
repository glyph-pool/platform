-- Phase 1A dry-run scheduler/gateway state. No provider write state, no
-- tokens. Safe to re-run.

CREATE TABLE IF NOT EXISTS dry_run_workers (
    worker_id text PRIMARY KEY,
    name text NOT NULL,
    version text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- A lease issued by the scheduler and persisted by the gateway. `task` is the
-- exact payload handed to the miner (mining_seed, public_key, nonce, anchor,
-- targets, thresholds); `task_hash` is its canonical hash (see README).
CREATE TABLE IF NOT EXISTS dry_run_leases (
    lease_id text PRIMARY KEY,
    worker_id text NOT NULL,
    identity text NOT NULL,
    epoch bigint NOT NULL,
    anchor_tick bigint NOT NULL,
    nonce_start bigint NOT NULL,
    nonce_count bigint NOT NULL CHECK (nonce_count > 0),
    task_hash text NOT NULL,
    expires_at_tick bigint NOT NULL,
    task jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (worker_id, lease_id)
);
CREATE INDEX IF NOT EXISTS dry_run_leases_worker_idx ON dry_run_leases (worker_id);
CREATE INDEX IF NOT EXISTS dry_run_leases_epoch_idx ON dry_run_leases (epoch);

-- One row per candidate evidence submission. `verdict`/`reason` are the
-- verifier's answer; `(lease_id, nonce)` is unique so a replay is a duplicate.
CREATE TABLE IF NOT EXISTS dry_run_candidates (
    candidate_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    lease_id text NOT NULL REFERENCES dry_run_leases (lease_id) ON DELETE CASCADE,
    worker_id text NOT NULL,
    nonce bigint NOT NULL,
    nonce_hex text,
    score bigint NOT NULL,
    ann_hash text,
    verdict text NOT NULL,
    reason text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (lease_id, nonce)
);
CREATE INDEX IF NOT EXISTS dry_run_candidates_lease_idx ON dry_run_candidates (lease_id);
CREATE INDEX IF NOT EXISTS dry_run_candidates_verdict_idx ON dry_run_candidates (verdict);
