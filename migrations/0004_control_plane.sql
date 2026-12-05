-- Canonical control-plane state for the live worker path. The dry-run tables
-- remain for historical evidence; new work is written here.

ALTER TABLE workers
    ADD COLUMN IF NOT EXISTS account_id uuid,
    ADD COLUMN IF NOT EXISTS last_remote_addr text;

ALTER TABLE leases
    ADD COLUMN IF NOT EXISTS task jsonb,
    ADD COLUMN IF NOT EXISTS worker_key text,
    ADD COLUMN IF NOT EXISTS class text NOT NULL DEFAULT 'start',
    ADD COLUMN IF NOT EXISTS parent_tick bigint,
    ADD COLUMN IF NOT EXISTS parent_index bigint,
    ADD COLUMN IF NOT EXISTS task_payload_hash text;
ALTER TABLE leases ALTER COLUMN status SET DEFAULT 'issued';

ALTER TABLE candidates
    ADD COLUMN IF NOT EXISTS nonce_hex text,
    ADD COLUMN IF NOT EXISTS child_ann_hash text,
    ADD COLUMN IF NOT EXISTS admissible boolean,
    ADD COLUMN IF NOT EXISTS verifier jsonb,
    ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE shares
    ADD COLUMN IF NOT EXISTS candidate_id uuid REFERENCES candidates (id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS identity text,
    ADD COLUMN IF NOT EXISTS weight numeric(38, 18) NOT NULL DEFAULT 0;

-- One durable submitter attempt per candidate. Re-POSTs use the same body.
CREATE TABLE IF NOT EXISTS submissions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    dedup_id text UNIQUE,
    candidate_id uuid NOT NULL REFERENCES candidates (id) ON DELETE CASCADE,
    epoch bigint NOT NULL,
    identity text NOT NULL,
    parent_tick bigint NOT NULL,
    parent_index bigint NOT NULL,
    anchor_tick bigint NOT NULL,
    nonce text NOT NULL,
    claimed_score bigint NOT NULL,
    mode text NOT NULL DEFAULT 'canary',
    status text NOT NULL DEFAULT 'queued',
    verdict text,
    verdict_code bigint,
    hosted boolean,
    received_tick bigint,
    onchain jsonb,
    attempts integer NOT NULL DEFAULT 1,
    last_error text,
    submitted_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (candidate_id)
);
CREATE INDEX IF NOT EXISTS submissions_status_idx ON submissions (status);
CREATE INDEX IF NOT EXISTS submissions_epoch_idx ON submissions (epoch);

-- Circuit breaker. A row is updated by the submitter; it never auto-closes
-- after a deposit-loss event without an operator action.
CREATE TABLE IF NOT EXISTS submitter_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    mode text NOT NULL DEFAULT 'disabled',
    open boolean NOT NULL DEFAULT false,
    reason text,
    opened_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO submitter_state (singleton) VALUES (true) ON CONFLICT DO NOTHING;

-- Account/session tables are intentionally owned by the BetterAuth service;
-- the pool only needs the stable account id for worker ownership.
CREATE TABLE IF NOT EXISTS pool_accounts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email text UNIQUE,
    username text UNIQUE,
    display_name text,
    role text NOT NULL DEFAULT 'miner',
    status text NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'workers_account_fk'
    ) THEN
        ALTER TABLE workers
            ADD CONSTRAINT workers_account_fk
            FOREIGN KEY (account_id) REFERENCES pool_accounts (id) ON DELETE SET NULL;
    END IF;
END $$;

-- Accounting facts are append-only. The snapshot hash closes the cycle.
CREATE TABLE IF NOT EXISTS epoch_cycles (
    epoch bigint PRIMARY KEY,
    revenue_epoch bigint,
    status text NOT NULL DEFAULT 'mining',
    snapshot_sha256 text,
    gross_qu numeric(38, 0) NOT NULL DEFAULT 0,
    provider_fee_qu numeric(38, 0) NOT NULL DEFAULT 0,
    pool_fee_qu numeric(38, 0) NOT NULL DEFAULT 0,
    distributable_qu numeric(38, 0) NOT NULL DEFAULT 0,
    closed_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS share_weights (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epoch bigint NOT NULL,
    identity text NOT NULL,
    worker_id uuid REFERENCES workers (id) ON DELETE SET NULL,
    candidate_id uuid REFERENCES candidates (id) ON DELETE SET NULL,
    weight numeric(38, 18) NOT NULL,
    eligible boolean NOT NULL DEFAULT false,
    reason text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (epoch, candidate_id)
);
CREATE INDEX IF NOT EXISTS share_weights_epoch_idx ON share_weights (epoch);

CREATE TABLE IF NOT EXISTS ledger_transactions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epoch bigint,
    kind text NOT NULL,
    reference text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ledger_postings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    transaction_id uuid NOT NULL REFERENCES ledger_transactions (id) ON DELETE CASCADE,
    account text NOT NULL,
    amount numeric(38, 18) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ledger_postings_account_idx ON ledger_postings (account);

CREATE TABLE IF NOT EXISTS payout_intents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epoch bigint NOT NULL,
    worker_id uuid REFERENCES workers (id) ON DELETE SET NULL,
    recipient text NOT NULL,
    amount_qu numeric(38, 0) NOT NULL CHECK (amount_qu >= 0),
    status text NOT NULL DEFAULT 'pending',
    approval_count integer NOT NULL DEFAULT 0,
    tx_hash text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (epoch, worker_id, recipient)
);

-- Indexer inventory. These are read-only provider facts.
CREATE TABLE IF NOT EXISTS identity_balances (
    epoch bigint NOT NULL,
    identity text NOT NULL,
    balance_qu numeric(38, 0),
    deposit_qu numeric(38, 0),
    source text NOT NULL,
    raw jsonb NOT NULL,
    raw_sha256 text NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, identity)
);

CREATE TABLE IF NOT EXISTS computors (
    epoch bigint NOT NULL,
    identity text NOT NULL,
    seat_index bigint,
    raw jsonb NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, identity)
);

CREATE TABLE IF NOT EXISTS tree_sync (
    epoch bigint NOT NULL,
    identity text NOT NULL,
    next_cursor bigint,
    last_success_at timestamptz,
    last_error text,
    PRIMARY KEY (epoch, identity)
);

-- Governance evidence and internal ballots (advisory at launch).
ALTER TABLE proposals
    ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'internal',
    ADD COLUMN IF NOT EXISTS contract text,
    ADD COLUMN IF NOT EXISTS proposal_type text,
    ADD COLUMN IF NOT EXISTS raw_payload text,
    ADD COLUMN IF NOT EXISTS payload_sha256 text,
    ADD COLUMN IF NOT EXISTS proposer text,
    ADD COLUMN IF NOT EXISTS opens_at timestamptz,
    ADD COLUMN IF NOT EXISTS quorum numeric(38, 18);

ALTER TABLE votes
    ADD COLUMN IF NOT EXISTS revoked boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS reason text;

CREATE TABLE IF NOT EXISTS governance_ballots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    proposal_id uuid NOT NULL REFERENCES proposals (id) ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES pool_accounts (id) ON DELETE CASCADE,
    choice text NOT NULL,
    weight numeric(38, 18) NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (proposal_id, account_id)
);
