-- Glyph Pool control-plane schema. Application identifiers only; no secrets here.

CREATE TABLE IF NOT EXISTS workers (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    worker_id text NOT NULL UNIQUE,
    name text NOT NULL,
    version text NOT NULL,
    token_hash text NOT NULL UNIQUE,
    status text NOT NULL DEFAULT 'active',
    registered_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS workers_status_idx ON workers (status);

CREATE TABLE IF NOT EXISTS epochs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epoch bigint NOT NULL UNIQUE,
    tick bigint NOT NULL,
    seats_target integer NOT NULL,
    seats_active integer NOT NULL DEFAULT 0,
    pool_fee_percent numeric(6, 3) NOT NULL,
    provider_fee_percent numeric(6, 3) NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    closed_at timestamptz
);

CREATE TABLE IF NOT EXISTS leases (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    lease_id text NOT NULL UNIQUE,
    worker_id uuid NOT NULL REFERENCES workers (id) ON DELETE CASCADE,
    identity text NOT NULL,
    epoch bigint NOT NULL,
    anchor_tick bigint NOT NULL,
    nonce_start bigint NOT NULL,
    nonce_count bigint NOT NULL CHECK (nonce_count > 0),
    task_hash text NOT NULL,
    status text NOT NULL DEFAULT 'issued',
    expires_at_tick bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS leases_worker_idx ON leases (worker_id);
CREATE INDEX IF NOT EXISTS leases_status_idx ON leases (status);
CREATE INDEX IF NOT EXISTS leases_expiry_idx ON leases (expires_at_tick);

CREATE TABLE IF NOT EXISTS candidates (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    candidate_id text NOT NULL UNIQUE,
    lease_id uuid NOT NULL REFERENCES leases (id) ON DELETE CASCADE,
    worker_id uuid NOT NULL REFERENCES workers (id) ON DELETE CASCADE,
    nonce bigint NOT NULL,
    score bigint NOT NULL CHECK (score > 0),
    payload_hash text NOT NULL,
    status text NOT NULL,
    reason text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (lease_id, nonce)
);
CREATE INDEX IF NOT EXISTS candidates_worker_idx ON candidates (worker_id);
CREATE INDEX IF NOT EXISTS candidates_status_idx ON candidates (status);

CREATE TABLE IF NOT EXISTS shares (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epoch bigint NOT NULL,
    worker_id uuid NOT NULL REFERENCES workers (id) ON DELETE CASCADE,
    lease_id uuid NOT NULL REFERENCES leases (id) ON DELETE CASCADE,
    nonce bigint NOT NULL,
    score bigint NOT NULL,
    accepted boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS shares_epoch_idx ON shares (epoch);
CREATE INDEX IF NOT EXISTS shares_worker_idx ON shares (worker_id);
CREATE INDEX IF NOT EXISTS shares_epoch_accepted_idx ON shares (epoch, accepted);

CREATE TABLE IF NOT EXISTS ledger_entries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    worker_id uuid NOT NULL REFERENCES workers (id) ON DELETE CASCADE,
    epoch bigint NOT NULL,
    kind text NOT NULL,
    amount numeric(38, 18) NOT NULL,
    reference text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ledger_entries_worker_idx ON ledger_entries (worker_id);
CREATE INDEX IF NOT EXISTS ledger_entries_epoch_idx ON ledger_entries (epoch);
CREATE INDEX IF NOT EXISTS ledger_entries_kind_idx ON ledger_entries (kind);

CREATE TABLE IF NOT EXISTS payouts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epoch bigint NOT NULL,
    recipient text NOT NULL,
    amount numeric(38, 18) NOT NULL,
    tx_hash text,
    status text NOT NULL DEFAULT 'pending',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS payouts_epoch_idx ON payouts (epoch);
CREATE INDEX IF NOT EXISTS payouts_status_idx ON payouts (status);

CREATE TABLE IF NOT EXISTS proposals (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    proposal_id text NOT NULL UNIQUE,
    title text NOT NULL,
    description text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'open',
    epoch bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    closes_at timestamptz
);
CREATE INDEX IF NOT EXISTS proposals_status_idx ON proposals (status);
CREATE INDEX IF NOT EXISTS proposals_epoch_idx ON proposals (epoch);

CREATE TABLE IF NOT EXISTS votes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    proposal_id uuid NOT NULL REFERENCES proposals (id) ON DELETE CASCADE,
    voter_id text NOT NULL,
    choice text NOT NULL,
    weight numeric(38, 18) NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (proposal_id, voter_id)
);
CREATE INDEX IF NOT EXISTS votes_proposal_idx ON votes (proposal_id);
