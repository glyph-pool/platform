-- Live provider index. Read-only mirror of what the upstream provider serves:
-- no tokens, no write state, no vendor-specific URLs. Safe to re-run.
--
-- Every feed keeps both the parsed `raw jsonb` and the exact `raw_bytes`
-- (plus a SHA-256) so the verifier and audits never depend on a re-encode.

CREATE TABLE IF NOT EXISTS identities (
    identity text PRIMARY KEY,
    public_key text,
    alias text,
    tenant text,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS identities_tenant_idx ON identities (tenant);

-- Latest epoch context snapshot (one row per epoch). Both the context
-- `epoch` and the provider's `networkEpoch` are kept when returned.
CREATE TABLE IF NOT EXISTS epoch_contexts (
    epoch bigint PRIMARY KEY,
    network_epoch bigint NOT NULL DEFAULT 0,
    tick bigint NOT NULL,
    initial_tick bigint,
    threshold bigint NOT NULL,
    advance_threshold bigint NOT NULL,
    population_threshold bigint NOT NULL,
    freshness_window bigint NOT NULL,
    spectrum_digest text NOT NULL,
    topology_hash text NOT NULL,
    data_hash text NOT NULL,
    nonce_rules jsonb NOT NULL,
    raw jsonb NOT NULL,
    raw_bytes bytea NOT NULL,
    raw_sha256 text NOT NULL,
    etag text,
    fetched_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS epoch_contexts_fetched_idx
    ON epoch_contexts (fetched_at DESC);

-- Body-level assignment snapshot (mining limit, qualification index state).
CREATE TABLE IF NOT EXISTS pool_snapshots (
    epoch bigint PRIMARY KEY,
    tenant text NOT NULL,
    mining_limit bigint NOT NULL,
    qualified_indexed boolean NOT NULL,
    wallets jsonb,
    raw jsonb NOT NULL,
    raw_bytes bytea NOT NULL,
    raw_sha256 text NOT NULL,
    etag text,
    fetched_at timestamptz NOT NULL DEFAULT now()
);

-- One row per hosted identity per epoch. Polling replaces the set for the
-- epoch, so re-running a poll is idempotent. `next_epoch_position` comes from
-- the prediction identity feed and stays null when the provider did not
-- report one.
CREATE TABLE IF NOT EXISTS pool_assignments (
    epoch bigint NOT NULL,
    identity text NOT NULL,
    provider_id text,
    public_key text,
    alias text,
    tenant text,
    live boolean NOT NULL DEFAULT false,
    should_mine_for boolean NOT NULL DEFAULT false,
    priority bigint NOT NULL DEFAULT 0,
    qualified boolean NOT NULL DEFAULT false,
    qualified_indexed boolean NOT NULL DEFAULT false,
    effective_bc_score bigint NOT NULL DEFAULT 0,
    next_epoch_position bigint,
    node text,
    raw jsonb NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, identity)
);
CREATE INDEX IF NOT EXISTS pool_assignments_live_idx
    ON pool_assignments (epoch, live);
CREATE INDEX IF NOT EXISTS pool_assignments_should_mine_idx
    ON pool_assignments (epoch, should_mine_for);
CREATE INDEX IF NOT EXISTS pool_assignments_qualified_idx
    ON pool_assignments (epoch, qualified);

-- Tenant float as reported by the provider.
CREATE TABLE IF NOT EXISTS tenants (
    tenant text PRIMARY KEY,
    float bigint NOT NULL,
    source text NOT NULL,
    raw jsonb NOT NULL,
    raw_bytes bytea NOT NULL,
    raw_sha256 text NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now()
);

-- Anchor digests selected for the walk.
CREATE TABLE IF NOT EXISTS anchors (
    epoch bigint NOT NULL,
    tick bigint NOT NULL,
    status text NOT NULL,
    digest text,
    raw jsonb NOT NULL,
    raw_bytes bytea NOT NULL,
    raw_sha256 text NOT NULL,
    etag text,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, tick)
);
CREATE INDEX IF NOT EXISTS anchors_fetched_idx ON anchors (fetched_at DESC);

-- Task data metadata per anchor tick. The exact series bytes are in
-- `raw_bytes`; `payload_hash` is their SHA-256.
CREATE TABLE IF NOT EXISTS task_data (
    epoch bigint NOT NULL,
    anchor_tick bigint NOT NULL,
    valid boolean NOT NULL,
    tick bigint,
    base_hour bigint,
    shift_limit bigint,
    targets text,
    data_hash text,
    payload_hash text NOT NULL,
    raw jsonb NOT NULL,
    raw_bytes bytea NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, anchor_tick)
);

-- Bit-exact virtual root ANN evidence per identity. `ann_sha256` hashes the
-- decoded ANN bytes; `raw_sha256` hashes the provider response as sent.
CREATE TABLE IF NOT EXISTS provider_roots (
    epoch bigint NOT NULL,
    identity text NOT NULL,
    status text NOT NULL,
    ann_bytes bigint,
    ann_sha256 text,
    ann_hex text,
    raw_sha256 text NOT NULL,
    raw_bytes bytea NOT NULL,
    raw jsonb NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, identity)
);

-- Prediction identity projection: the node's next-epoch seat position and
-- qualification state, used as the trusted seat signal.
CREATE TABLE IF NOT EXISTS prediction_identities (
    epoch bigint NOT NULL,
    identity text NOT NULL,
    qualified boolean NOT NULL,
    next_epoch_position bigint,
    observed_tick bigint,
    raw jsonb NOT NULL,
    raw_bytes bytea NOT NULL,
    raw_sha256 text NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, identity)
);

-- Trusted tree/parent records for server-side binding. The verifier reads
-- these by (epoch, identity, selfTick, selfIndex) instead of trusting a
-- candidate body. The indexer's read-only client already exposes the tree,
-- root ANN and parent ANN endpoints; a tree-storage loop can fill these
-- without changing the contract.
CREATE TABLE IF NOT EXISTS tree_nodes (
    epoch bigint NOT NULL,
    identity text NOT NULL,
    self_tick bigint NOT NULL,
    self_index bigint NOT NULL,
    parent_tick bigint,
    parent_index bigint,
    anchor_tick bigint,
    depth bigint,
    score bigint,
    shift bigint,
    child_count bigint,
    nonce text,
    raw jsonb NOT NULL,
    raw_bytes bytea NOT NULL,
    raw_sha256 text NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, identity, self_tick, self_index)
);
CREATE INDEX IF NOT EXISTS tree_nodes_parent_idx
    ON tree_nodes (epoch, identity, parent_tick, parent_index);
CREATE INDEX IF NOT EXISTS tree_nodes_nonce_idx
    ON tree_nodes (epoch, nonce);

CREATE TABLE IF NOT EXISTS parent_anns (
    epoch bigint NOT NULL,
    tick bigint NOT NULL,
    index bigint NOT NULL,
    status text NOT NULL,
    ann_bytes bigint,
    ann_sha256 text,
    ann_hex text,
    raw_sha256 text NOT NULL,
    raw_bytes bytea NOT NULL,
    raw jsonb NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, tick, index)
);

-- Provider solution receipts, indexed read-only for reconciliation. This is
-- not a submission queue; the indexer never posts a solution.
CREATE TABLE IF NOT EXISTS solution_receipts (
    dedup_id text PRIMARY KEY,
    epoch bigint NOT NULL,
    identity text NOT NULL,
    status text NOT NULL,
    nonce text,
    computed_score bigint,
    computed_shift bigint,
    reject_reason text,
    onchain jsonb,
    raw jsonb NOT NULL,
    raw_bytes bytea NOT NULL,
    raw_sha256 text NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS solution_receipts_epoch_idx
    ON solution_receipts (epoch, identity);

-- Single-row cursor/status for the indexer. `epoch`/`tick` are the last
-- successfully persisted snapshot; `context_etag` lets a restart resume
-- conditional context reads. `last_error` holds a stable code, never prose.
CREATE TABLE IF NOT EXISTS indexer_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    epoch bigint,
    tick bigint,
    last_success_at timestamptz,
    last_attempt_at timestamptz,
    last_error text,
    source text NOT NULL DEFAULT 'provider',
    context_etag text
);
INSERT INTO indexer_state (singleton) VALUES (true) ON CONFLICT DO NOTHING;
