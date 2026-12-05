-- Read-only governance ingestion (GQMPROP index 6, CCF index 8). Safe to re-run.
--
-- `proposals` already carries the public governance evidence columns (kind,
-- contract, proposal_type, raw_payload, payload_sha256, proposer). The on-chain
-- proposal index and tick are new: they form the stable identity together with
-- the contract and are needed by the public proposals endpoint.
ALTER TABLE proposals
    ADD COLUMN IF NOT EXISTS proposal_index bigint,
    ADD COLUMN IF NOT EXISTS proposal_tick bigint;

CREATE INDEX IF NOT EXISTS proposals_contract_idx ON proposals (contract);
CREATE INDEX IF NOT EXISTS proposals_contract_index_idx
    ON proposals (contract, proposal_index);

-- Last successful GetVotingResults reading per proposal. Append-only from the
-- ingester's point of view; the primary identity is the proposal, so a refresh
-- updates the same row.
CREATE TABLE IF NOT EXISTS governance_results (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    proposal_id text NOT NULL UNIQUE
        REFERENCES proposals (proposal_id) ON DELETE CASCADE,
    contract text NOT NULL,
    proposal_index bigint NOT NULL,
    proposal_tick bigint NOT NULL,
    option_count integer NOT NULL,
    total_votes_authorized bigint NOT NULL,
    total_votes_casted bigint NOT NULL,
    option_counts jsonb NOT NULL DEFAULT '[]'::jsonb,
    raw text NOT NULL,
    raw_sha256 text NOT NULL,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS governance_results_contract_idx
    ON governance_results (contract);
