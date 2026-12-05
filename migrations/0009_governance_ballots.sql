-- Advisory internal ballots. BetterAuth user ids are text, not the
-- pool_accounts uuid, so keep both: account_id is retained for future
-- account linking, voter_id is the authenticated BetterAuth user.
ALTER TABLE governance_ballots
    ALTER COLUMN account_id DROP NOT NULL;
ALTER TABLE governance_ballots
    ADD COLUMN IF NOT EXISTS voter_id text;
CREATE UNIQUE INDEX IF NOT EXISTS governance_ballots_voter_idx
    ON governance_ballots (proposal_id, voter_id)
    WHERE voter_id IS NOT NULL;
