-- Accounting efficiency and operations-cost columns. Safe to re-run.
--
-- `operations_fee_qu` is the provider pass-through fee plus the pool fee,
-- presented to operators as one operations cost. The remaining columns make
-- reward-per-attempt and cost-per-accepted auditable from the closed cycle
-- without recomputing the ledger.
ALTER TABLE epoch_cycles
    ADD COLUMN IF NOT EXISTS operations_fee_qu numeric(38, 0) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS operations_fee_ppm bigint,
    ADD COLUMN IF NOT EXISTS attempt_count bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS accepted_count bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS improved_count bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS reward_per_attempt_qu numeric(38, 0) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS reward_per_accepted_qu numeric(38, 0) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS cost_per_accepted_qu numeric(38, 0) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS accepted_per_attempt_ppm bigint NOT NULL DEFAULT 0;

-- Backfill the derived operations cost for cycles closed before this
-- migration. `provider_fee_qu` and `pool_fee_qu` are already frozen on the
-- row, so the backfill is deterministic.
UPDATE epoch_cycles
   SET operations_fee_qu = provider_fee_qu + pool_fee_qu
 WHERE operations_fee_qu = 0
   AND (provider_fee_qu + pool_fee_qu) > 0;

UPDATE epoch_cycles
   SET operations_fee_ppm = provider_fee_ppm + pool_fee_ppm
 WHERE operations_fee_ppm IS NULL
   AND provider_fee_ppm IS NOT NULL
   AND pool_fee_ppm IS NOT NULL;

-- Leases are attempts. An epoch close counts every lease, including attempts
-- that never produced an accepted candidate. The scheduler migration owns the
-- supporting `leases (epoch)` index.

-- Ledger invariants scan postings by transaction within an epoch.
CREATE INDEX IF NOT EXISTS ledger_postings_transaction_idx
    ON ledger_postings (transaction_id);
