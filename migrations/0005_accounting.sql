-- Accounting close input and policy columns. Safe to re-run.
--
-- `revenue_observations` records revenue *after* the Qubic donation table.
-- The settlement adapter writes one row per received identity credit; the
-- accounting close only consumes final/attested rows with donation_applied.
CREATE TABLE IF NOT EXISTS revenue_observations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epoch bigint NOT NULL,
    identity text NOT NULL,
    amount_qu numeric(38, 0) NOT NULL CHECK (amount_qu >= 0),
    source text NOT NULL,
    reference text,
    confidence text NOT NULL DEFAULT 'final'
        CHECK (confidence IN ('provisional', 'final', 'attested')),
    donation_applied boolean NOT NULL DEFAULT true,
    observed_at timestamptz NOT NULL DEFAULT now(),
    raw jsonb,
    UNIQUE (epoch, identity, source, reference)
);
CREATE INDEX IF NOT EXISTS revenue_observations_epoch_idx
    ON revenue_observations (epoch);

-- Frozen per-candidate evidence, so an audit can inspect the snapshot even
-- after canonical candidate rows change.
ALTER TABLE share_weights
    ADD COLUMN IF NOT EXISTS evidence jsonb;

-- Keep the exact policy used by a close so a recompute can prove it is the
-- same cycle instead of silently repricing a closed epoch.
ALTER TABLE epoch_cycles
    ADD COLUMN IF NOT EXISTS provider_fee_ppm bigint,
    ADD COLUMN IF NOT EXISTS pool_fee_ppm bigint,
    ADD COLUMN IF NOT EXISTS reserve_qu numeric(38, 0) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS eligible_count bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS excluded_count bigint NOT NULL DEFAULT 0;
