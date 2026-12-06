-- Shadow PPS diagnostics. Safe to re-run.
--
-- These columns record what a fixed PPS rate would have promised against the
-- actual PPLNS allocation. They are measurement only: no ledger posting, no
-- reserve draw, and no payout consumes them. `pps_shadow_rate_ppm` is null
-- while the shadow rate is zero, preserving PPLNS-only closes byte-for-byte.
ALTER TABLE epoch_cycles
    ADD COLUMN IF NOT EXISTS pps_shadow_rate_ppm bigint,
    ADD COLUMN IF NOT EXISTS pps_shadow_target_total_qu numeric(38, 0) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS pps_shadow_shortfall_total_qu numeric(38, 0) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS pps_shadow_epochs_observed bigint NOT NULL DEFAULT 0;
