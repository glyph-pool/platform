-- Frozen settlement reports and their payout leaves. Safe to re-run.
--
-- A report is the canonical JSON an external signer verifies. The canonical
-- bytes, their SHA-256 and the payout Merkle root are written once at close and
-- never recomputed. A later re-close may only fill a missing signature; the
-- report body itself is immutable.
CREATE TABLE IF NOT EXISTS settlement_reports (
    epoch bigint PRIMARY KEY,
    snapshot_sha256 text NOT NULL,
    canonical_bytes text NOT NULL,
    report_sha256 text NOT NULL,
    payout_root text NOT NULL,
    payout_count bigint NOT NULL CHECK (payout_count >= 0),
    closed_at timestamptz NOT NULL,
    signature text,
    signer_key_id text,
    signature_status text NOT NULL DEFAULT 'disabled'
        CHECK (signature_status IN ('disabled', 'signed')),
    signed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS settlement_reports_status_idx
    ON settlement_reports (signature_status);

-- One row per payable recipient, ordered by its frozen leaf index. This is the
-- same allocation set the payout root commits to; payout intents are derived
-- later and may not be used to rebuild the root.
CREATE TABLE IF NOT EXISTS settlement_report_allocations (
    epoch bigint NOT NULL REFERENCES settlement_reports (epoch) ON DELETE RESTRICT,
    leaf_index bigint NOT NULL CHECK (leaf_index >= 0),
    worker_id text NOT NULL CHECK (btrim(worker_id) <> ''),
    amount_qu numeric(38, 0) NOT NULL CHECK (amount_qu > 0),
    leaf_hash text NOT NULL,
    PRIMARY KEY (epoch, leaf_index),
    UNIQUE (epoch, worker_id)
);

-- The report body is immutable. Only the signature fields may change, which
-- lets a closed epoch be signed later (or re-signed by the same deterministic
-- key after a signer outage).
CREATE OR REPLACE FUNCTION settlement_reports_freeze() RETURNS trigger AS $$
BEGIN
    IF NEW.epoch <> OLD.epoch
       OR NEW.snapshot_sha256 <> OLD.snapshot_sha256
       OR NEW.canonical_bytes <> OLD.canonical_bytes
       OR NEW.report_sha256 <> OLD.report_sha256
       OR NEW.payout_root <> OLD.payout_root
       OR NEW.payout_count <> OLD.payout_count
       OR NEW.closed_at <> OLD.closed_at
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'settlement report is immutable';
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS settlement_reports_freeze ON settlement_reports;
CREATE TRIGGER settlement_reports_freeze
    BEFORE UPDATE ON settlement_reports
    FOR EACH ROW EXECUTE FUNCTION settlement_reports_freeze();
