-- Payout control plane. This schema only tracks intent, approval and
-- reconciliation evidence; it never stores a key, seed or signature.
--
-- `payout_intents` (created in 0004) is extended in place so existing rows
-- stay valid. The state machine is:
--   planned -> approved -> instruction_ready -> paid
--   planned|approved|instruction_ready -> cancelled
-- Transitions are enforced by the payout service; there is no trigger because
-- the service owns the audit trail and must write it in one transaction.

ALTER TABLE payout_intents
    ALTER COLUMN status SET DEFAULT 'planned';

ALTER TABLE payout_intents
    ADD COLUMN IF NOT EXISTS worker_code text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS tenant text,
    ADD COLUMN IF NOT EXISTS approved_at timestamptz,
    ADD COLUMN IF NOT EXISTS cancelled_reason text,
    ADD COLUMN IF NOT EXISTS cancelled_by text,
    ADD COLUMN IF NOT EXISTS cancelled_at timestamptz,
    ADD COLUMN IF NOT EXISTS instruction_tick bigint,
    ADD COLUMN IF NOT EXISTS instruction_sha256 text,
    ADD COLUMN IF NOT EXISTS instruction jsonb,
    ADD COLUMN IF NOT EXISTS instruction_ready_at timestamptz,
    ADD COLUMN IF NOT EXISTS paid_at timestamptz;

-- One intent per worker per epoch. This is stricter than the original
-- `(epoch, worker_id, recipient)` key: it also blocks a second intent when an
-- operator changes the recipient mapping after a plan has been written.
CREATE UNIQUE INDEX IF NOT EXISTS payout_intents_epoch_worker_unique
    ON payout_intents (epoch, worker_id)
    WHERE worker_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS payout_intents_status_idx
    ON payout_intents (status);
CREATE INDEX IF NOT EXISTS payout_intents_epoch_idx
    ON payout_intents (epoch);

-- Trusted worker -> recipient mapping. Operators seed this directly (or via a
-- future admin surface); the payout API never accepts a caller-supplied
-- recipient. `active = false` excludes the worker from new plans while
-- keeping the historical mapping for audits.
CREATE TABLE IF NOT EXISTS payout_recipients (
    worker_id uuid PRIMARY KEY REFERENCES workers (id) ON DELETE CASCADE,
    recipient text NOT NULL CHECK (btrim(recipient) <> ''),
    tenant text,
    network text NOT NULL DEFAULT 'qubic',
    active boolean NOT NULL DEFAULT true,
    note text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS payout_recipients_tenant_idx
    ON payout_recipients (tenant);

-- Two-person approval evidence. `approver` is the canonical pool account id
-- so the same person cannot approve twice by sending a different alias.
CREATE TABLE IF NOT EXISTS payout_approvals (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    intent_id uuid NOT NULL REFERENCES payout_intents (id) ON DELETE CASCADE,
    approver text NOT NULL,
    approver_account_id uuid REFERENCES pool_accounts (id) ON DELETE SET NULL,
    approver_label text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (intent_id, approver)
);
CREATE INDEX IF NOT EXISTS payout_approvals_intent_idx
    ON payout_approvals (intent_id);

-- Immutable reconciliation evidence. `report` is the exact JSON the service
-- hashed; `report_sha256` is the value a custodian/HSM can countersign later.
CREATE TABLE IF NOT EXISTS payout_reconciliation_reports (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epoch bigint,
    status text NOT NULL,
    report jsonb NOT NULL,
    report_sha256 text NOT NULL,
    created_by text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS payout_reconciliation_epoch_idx
    ON payout_reconciliation_reports (epoch, created_at DESC);
CREATE INDEX IF NOT EXISTS payout_reconciliation_created_idx
    ON payout_reconciliation_reports (created_at DESC);
