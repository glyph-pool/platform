-- Payout batch evidence. A batch is an unsigned SendMany-style instruction
-- covering at most 25 recipients; this table stores the frozen bytes and hash
-- so a custodian can verify what it signed. No key, seed or signature is stored.
CREATE TABLE IF NOT EXISTS payout_batches (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    epoch bigint NOT NULL,
    batch_index integer NOT NULL,
    nonce text NOT NULL CHECK (btrim(nonce) <> ''),
    reference text NOT NULL CHECK (btrim(reference) <> ''),
    instruction_sha256 text NOT NULL,
    instruction jsonb NOT NULL,
    recipient_count integer NOT NULL CHECK (recipient_count BETWEEN 1 AND 25),
    total_qu numeric(38, 0) NOT NULL CHECK (total_qu >= 0),
    fee_qu numeric(38, 0) NOT NULL DEFAULT 0 CHECK (fee_qu >= 0),
    status text NOT NULL DEFAULT 'planned',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (epoch, batch_index),
    UNIQUE (reference)
);
CREATE INDEX IF NOT EXISTS payout_batches_epoch_idx
    ON payout_batches (epoch, batch_index);

-- One intent may appear in one batch. This makes a second batch covering the
-- same liability a hard error instead of a duplicate send.
CREATE TABLE IF NOT EXISTS payout_batch_items (
    batch_id uuid NOT NULL REFERENCES payout_batches (id) ON DELETE CASCADE,
    intent_id uuid NOT NULL REFERENCES payout_intents (id) ON DELETE CASCADE,
    recipient text NOT NULL,
    amount_qu numeric(38, 0) NOT NULL CHECK (amount_qu > 0),
    PRIMARY KEY (batch_id, intent_id),
    UNIQUE (intent_id)
);
CREATE INDEX IF NOT EXISTS payout_batch_items_batch_idx
    ON payout_batch_items (batch_id);

-- Reconciliation reads receipts and finality per epoch.
CREATE INDEX IF NOT EXISTS revenue_observations_epoch_confidence_idx
    ON revenue_observations (epoch, confidence, donation_applied);

-- Reconciliation groups intents by epoch and state.
CREATE INDEX IF NOT EXISTS payout_intents_epoch_status_idx
    ON payout_intents (epoch, status);
