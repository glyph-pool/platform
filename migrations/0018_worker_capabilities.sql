-- Worker capability reported at registration. The scheduler reads it to size a
-- lease: a CPU-only worker gets a small nonce range, while GPU/both workers and
-- legacy rows (the `gpu` default) keep the configured GPU budgets.
--
-- Safe to re-run: every column is added with IF NOT EXISTS. Existing rows take
-- the defaults, so a client registered before this migration keeps the current
-- GPU-sized lease behaviour.
ALTER TABLE workers
    ADD COLUMN IF NOT EXISTS device_mode text NOT NULL DEFAULT 'gpu'
        CHECK (device_mode IN ('cpu', 'gpu', 'both')),
    ADD COLUMN IF NOT EXISTS cpu_threads integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS gpu_count integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS engine text,
    ADD COLUMN IF NOT EXISTS variant text;
