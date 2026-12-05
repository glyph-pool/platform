-- One in-flight lease per identity and per parent tree node.
--
-- Grants are selected and reserved by the scheduler before the gateway persists
-- the lease. The reservation closes the TOCTOU window between the scheduler's
-- "no active lease" read and the gateway INSERT. A reservation expires with the
-- same tick TTL; the gateway deletes it after a successful lease INSERT.

-- Collapse historical duplicate issued leases, keeping the newest row.
WITH ranked AS (
    SELECT id,
           row_number() OVER (
               PARTITION BY epoch, identity
               ORDER BY created_at DESC, lease_id DESC
           ) AS rn
      FROM leases
     WHERE status IN ('issued', 'active', 'submitted')
)
UPDATE leases
   SET status = 'expired'
 WHERE id IN (SELECT id FROM ranked WHERE rn > 1);

-- A parent may have only one unexpired child lease.
WITH ranked AS (
    SELECT id,
           row_number() OVER (
               PARTITION BY epoch, parent_tick, parent_index
               ORDER BY created_at DESC, lease_id DESC
           ) AS rn
      FROM leases
     WHERE status IN ('issued', 'active', 'submitted')
       AND parent_tick IS NOT NULL
       AND parent_index IS NOT NULL
)
UPDATE leases
   SET status = 'expired'
 WHERE id IN (SELECT id FROM ranked WHERE rn > 1);

CREATE UNIQUE INDEX IF NOT EXISTS leases_one_inflight_identity
    ON leases (epoch, identity)
 WHERE status IN ('issued', 'active', 'submitted');

CREATE UNIQUE INDEX IF NOT EXISTS leases_one_inflight_parent
    ON leases (epoch, parent_tick, parent_index)
 WHERE status IN ('issued', 'active', 'submitted')
   AND parent_tick IS NOT NULL
   AND parent_index IS NOT NULL;

CREATE TABLE IF NOT EXISTS lease_reservations (
    lease_id text PRIMARY KEY,
    worker_id text NOT NULL,
    epoch bigint NOT NULL,
    identity text NOT NULL,
    parent_tick bigint,
    parent_index bigint,
    expires_at_tick bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS lease_reservations_one_identity
    ON lease_reservations (epoch, identity);

CREATE UNIQUE INDEX IF NOT EXISTS lease_reservations_one_parent
    ON lease_reservations (epoch, parent_tick, parent_index)
 WHERE parent_tick IS NOT NULL
   AND parent_index IS NOT NULL;

CREATE INDEX IF NOT EXISTS lease_reservations_expiry
    ON lease_reservations (expires_at_tick);
