-- Hot-query indexes. Every index here was added after measuring the exact
-- service statement on production-shaped data (ten epochs, 3,361 indexed
-- identities of which 180 are pool-owned, 500k leases, 250k candidates,
-- 217k tree nodes). `docs/query-indexes.md` records the EXPLAIN plans and the
-- before/after execution times.
--
-- Safe to re-run: names are fixed and creation is IF NOT EXISTS. The migration
-- runner wraps this file in one transaction, so plain CREATE INDEX (not
-- CONCURRENTLY) is used; apply during a quiet window on a large production
-- table if the build lock matters.

-- Scheduler parent selection (`load_parent_node`, `load_identity` parent
-- availability). The attempt counter is status-free and the anti-join includes
-- `settled`, so neither existing partial unique index can serve it; the
-- planner fell back to one sequential/bitmap scan of every epoch lease per
-- candidate parent.
CREATE INDEX IF NOT EXISTS leases_epoch_parent_idx
    ON leases (epoch, parent_tick, parent_index);

-- Submitter candidate claim (`select_candidates`) and the coordinator lease
-- counters. Both restrict an epoch to unexpired leases; without this index the
-- planner reads every lease of the epoch and discards its expired history.
CREATE INDEX IF NOT EXISTS leases_epoch_expiry_idx
    ON leases (epoch, expires_at_tick);

-- Gateway pull (`load_open_worker_lease`). A worker accumulates thousands of
-- closed leases; this keeps the per-pull lookup on the one-in-flight rows.
CREATE INDEX IF NOT EXISTS leases_open_worker_idx
    ON leases (worker_id, expires_at_tick DESC)
 WHERE status IN ('issued', 'active', 'submitted');

-- Scheduler seat selection (`load_identity` root score). The scored index is
-- covered so the MIN(score) FILTER over the virtual root and depths 0-1 is an
-- index-only scan instead of one heap pass per identity.
CREATE INDEX IF NOT EXISTS tree_nodes_epoch_identity_score_idx
    ON tree_nodes (epoch, identity, score) INCLUDE (depth, self_tick, self_index)
 WHERE score IS NOT NULL;

-- Scheduler seat selection (`load_identity` best_nonce). The query orders by
-- shift DESC, score ASC, self_tick DESC and takes one row per lane; this index
-- serves the ORDER BY directly instead of sorting each identity's tree page.
CREATE INDEX IF NOT EXISTS tree_nodes_best_nonce_idx
    ON tree_nodes (epoch, identity, shift DESC, score ASC, self_tick DESC)
 WHERE nonce IS NOT NULL;

-- Submitter receipt poll (`select_pollable`). The pollable set is a small,
-- growing slice of submissions; it previously seq-scanned and sorted the whole
-- table on every poll.
CREATE INDEX IF NOT EXISTS submissions_pollable_idx
    ON submissions (updated_at)
 WHERE dedup_id IS NOT NULL
   AND status IN ('queued', 'submitted', 'pending', 'retryable', 'retracted', 'expired');
