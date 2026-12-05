-- Scheduler ant-colony state. These tables are a materialized view of observed
-- candidate outcomes: the scheduler refreshes them from `leases`/`candidates`
-- on a bounded cadence, so no gateway or verifier write path changes.

-- One pheromone trace per verified parent node. Deposit comes only from
-- accepted children that improved on the parent score; the refresh applies an
-- exponential half-life from the candidate `updated_at` timestamp.
CREATE TABLE IF NOT EXISTS scheduler_pheromone (
    epoch bigint NOT NULL,
    identity text NOT NULL,
    parent_tick bigint NOT NULL,
    parent_index bigint NOT NULL,
    pheromone double precision NOT NULL,
    visits bigint NOT NULL DEFAULT 0,
    accepted_children bigint NOT NULL DEFAULT 0,
    best_improvement bigint NOT NULL DEFAULT 0,
    updated_tick bigint NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, identity, parent_tick, parent_index)
);

-- Minimal bandit statistics for L/K and anchor arms, keyed by the observable
-- arm value (nonce L/K bytes or the lease anchor tick).
CREATE TABLE IF NOT EXISTS scheduler_arm_stats (
    epoch bigint NOT NULL,
    arm_kind text NOT NULL,
    arm text NOT NULL,
    pulls bigint NOT NULL DEFAULT 0,
    accepted bigint NOT NULL DEFAULT 0,
    reward_sum double precision NOT NULL DEFAULT 0,
    updated_tick bigint NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (epoch, arm_kind, arm)
);

-- The scheduler refreshes arm statistics with `leases.epoch = $1`.
CREATE INDEX IF NOT EXISTS leases_epoch_idx ON leases (epoch);

-- Root frontier used by operators and by root-screening queries. `root_score`
-- is the virtual-root node score (self_tick 0, self_index u32::MAX);
-- `root_child_score` covers direct children of that virtual root.
CREATE OR REPLACE VIEW scheduler_root_frontier AS
SELECT n.epoch,
       n.identity,
       MIN(n.score) FILTER (
           WHERE n.self_tick = 0 AND n.self_index = 4294967295
       ) AS root_score,
       MIN(n.score) FILTER (
           WHERE n.depth IS NOT NULL AND n.depth <= 1
       ) AS root_child_score,
       MIN(n.score) AS best_score,
       MAX(n.anchor_tick) AS latest_anchor_tick
  FROM tree_nodes n
 WHERE n.score IS NOT NULL
 GROUP BY n.epoch, n.identity;
