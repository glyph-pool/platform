-- Virtual-root leases all carry parent_tick = 0 and parent_index = 4294967295.
-- They are independent work, not children of the same tree node, so they must
-- not share the one-child-per-parent uniqueness domain.

DROP INDEX IF EXISTS leases_one_inflight_parent;
CREATE UNIQUE INDEX leases_one_inflight_parent
    ON leases (epoch, parent_tick, parent_index)
 WHERE status IN ('issued', 'active', 'submitted')
   AND parent_tick IS NOT NULL
   AND parent_tick > 0
   AND parent_index IS NOT NULL
   AND parent_index <> 4294967295;

DROP INDEX IF EXISTS lease_reservations_one_parent;
CREATE UNIQUE INDEX lease_reservations_one_parent
    ON lease_reservations (epoch, parent_tick, parent_index)
 WHERE parent_tick IS NOT NULL
   AND parent_tick > 0
   AND parent_index IS NOT NULL
   AND parent_index <> 4294967295;
