# Hot-query indexes

`migrations/0017_hot_query_indexes.sql` adds six indexes for the statements the
scheduler, gateway, submitter and verifier run on every pull, grant, claim and
poll. Each one is here because a measured plan improved; the statements that
were already fast were left alone and are listed at the end.

## Method

- Disposable PostgreSQL 18.7 cluster under `/tmp`, no production connection.
- Schema from migrations `0001`-`0016`, then a deterministic generator with
  production-shaped volume for ten epochs (`233`-`242`):

  | table | rows |
  |---|---|
  | `workers` | 180 |
  | `pool_assignments` | 34,800 (3,480/epoch, 180 pool-owned) |
  | `provider_roots` | 1,800 |
  | `tree_nodes` | 217,800 (120 nodes + virtual root per owned identity/epoch) |
  | `parent_anns` | 216,000 |
  | `leases` | 500,000 (50,000/epoch; 150 in-flight for the live epoch) |
  | `candidates` | 250,000 |
  | `submissions` | 24,998 |

  Identity strings, seat counts and lease status mixes follow the live epoch
  242 rank data (`3,361` ranked identities, `180` pool-owned).
- Each statement below is the service SQL with literal bind values, run as
  `EXPLAIN (ANALYZE, BUFFERS)` against two identically generated databases:
  one with migrations `0001`-`0016` and one with `0017` applied.
- The two databases were run interleaved, five pairs each, and the median is
  reported. The host was shared and loaded during the run, so absolute times
  move between runs; the interleaved pair is the comparison. PostgreSQL 18
  was the only server available locally; production runs the `postgres:16`
  image, and these index and plan shapes are version-independent.
- `0017` was applied in a single transaction on a fresh database after
  `0001`-`0016` (2.4 s at this volume), re-applied to confirm it is idempotent,
  and the full data load then ran with the indexes in place. No production
  database was contacted.

## Results

| statement | source | before | after | speedup |
|---|---|---:|---:|---:|
| lease expiry sweep | `scheduler/src/lib.rs:966` | 3.269 ms | 3.174 ms | 1.03x |
| reservation sweep | `scheduler/src/lib.rs:975` | 0.172 ms | 0.176 ms | 0.98x |
| free identity (seat lanes) | `scheduler/src/lib.rs:1406` | 40.036 ms | 13.860 ms | 2.89x |
| parent availability | `scheduler/src/lib.rs:1564` | 286.882 ms | 21.053 ms | 13.63x |
| parent selection | `scheduler/src/lib.rs:1663` | 1263.332 ms | 2.777 ms | 454.93x |
| focus ranking | `scheduler/src/lib.rs:1064` | 29.233 ms | 10.405 ms | 2.81x |
| candidate claim | `submitter/src/db.rs:150` | 40.427 ms | 0.839 ms | 48.18x |
| submission claim (`INSERT`) | `submitter/src/db.rs:230` | 0.146 ms | 0.130 ms | 1.12x |
| receipt poll | `submitter/src/db.rs:416` | 8.327 ms | 0.106 ms | 78.56x |
| retryable selection | `submitter/src/db.rs:462` | 0.147 ms | 0.163 ms | 0.90x |
| open worker lease | `gateway/src/lib.rs:1934` | 0.388 ms | 0.137 ms | 2.83x |
| coordinator inventory | `coordinator/src/inventory.rs:94` | 3.493 ms | 3.498 ms | 1.00x |
| scheduler arm stats refresh | `scheduler/src/lib.rs:2222` | 1848.828 ms | 1665.687 ms | 1.11x |
| scheduler pheromone refresh | `scheduler/src/lib.rs:2280` | 1005.065 ms | 1031.297 ms | 0.97x |
| verifier tree-node read | `verifier/src/live.rs:1372` | 0.114 ms | 0.105 ms | 1.09x |

Representative plan changes:

- Parent selection: the attempt counter was a `Bitmap Heap Scan on leases`
  over the whole epoch per candidate parent (`817,568` shared buffers,
  `42.5 ms` in each of 32 loops). It is now an `Index Only Scan using
  leases_epoch_parent_idx` at `0.001 ms` per loop. The parent anti-join and
  parent-availability probe likewise use one index lookup instead of a bitmap
  scan of every in-flight lease.
- Candidate claim: `Bitmap Heap Scan on leases l ... Rows Removed by Filter:
  49890` (all leases of the epoch, then filter by expiry) becomes
  `Bitmap Index Scan on leases_epoch_expiry_idx` with `110` rows for the same
  predicate.
- Receipt poll: `Seq Scan on submissions` over 21,426 rows plus a top-N sort
  becomes `Index Scan using submissions_pollable_idx` reading only the 32
  wanted rows, no sort.
- Seat lanes: the root-score aggregate was a heap pass over every tree node of
  every identity (`22,651` buffers) and each lane sorted its whole tree page.
  They are now `Index Only Scan using tree_nodes_epoch_identity_score_idx`
  (covered `depth`/`self_tick`/`self_index`) and
  `Index Scan using tree_nodes_best_nonce_idx ... rows=1`, respectively.
- Open worker lease: `BitmapAnd` of `leases_status_idx` (150 entries) and
  `leases_worker_idx` (2,780 entries of closed history) for one worker becomes
  `Index Scan using leases_open_worker_idx ... rows=1`.

## Indexes added

| index | size on 500k leases / 218k nodes |
|---|---:|
| `leases (epoch, parent_tick, parent_index)` | 19 MB |
| `leases (epoch, expires_at_tick)` | 5 MB |
| `leases (worker_id, expires_at_tick DESC) WHERE status IN ('issued','active','submitted')` | 16 kB |
| `tree_nodes (epoch, identity, score) INCLUDE (depth, self_tick, self_index) WHERE score IS NOT NULL` | 27 MB |
| `tree_nodes (epoch, identity, shift DESC, score ASC, self_tick DESC) WHERE nonce IS NOT NULL` | 26 MB |
| `submissions (updated_at) WHERE dedup_id IS NOT NULL AND status IN (...)` | 472 kB |

The migration runner applies each file in one transaction, so the migration
uses plain `CREATE INDEX`. On a production table large enough that the build
lock matters, run the same statements with `CONCURRENTLY` during a quiet
window instead of replaying this file.

## Deliberately unchanged

- Submission claim is a single `INSERT ... ON CONFLICT (candidate_id)` served
  by the existing unique index; `0.13 ms` does not justify another index.
- Retryable selection already uses `submissions_status_idx` and returns eight
  rows; the partial pollable index does not help it (`0.16 ms`).
- The lease expiry and reservation sweeps are already bounded by
  `leases_status_idx` (150 rows) and `lease_reservations_expiry`. No new index.
- Verifier tree reads are primary-key lookups (`0.1 ms`).
- `scheduler_root_frontier` is only exercised by tests; it was not indexed.

## Query changes that belong to the service owners

1. Scheduler and coordinator anti-joins spell the in-flight status set as
   `IN ('issued','active','submitted','settled')` (`scheduler/src/lib.rs:1462`,
   `:1584`, `:1692`; `coordinator/src/inventory.rs:164`). No service ever writes
   `settled`, and the extra value prevents PostgreSQL from using the existing
   partial indexes `leases_one_inflight_identity`,
   `leases_one_inflight_parent` and `lease_reservations_one_identity`, whose
   predicates cover only the other three statuses. Dropping `settled` from the
   four statements would let those partial indexes serve the identity probes.
   The parent probes no longer depend on it after `leases_epoch_parent_idx`.
2. `scheduler::refresh_search_stats` (`scheduler/src/lib.rs:2222` and `:2280`)
   joins every `candidates` row in the database, not just the requested epoch;
   it can only push `leases.epoch = $1` into the lease side, so the candidate
   table is fully hashed on every refresh. A covering
   `candidates (lease_id) INCLUDE (...)` index changed the plan to an index-only
   scan but still read all 250k rows and improved the refresh only 1.11x, so it
   was not added. To scale this with history, the scheduler needs an epoch on
   `candidates` (denormalized column or partition key) or must drive the join
   from the epoch's lease ids. This is outside an index-only change.
3. `submitter::select_candidates` needs no rewrite: with
   `leases_epoch_expiry_idx` it starts from the 110 unexpired leases and probes
   `candidates (lease_id, nonce)` per lease.
