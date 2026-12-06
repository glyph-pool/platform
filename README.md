# Glyph Pool Platform

Rust workspace for the Glyph Pool control plane: a gateway plus the service
skeletons that will grow into scheduling, verification, indexing, submission,
accounting, payouts and governance.

The gateway keeps its in-memory worker/lease demo for local use, but now also
forwards lease pulls to the scheduler when one is configured: the scheduler
selects a fresh indexed epoch plus a live hosted identity, anchor, task and
virtual root, and returns a task-bearing lease the real bpp9000 miner can run.
The indexer is real: it polls a read-only upstream provider, persists the epoch
context, hosted assignments, tenant float and anchors/task data in Postgres,
and the gateway reports `mode: "live"` from that snapshot when it is fresh. The verifier has a real bpp9000 scorer core (`crates/scorer`) and replays pinned golden fixtures. When `DATABASE_URL` is set it also replays a live root-child candidate from the canonical `leases` table plus indexed epoch/task/anchor/root state; missing or inconsistent state returns `not_configured`. Submission remains a placeholder; payouts have a control plane that plans, approves and freezes unsigned instructions but never signs, stores a key or broadcasts.

## Layout

```
crates/common       HTTP runtime: tracing, graceful shutdown, /healthz, /readyz, /metrics
crates/provider     typed read-only provider client (no submit/claim/release)
crates/protocol     serde types for the gateway contract (unit tested)
crates/scorer       native bpp9000 scorer core + safe Rust wrapper + vector CLI
services/gateway    worker registration, leases, candidate intake, pool summary
services/scheduler  POST /v1/leases:grant (internal), GET /v1/scheduler/status,
                    GET /v1/scheduler/predictions (prediction desk)
services/verifier   POST /v1/verify              -> fixture replay + DB-bound live root-child replay
services/indexer    live provider indexer: GET /v1/indexer/status
services/submitter  GET  /v1/submitter/status
services/accounting GET  /v1/accounting/summary, POST /v1/accounting/close (internal)
services/payout     GET  /v1/payout/status, POST /v1/payout/plan, POST /v1/payout/reconcile,
                    POST /v1/payout/{id}/approve, POST /v1/payout/{id}/cancel,
                    GET  /v1/payout/{id}/instruction (all but status are internal)
services/governance GET  /v1/governance/status
openapi/            gateway contract
migrations/         Postgres schema for the production path
```

Each service has its own binary (`gateway`, `scheduler`, ...). Accounting close
is internal: set `ACCOUNTING_TOKEN` and send it as a bearer token (or
`x-accounting-token`); `POOL_FEE_PERCENT` is the fallback pool fee when the
epoch row has no `pool_fee_percent`. Accounting reads `POOL_FEE_PERCENT` and
`OMEGA_MAX`; it never signs or broadcasts a payout.

Payout is a separate internal control plane: set `PAYOUT_TOKEN` and send it as a
bearer token (or `x-payout-token`). `POST /v1/payout/plan` reads the closed
epoch's `L:MINER:UNPAID:*` ledger liabilities, maps each worker through the
trusted `payout_recipients` table and writes one `planned` intent per worker.
Recipients are never accepted from the request; an unmapped or inactive worker
is reported as an exclusion. A second distinct `pool_accounts` approver (header
`x-approver-id`, resolved to a `pool_accounts` id by id, username or email
when known, otherwise recorded verbatim) moves an intent to `approved`.
`GET /v1/payout/{id}/instruction` then freezes a deterministic unsigned JSON
instruction with its tick hint, nonce, reference and SHA-256 for an
HSM/custodian. The service holds no key, produces no signature and has no
provider write or broadcast path. Reconciliation stores a hashed report and
never rewrites on-chain truth. Seed the mapping directly, for example:

```sql
INSERT INTO payout_recipients (worker_id, recipient, tenant)
SELECT id, 'RECIPIENT_ADDRESS', 'tenant-a'
FROM workers WHERE worker_id = 'w_000001'
ON CONFLICT (worker_id) DO UPDATE
SET recipient = EXCLUDED.recipient, tenant = EXCLUDED.tenant, active = true;
```

## Standard endpoints and environment

All services expose:

| Endpoint   | Response |
|------------|----------|
| `GET /healthz` | `200 {"status":"ok","service":"...","version":"0.1.0"}` |
| `GET /readyz`  | `200 {"status":"ready",...}` once listening, `503` while starting. The indexer starts unready and flips only after a complete provider snapshot |
| `GET /metrics` | Prometheus text format |

Environment:

- `PORT` — listen port, default `8080`
- `RUST_LOG` — tracing filter, default `info`
- `SERVICE_NAME` — overrides the service label (defaults per binary)
- `DATABASE_URL` — Postgres URL. The indexer requires it; the gateway uses it
  for the live pool summary and stays on the demo path when it is absent or
  unreachable.
- `PROVIDER_BASE_URL` — upstream provider base URL, required by the indexer.
- `PROVIDER_TOKEN` — bearer token, required for authenticated provider reads.
  It is held in a redacted wrapper: never logged, serialized or stored in
  Postgres.
- `PROVIDER_TIMEOUT_SECS` — per-request timeout, default `10`.
- `PROVIDER_CONNECT_TIMEOUT_SECS` — connect timeout, default `5`.
- `PROVIDER_MAX_RETRIES` — retries for idempotent GETs, default `2`.
- `INDEXER_INTERVAL_SECS` — poll period, default `30`.
- `INDEXER_STALENESS_SECS` — age after which the indexer's status is `stale`
  and `/readyz` goes back to `503`, default `180` (or three poll intervals,
  whichever is larger).
- `INDEXER_ROOT_SAMPLE` — scheduler-eligible identities whose root ANN is
  fetched per poll, default `0` (all). The scheduler leases join
  `provider_roots` with `should_mine_for=true`, so all is the production
  default; set it only when you deliberately bound coverage.
- `INDEXER_BALANCE_SAMPLE` — assignments whose balance is read per poll,
  default `0` (all). `INDEXER_BALANCE_BATCH` (default `20`) and
  `INDEXER_BALANCE_PAUSE_MS` (default `50`) pace the reads so a full inventory
  does not burst the provider.
- `INDEXER_TREE_SAMPLE` — scheduler-eligible identities whose recent tree page
  is ingested per poll, default `20`; `INDEXER_TREE_PAGES` (default `1`) bounds
  pages per identity and `INDEXER_PARENT_ANN_SAMPLE` (default `20`) bounds
  parent ANN reads per poll. `0` sample means all and `0` pages means `1`.
- `INDEXER_RECEIPT_SAMPLE` — recent `submissions.dedup_id` rows whose provider
  receipt is refreshed per poll, default `20`; `0` disables receipt refresh.
- `GATEWAY_STALENESS_SECS` — age after which the gateway summary falls back to
  `demo`, default `180`.
- `SCHEDULER_URL` — internal scheduler base URL. When set together with
  `SCHEDULER_TOKEN`, `POST /v1/leases:pull` delegates to the scheduler.
- `SCHEDULER_TOKEN` — bearer token the gateway presents to the scheduler. It is
  never exposed to clients.
- `VERIFIER_URL` — verifier base URL used for scheduler-issued candidates.
- `SCHEDULER_STALENESS_SECS` — age after which the scheduler refuses to grant
  from the indexed epoch, default `180`.
- `SCHEDULER_SEAT_MODE` — deterministic seat policy: `bootstrap` gives work to
  unqualified/near-cutoff identities, `incumbent` protects qualified and funded
  seats, `balanced` alternates both orders. Default `incumbent`.
- `SCHEDULER_EXPLORE_PERCENT` — share of leases routed to the frontier parent
  branch, `0`-`100`, default `0`. Explore leases select a non-best parent from
  the trusted top-N list.
- `SCHEDULER_FRONTIER_TOP_N` — number of trustworthy parents retained for the
  explore branch, default `4` (clamped to `1..=16`).
- `PAYOUT_TOKEN` — internal bearer for payout plan/approve/cancel/instruction
  and reconcile. The payout service is DB-only: no seed, key or provider
  write path.

## Run locally

```sh
cargo run --bin gateway
# in another shell
curl -s localhost:8080/healthz
```

Demo flow:

```sh
curl -s -X POST localhost:8080/v1/workers/register \
  -H 'content-type: application/json' \
  -d '{"name":"rig-1","version":"0.1.0"}'
# {"worker_id":"w_000001","token":"wk_..."}

curl -s -X POST localhost:8080/v1/leases:pull \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"worker_id":"w_000001","max_leases":1}'
# {"lease":{"lease_id":"l_000001","identity":"ID-0001",...,"expires_at_tick":120}}

curl -s -X POST localhost:8080/v1/candidates \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"lease_id":"l_000001","worker_id":"w_000001","nonce":1000007,"score":456,"payload_hash":"<64 hex chars>"}'
# {"candidate_id":"c_000001","status":"accepted","reason":null}

curl -s localhost:8080/v1/pool/summary
curl -s localhost:8080/v1/governance/proposals
```

Candidate validation checks that the lease exists, belongs to the authenticated
worker, has not expired, the nonce falls inside the lease range, the score is
positive and the payload hash is hex. Rejections still return HTTP 200 with
`"status":"rejected"` and a machine-readable `reason`; authentication and
ownership mismatches return `401`/`403`.

The lease response is `{"lease":{...}}`; `204` is reserved for no work, which
the scaffold never emits.

## Provider indexer

The indexer polls context, pool assignments and tenant every
`INDEXER_INTERVAL_SECS`, then (when the context is complete) an anchor and its
task data. It performs only the documented read endpoints; the client has no
submit, claim or release method, and the only POST it can issue is the
documented read-only batch solution lookup. Conditional context reads send the
last ETag and accept `304`. Raw JSON is preserved in `jsonb` columns and task
data also records a SHA-256 of the raw payload. Every feed keeps the exact
response bytes (`raw_bytes`) and their SHA-256 next to the parsed `jsonb`; a
`304` leaves the stored bytes untouched while still counting as a successful
poll and refreshing `last_success_at`. Status carries the latest
`anchor_tick` and `seats_known` (`qualifiedIndexed` makes the qualified count
trustworthy) alongside the epoch context; `last_error` is a stable sanitized
code, never provider prose.

The indexer also fetches the prediction identity projection (so
`pool_assignments.next_epoch_position` is populated when the provider reports
it) and a bounded sample of root ANNs into `provider_roots` (decoded
`ann_sha256`, exact `raw_bytes`, and `raw_sha256`). Gate A inventory adds
per-assignment balances (`identity_balances`), the computor feed
(`computors`), bounded tree pages and parent ANNs (`tree_nodes`, `parent_anns`,
`tree_sync`) and provider receipts for recent submission dedup ids
(`solution_receipts`). Optional feeds never gate readiness; their last stable
error codes and counts are served by `GET /v1/indexer/inventory`.

The schema also reserves trusted read-only tables for server-side verifier
binding: `tree_nodes` (identity, self tick/index, parent ref, anchor, depth,
score, shift, nonce), `parent_anns` and `solution_receipts`, all keyed by epoch
and holding the raw provider payload plus its SHA-256. The client already
exposes the tree and parent ANN read methods; a dedicated tree-storage loop is
still to be added. **Verifier dependency:** the verifier must load epoch
context, task snapshot, anchor, nonce rules, population threshold and its
parent/tree record from these indexed tables by epoch/candidate/lease/parent
reference and check hashes before replaying; it must never trust a candidate
body for those values.

`GET /v1/indexer/status` (indexer service) returns epoch, tick, initial tick,
thresholds, freshness window, assignment/live/should-mine/qualified counts,
tenant float, `last_success_at`, `stale`, `ready`, a sanitized `last_error` and
`source`. Readiness is false until epoch, tick, initial tick, thresholds and
digests are non-zero/complete and the assignment feed for that epoch has been
persisted. `401` triggers a slow backoff instead of polling spam.

`/metrics` exports `glyph_pool_indexer_*` counters (polls, fetches, 304s, 401s,
DB errors) and gauges (epoch, tick, assignment counts, tenant float, stale,
ready).

The gateway does **not** proxy the indexer status endpoint; it lives on the
indexer service at the same path.

## Live pool summary

`GET /v1/pool/summary` has three modes:

- `live` — the latest indexed epoch was persisted within
  `GATEWAY_STALENESS_SECS`.
- `stale` — the index exists but is older than that window. The last-good
  epoch, tick, seats and timestamps are served with `stale: true`,
  `last_success_at` and `age_secs`; it never regresses to epoch 228.
- `demo` — no indexed snapshot has ever been persisted, or the database is
  unreachable. Only this mode serves the in-memory demo snapshot.

`seats.active` is the indexed `qualified=true` count and is **null/unknown**
unless `qualifiedIndexed=true` and the context and assignment epochs agree
(`seats.known`). A real zero is reported as `0`; an unindexed seat list is not.
`seats.target` stays `225` and fees stay `1.2`/`6.0`.

`workers_online`, `leases_active` and `candidates_verified` come from the
canonical Postgres control plane when a database is configured
(`counters_source: "database"`): active workers, unexpired leases for the
summary epoch, and accepted candidates for that epoch. Without a database the
gateway reports its in-memory demo counters (`counters_source:
"in_memory_demo"`). Counters are never mixed across modes, and a configured
but unreachable database reports zero canonical counters rather than demo
activity.

## Phase 1A scheduler-backed leases

Set `SCHEDULER_URL`, `SCHEDULER_TOKEN` and `VERIFIER_URL` and the gateway stops
issuing demo leases: `POST /v1/leases:pull` calls `POST /v1/leases:grant` on the
scheduler with `{worker_id}` and the scheduler bearer token, persists the
returned lease in the canonical `leases` table, and returns the stored task.
Worker registrations are persisted in `workers` with only a SHA-256 token hash;
the plaintext `wk_...` token is returned once. Worker requests authenticate by
hashing the bearer token and checking `workers.status = 'active'`. With a
database but no scheduler configured the endpoint returns
`503 leases_not_configured`; the in-memory demo lease path is available only
without a database, and is opt-in via `ALLOW_DEMO_LEASES=1` for a gateway that
has none.

The scheduler builds a lease only from indexed state; it never invents data:

| Field | Source |
|-------|--------|
| `mining_seed` | `epoch_contexts.spectrum_digest` |
| `public_key` | base64-decoded `pool_assignments.public_key` (32 bytes) |
| `anchor` | `anchors.digest` for the task's anchor tick |
| `targets` | `task_data.targets` one 0/1 character per target, mapped to bytes, hex |
| `advance_threshold` / `population_threshold` / `solution_threshold` | `epoch_contexts.advance_threshold` / `population_threshold` / `threshold` |
| `shift_limit` | `task_data.shift_limit` |

`targets` must contain at least `8760 + shift_limit` characters (8828 for the
live `shift_limit` of 68), each mapped to one 0/1 target byte. `task_hash` is the lowercase hex SHA-256 of those decoded
target bytes. The nonce is canonical and deterministic:
`byte0 = 1`, `byte1 = L | (2 << 4)` with `L` from the epoch nonce rules,
`byte2 = 0` (K, root-child), and `bytes3..31 = SHA-256(worker_id|lease_id|counter|epoch)[..29]`.
`nonce_count` comes from the configured lease budget: `LEASE_NONCE_COUNT` for
a root lease, `LEASE_PARENT_NONCE_COUNT` for a parent lease, and
`LEASE_CPU_NONCE_COUNT` (capped at 32) for a CPU-only worker. A worker
registered before capability reporting existed keeps the GPU budgets.

Missing or stale indexed data is a typed scheduler error: `503 no_fresh_epoch`,
`503 nonce_rules_unavailable`, `404 no_eligible_identity`, `404 no_task_data`,
`404 invalid_targets`, `404 invalid_anchor`. There is no provider write.

Seat lanes are ranked from `pool_assignments` plus a fresh
`prediction_identities` row (`qualified`, `next_epoch_position`, `observed_tick`)
and the indexed balance. A prediction outside the context freshness window is
ignored and the assignment snapshot is used instead. `bootstrap` prefers
unqualified lanes near the observed cutoff, `incumbent` prefers qualified and
funded lanes, and `balanced` alternates the two orders. The selected seat reason
and the parent reason (`best`, `explore_top_n`, `bootstrap_root`, `rescue`) are
returned with the lease and recorded in `GET /v1/scheduler/status`.

Parents come from verified `tree_nodes`/`parent_anns` rows only, excluding the
child cap and parents with an active child lease. Normal leases take the best
parent; the `SCHEDULER_EXPLORE_PERCENT` share rotates deterministically through
the top `SCHEDULER_FRONTIER_TOP_N` parents instead. A parent that fails ANN
validation is skipped with reason `rescue`; no usable parent falls back to a
virtual-root (`bootstrap_root`) lease. `GET /v1/scheduler/predictions` is a
read-only prediction desk: effective qualification/position, best shift/error,
last accepted anchor tick/index, and a `prediction_required`/`deadline_tick`
signal. Answer history is not fetched or indexed, so the desk reports it as
unavailable rather than synthesizing rows.

Candidates for scheduler leases carry `nonce_hex` (the lease nonce) and
`child_ann_hash` (first 32 bits of `K12(ANN)` little-endian, 8 hex chars). The
gateway reloads the lease from `leases` by lease id and the authenticated
worker key, checks lease expiry (against the indexed epoch tick) and the nonce
range (top 24 bytes match the lease base nonce, the base tail is zero, and the
nonce tail equals the submitted offset), inserts the candidate in `candidates`
(`status = 'pending'`, `(lease_id, nonce)` unique, so a replay is rejected as
`duplicate_candidate`), and posts `{lease_id, nonce_hex, claimed_score,
claimed_ann_hash}` to `${VERIFIER_URL}/v1/verify`. The candidate becomes
`accepted` only when the verifier returns both `accepted` and `admissible`;
otherwise it is `rejected` with `not_admissible` or the verifier reason, and
the full verifier response is stored in `candidates.verifier`. A missing
verifier (`503 verifier_not_configured`) or an unavailable/5xx verifier (`503
verifier_unavailable`) is never treated as accepted. Demo leases keep the old
in-memory validation and never call the verifier.

## Demo-only behaviour

- State lives in a `RwLock`; it resets on restart and is not shared between
  replicas.
- Worker tokens are generated with UUID v4 and stored **in plaintext** in
  memory so the demo works without persistence. Production must store only a
  hash, as `migrations/0001_init.sql` assumes.
- Epoch, tick, identity, task hash, lease expiry and fees are fixed scaffold
  values. `seats.active` is `0` in demo mode and comes from the index in live
  mode.
- CORS is fully permissive for the web app.
- The verifier reads indexed state and never writes or submits upstream. Candidate
  submission, claims and releases remain disabled.

## Store schema

`migrations/0001_init.sql` defines workers, leases, candidates, epochs, shares,
ledger entries, payouts, proposals and votes. `migrations/0004_control_plane.sql`
adds the canonical control-plane columns used by the worker path (lease task
payloads and worker keys, candidate nonce/ANN/admissibility/verifier evidence,
submissions, accounts and accounting tables). `migrations/0005_accounting.sql`
adds post-donation `revenue_observations`, frozen per-candidate evidence on
`share_weights`, and the fee/reserve counts stored by a close.
`migrations/0008_payout.sql` adds the trusted `payout_recipients` mapping,
`payout_approvals`, hashed `payout_reconciliation_reports` and the intent
instruction/cancellation columns. Intents are unique per `(epoch, worker)` so a
recompute or a changed mapping cannot produce a duplicate payout.
`migrations/0003_dry_run.sql`
retains the Phase 1A `dry_run_*` tables as historical evidence only; the live
gateway path does not read or write them. `migrations/0002_live_index.sql` adds the read-only index: `identities`, `epoch_contexts`, `pool_snapshots`,
`pool_assignments`, `tenants`, `anchors`, `task_data`, `provider_roots`,
`prediction_identities`, `tree_nodes`, `parent_anns`, `solution_receipts` and
the single-row `indexer_state` cursor/status. All feeds store exact raw bytes
and a SHA-256; `last_error` is a stable code. Apply with:

```sh
DATABASE_URL=postgres://... ./migrate.sh
```

`migrate.sh` records applied files in `schema_migrations` and applies each file
in a transaction. The indexer and the gateway's live summary use these tables;
the worker demo path still does not.

## Docker

```sh
docker build -t glyph-pool/platform .
docker run --rm -p 8080:8080 glyph-pool/platform
```

The image builds all binaries with `cargo build --release --locked`, runs as
the non-root `glyph` user, and places all eight binaries in `/app/` (default
command `/app/gateway`). It includes `ca-certificates`, `postgresql-client`,
`/app/migrations` and `/app/migrate.sh`.

## Checks

```sh
make fmt
make clippy   # cargo clippy --workspace --all-targets -- -D warnings
make test     # cargo test --workspace
make check
```

CI starts Postgres, applies migrations, then runs formatting, clippy and the
full test suite (DB-backed indexer writes, scheduler selection/nonce/targets,
and gateway live/demo/scheduler/verifier paths included). Locally, set `DATABASE_URL` (or `TEST_DATABASE_URL`) to a disposable
database to run the DB tests; they skip cleanly when neither is set.

CI runs formatting, clippy and tests on every push and pull request. On `main`
it also builds and pushes `ghcr.io/glyph-pool/platform:latest` and
`:${sha}`, then deploys over SSH by running
`./scripts/deploy.sh platform ${sha}` in `/opt/glyph-pool/app` after logging in
to GHCR with the workflow token via stdin.

## Production gaps

- Token rotation/revocation, rate limiting and audit.
- Real epoch/tick/seat accounting and on-chain identity validation.
- bpp9000 replay verification and candidate scoring.
- Transparent, idempotent submission pipeline.
- HSM/custodian execution of the unsigned payout instruction, on-chain receipt
  matching and duplicate-send detection beyond the local reconciliation report.
- Metrics/alerting beyond process counters, distributed tracing, retries and
  rolling-deploy health gates.
