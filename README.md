# Glyph Pool Platform

Rust workspace for the Glyph Pool control plane: a gateway plus the service
skeletons that will grow into scheduling, verification, indexing, submission,
accounting, payouts and governance.

The gateway still implements the worker/lease demo against **in-memory state**,
but the indexer is real: it polls a read-only upstream provider, persists the
epoch context, hosted assignments, tenant float and anchors/task data in
Postgres, and the gateway reports `mode: "live"` from that snapshot when it is
fresh. The verifier has a real bpp9000 scorer core (`crates/scorer`) and replays pinned golden fixtures. When `DATABASE_URL` is set it also replays a live root-child candidate from `dry_run_leases` plus indexed epoch/task/anchor/root state; missing or inconsistent state returns `not_configured`. Submission and payouts remain placeholders.

## Layout

```
crates/common       HTTP runtime: tracing, graceful shutdown, /healthz, /readyz, /metrics
crates/provider     typed read-only provider client (no submit/claim/release)
crates/protocol     serde types for the gateway contract (unit tested)
crates/scorer       native bpp9000 scorer core + safe Rust wrapper + vector CLI
services/gateway    worker registration, leases, candidate intake, pool summary
services/scheduler  GET  /v1/scheduler/status
services/verifier   POST /v1/verify              -> bpp9000 fixture replay + DB-bound live root-child replay
services/indexer    live provider indexer: GET /v1/indexer/status
services/submitter  GET  /v1/submitter/status
services/accounting GET  /v1/accounting/summary
services/payout     GET  /v1/payout/status
services/governance GET  /v1/governance/status
openapi/            gateway contract
migrations/         Postgres schema for the production path
```

Each service has its own binary (`gateway`, `scheduler`, ...).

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
- `INDEXER_ROOT_SAMPLE` — identities whose root ANN is fetched per poll,
  default `10`; `0` means all. Full coverage is possible at the cost of one
  read per identity.
- `GATEWAY_STALENESS_SECS` — age after which the gateway summary falls back to
  `demo`, default `180`.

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
`ann_sha256`, exact `raw_bytes`, and `raw_sha256`).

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

`workers_online`, `leases_active` and `candidates_verified` are demo counters
backed by the gateway's `RwLock`. To avoid labelling demo activity as live,
live/stale summaries report `0` with `counters_source: "not_indexed"` until
worker/lease/candidate accounting is persisted and counted from Postgres;
demo summaries use `counters_source: "in_memory_demo"`. Counters are never
mixed across modes.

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
ledger entries, payouts, proposals and votes. `migrations/0002_live_index.sql`
adds the read-only index: `identities`, `epoch_contexts`, `pool_snapshots`,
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
full test suite (DB-backed indexer writes and gateway live/demo selection
included). Locally, set `DATABASE_URL` (or `TEST_DATABASE_URL`) to a disposable
database to run the DB tests; they skip cleanly when neither is set.

CI runs formatting, clippy and tests on every push and pull request. On `main`
it also builds and pushes `ghcr.io/glyph-pool/platform:latest` and
`:${sha}`, then deploys over SSH by running
`./scripts/deploy.sh platform ${sha}` in `/opt/glyph-pool/app` after logging in
to GHCR with the workflow token via stdin.

## Production gaps

- Durable storage for workers, leases and candidates so live mode can report
  them; the index tables are already persisted.
- DB-backed worker/lease/candidate accounting in the live summary.
- Hashed worker tokens, token rotation/revocation, rate limiting and audit.
- Real epoch/tick/seat accounting and on-chain identity validation.
- bpp9000 replay verification and candidate scoring.
- Transparent, idempotent submission and payout pipelines with reconciliation.
- Metrics/alerting beyond process counters, distributed tracing, retries and
  rolling-deploy health gates.
