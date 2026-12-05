# Glyph Pool Platform

Rust workspace for the Glyph Pool control plane: a gateway plus the service
skeletons that will grow into scheduling, verification, indexing, submission,
accounting, payouts and governance.

This is a scaffold. The gateway implements the public contract against
**in-memory state**; most services expose health endpoints and a single
placeholder route. The verifier has a real bpp9000 scorer core
(`crates/scorer`) and replays pinned golden fixtures, but live verification
returns `not_configured` until indexer-bound epoch, task and parent state are
wired. Nothing here performs submission or payouts, and no database or
upstream network call is made.

## Layout

```
crates/common       HTTP runtime: tracing, graceful shutdown, /healthz, /readyz, /metrics
crates/protocol     serde types for the gateway contract (unit tested)
crates/scorer       native bpp9000 scorer core + safe Rust wrapper + vector CLI
services/gateway    worker registration, leases, candidate intake, pool summary
services/scheduler  GET  /v1/scheduler/status
services/verifier   POST /v1/verify              -> bpp9000 replay (golden fixtures; live not_configured)
services/indexer    GET  /v1/indexer/status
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
| `GET /readyz`  | `200 {"status":"ready",...}` once listening, `503` while starting |
| `GET /metrics` | Prometheus text format |

Environment:

- `PORT` — listen port, default `8080`
- `RUST_LOG` — tracing filter, default `info`
- `SERVICE_NAME` — overrides the service label (defaults per binary)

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

## Demo-only behaviour

- State lives in a `RwLock`; it resets on restart and is not shared between
  replicas.
- Worker tokens are generated with UUID v4 and stored **in plaintext** in
  memory so the demo works without persistence. Production must store only a
  hash, as `migrations/0001_init.sql` assumes.
- Epoch, tick, identity, task hash, lease expiry and fees are fixed scaffold
  values; `seats.active` is always `0`.
- CORS is fully permissive for the web app.
- No candidate is verified and nothing is submitted upstream. `POST /v1/verify`
  returns `501`; bpp9000 replay verification is the next implementation step.

## Store schema

`migrations/0001_init.sql` defines workers, leases, candidates, epochs, shares,
ledger entries, payouts, proposals and votes. Apply with:

```sh
DATABASE_URL=postgres://... ./migrate.sh
```

`migrate.sh` records applied files in `schema_migrations` and applies each file
in a transaction. The scaffold binaries do not connect to Postgres yet.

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

CI runs formatting, clippy and tests on every push and pull request. On `main`
it also builds and pushes `ghcr.io/glyph-pool/platform:latest` and
`:${sha}`, then deploys over SSH by running
`./scripts/deploy.sh platform ${sha}` in `/opt/glyph-pool/app` after logging in
to GHCR with the workflow token via stdin.

## Production gaps

- Durable storage and repository layer; migrations are not wired to the
  services.
- Hashed worker tokens, token rotation/revocation, rate limiting and audit.
- Real epoch/tick/seat accounting and on-chain identity validation.
- bpp9000 replay verification and candidate scoring.
- Transparent, idempotent submission and payout pipelines with reconciliation.
- Metrics/alerting beyond process counters, distributed tracing, retries and
  rolling-deploy health gates.
