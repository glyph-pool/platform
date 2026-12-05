# Payout service

Payout control plane: who is owed what, two-person approval, deterministic
unsigned instructions and reconciliation. It cannot sign, hold a key, broadcast
or write provider state. The only write surface is the local Postgres tables.

## Receipt and funding gate

`plan`, `approve`, `instruction` and `batch` all fail closed unless:

- the epoch cycle is `closed`;
- every revenue observation for the epoch is `final` or `attested` with
  `donation_applied` (no provisional receipt);
- at least one final observation exists;
- `funded = max(0, received - (provider_fee + pool_fee))` covers both the closed
  cycle's `distributable_qu` and the ledger `L:MINER:UNPAID:*` liability.

Codes: `epoch_not_closed`, `revenue_not_received`, `revenue_not_final`,
`insufficient_received_revenue`. No intent is written on a shortfall.

## Intent flow

```
planned -> approved -> instruction_ready -> paid
planned|approved|instruction_ready -> cancelled
```

Two distinct pool-account ids must approve. A known account alias collapses to
the stable id. The instruction freezes the recipient, amount, tick hint, nonce
and reference; re-reading returns the same bytes and SHA-256. There is no
signature field.

## Batching and nonce efficiency

`POST /v1/payout/batch` groups `approved`, `instruction_ready` and `paid`
intents into chunks of at most 25 recipients:

```json
{ "epoch": 242, "dry_run": false, "fee_qu": 0 }
```

Each batch has a deterministic nonce derived from `(epoch, batch_index)` and a
reference `glyph-pool:payout-batch:<epoch>:<index>`. The response reports
`committed_intents`, `batches`, `nonces_saved` and `nonce_efficiency_ppm`
(`batches / intents`). Batching 180 intents uses 8 source-wallet nonces instead
of 180.

Stored batch bytes are frozen. If a re-plan would change a stored batch's
SHA-256, the call returns `batch_plan_changed`; if an intent is already in a
different batch, `intent_already_batched`. The service does not re-sign or
rebroadcast. The signer must re-sign after any tick change.

`fee_qu` is per batch and defaults to `PAYOUT_BATCH_FEE_QU` (or zero). It is
reported separately from miner amounts; set it to the live contract fee before
handing the instruction to the custodian.

## Reconciliation

`POST /v1/payout/reconcile` stores an immutable hashed report. Status
precedence:

1. `shortfall` - a closed epoch's funding or commitment cannot be covered;
2. `duplicate_suspected` - reused tx hash, instruction nonce or batch nonce,
   shared recipient/amount, batch/commitment mismatch, or a paid intent without
   a receipt hash;
3. `variance` - intents do not equal the ledger liability;
4. `unmatched_receipts` - revenue differs from the close or a non-closed epoch
   has revenue;
5. `zero_variance`.

Per epoch the report includes `received_qu`, `operations_cost_qu`,
`distributable_qu`, `funded_qu`, `shortfall_qu`, `unfunded_commitment_qu`,
`funding_ok`, `batch_count`, `nonces_saved` and `nonce_efficiency_ppm`.
Reconciliation never edits an intent, a batch or an on-chain fact.

## Operator knobs

| Variable | Meaning |
|---|---|
| `PAYOUT_TOKEN` | Internal bearer token for every write and for status |
| `PAYOUT_BATCH_FEE_QU` | Default per-batch contract fee in whole QU |
| `x-approver-id` / `x-approver-account` | Approval identity; must resolve to two distinct pool accounts |
| `x-operator-id` | Audit actor for cancel/reconcile |

## Invariants

1. One intent per `(epoch, worker_id)`; one batch item per intent.
2. A recipient is never accepted from a request; only `payout_recipients`.
3. Instructions and batches contain no key, seed, signature or provider write.
4. `paid` intents cannot be cancelled; `instruction_ready` cannot be re-approved.
5. A batch instruction is deterministic for the same epoch, index, tick and
   fee; a changed payload fails closed.
6. Source-wallet nonces are unique per instruction and per `(epoch,
   batch_index)`; reuse is reported as a duplicate suspicion.

## Tests

`cargo test -p glyph-pool-payout` runs the pure instruction/approval/batch
tests. With `TEST_DATABASE_URL` (or `DATABASE_URL`) it also runs the
disposable-schema flow, shortfall, batching and 180-identity statement
reconciliation tests. Nothing in the suite signs or broadcasts.
