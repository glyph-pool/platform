# Accounting service

Evidence-frozen PPLNS close and append-only double-entry ledger. This service
never pays or signs; it records a liability to each worker for a closed epoch.

## What counts

A candidate contributes only when every one of these holds:

- `candidates.status = 'accepted'` and `candidates.admissible = true`;
- the lease is not `expired`, `rejected` or `retracted`;
- `submissions.status = 'scored'`, `submissions.epoch` matches the mining epoch,
  and `submissions.onchain` is not null;
- the revenue observation is `final` or `attested` and `donation_applied`.

A lease that never produces such a candidate is an attempt and earns zero
weight. The close still counts it for the efficiency metrics.

## Reward and operations cost

For gross received revenue `G` after the Qubic donation table:

```
provider_fee = floor(G * 0.06)
pool_fee     = floor(G * p)                  # epochs.pool_fee_percent or POOL_FEE_PERCENT
operations   = provider_fee + pool_fee
distributable = G - operations
```

Operator statements must show `operations` as one cost line, with the provider
and pool amounts itemised. The provider fee is a pass-through, not pool revenue.

## Weight

```
d_hat  = min(depth, 64) / 64
omega  = min(OMEGA_MAX,
             (1 + PPLNS_ALPHA*d_hat) *
             (1 + PPLNS_BETA*lineage) *
             (1 + PPLNS_GAMMA*best))
```

`lineage` and `best` come from the trusted indexed `tree_nodes`, never from a
worker body. `best` is true when no earlier indexed node for the identity
strictly beats the candidate's `(shift, score)` at acceptance (higher shift
wins; equal shift uses a lower score). `lineage` is the parent chain from the
identity's final best node to the root. Prediction (`PPLNS_DELTA`) and
qualification (`PPLNS_ETA`) factors are reserved and remain zero until the
control plane archives per-hour answer vectors; the frozen evidence still
records the flags.

## Operator knobs

| Variable | Default | Meaning |
|---|---:|---|
| `POOL_FEE_PERCENT` | from `epochs.pool_fee_percent` | Fallback pool fee; `1.2` = 1.2% |
| `OMEGA_MAX` | `4` | Per-contribution weight cap |
| `PPLNS_ALPHA` | `1` | Depth coefficient |
| `PPLNS_BETA` | `2` | Final-best-lineage coefficient |
| `PPLNS_GAMMA` | `2` | Final-best coefficient |
| `PPLNS_DELTA` | `0` | Reserved prediction coefficient |
| `PPLNS_ETA` | `0` | Reserved qualification coefficient |

Coefficients are non-negative decimals. Malformed or negative values fall back
to the documented default. Changing a coefficient changes the snapshot hash, so
re-closing a closed epoch fails closed instead of repricing it.

## Metrics

`GET /v1/accounting/summary` and every close report expose:

- `attempts`: leases for the epoch, including failed attempts;
- `accepted`: eligible contributions used in the allocation;
- `improved`: contributions that were the final best or on its lineage;
- `operations_fee_qu` / `operations_fee_ppm`: provider + pool;
- `reward_per_attempt_qu`: `distributable / attempts`;
- `reward_per_accepted_qu`: `distributable / accepted`;
- `cost_per_accepted_qu`: `operations / accepted`;
- `accepted_per_attempt_ppm`: accepted per attempt, in parts per million.

All divisions floor to whole QU; dust stays in the reserve.

## Invariants (a close aborts on any failure)

1. `provider_fee + pool_fee + distributable == gross`.
2. `sum(allocations) + dust == distributable`.
3. A positive distributable requires positive total weight.
4. Every ledger transaction balances.
5. Total `L:MINER:UNPAID:*` equals the allocation sum.
6. `R:MINING:GROSS` nets to zero for the epoch and all epoch postings sum to
   zero.
7. A closed cycle is immutable: a changed snapshot or policy returns
   `epoch_closed_snapshot_mismatch`.

## Environment

`ACCOUNTING_TOKEN` authorises `POST /v1/accounting/close` and revenue writes.
`DATABASE_URL` is required for any write; without it the service answers typed
503s and the summary is unavailable.

## Tests

`cargo test -p glyph-pool-accounting` runs the pure weight/parser/invariant
tests. Set `TEST_DATABASE_URL` (or `DATABASE_URL`) to run the disposable-schema
database tests; they are skipped when neither is set.
