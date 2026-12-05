# glyph-pool-scorer

Deterministic bpp9000 scorer/verifier core. Native C++20 kernel behind a
narrow C ABI, with a safe Rust wrapper (`Scorer`, `Outcome`, `ScorerError`).

## Provenance

The kernel in `vendor/native/` is reused from the miner repo's proven native
port (`miner/native/{bpp9000.cpp,bpp9000.hpp,avx2.cpp,k12.h,k12_impl.inc}`),
which is a clean-room implementation of the walk defined by Qubic's reference
scorer (`Qiner/src/score_bpp9000.h`, `rating.h`, `task_file.h`,
`score_common.h`). `k12_impl.inc` is copied verbatim from
`Qiner/src/K12AndKeyUtil.h` lines 1-549 (Keccak-p[1600,12] and
KangarooTwelve); no FourQ or key code is vendored. The upstream
Anti-Military License is reproduced in `vendor/native/NOTICE.md` and
`vendor/native/Qiner-LICENCE`.

Local adaptation: one added method, `Engine::load_task_bytes`, so the service
can verify task bytes already fetched and hashed by Rust without touching a
path. The walk, root derivation, mutation seeds, target parsing and ANN layout
are unchanged from the proven kernel.

## What it computes

`score = f(population, advanceThreshold, curve?, parent ANN/shift, pubkey,
nonce, anchor digest, targets, shift limit)` — no wall clock, no floating
point, no provider globals. The exchanged ANN is byte-identical to the
provider layout: `uint16[P*3]` wiring, `uint8[P]` start state,
`uint8[P*27]` LUT. The node folds `K12(childANN)` into consensus, so every
ant result returns the full 32-byte ANN digest (and the first 32 bits as
`childAnnHash`).

### Shared epoch pool

`build_pool(&seed)` returns the 536 MB per-epoch RNG pool.
`Scorer::new_targets_with_pool` / `Scorer::new_with_pool` bind it read-only instead
of rebuilding and owning a private copy, so a verifier can serve many candidates
per epoch without a per-request pool build or a per-request 536 MB allocation.
Results are byte-identical to an owned pool (covered by
`tests/golden.rs::shared_epoch_pool_replays_a_golden_row_identically`).

## Golden vectors (`scorer-vectors`)

Vectors are the provider's own files, committed under `tests/data/`:

| Set | Checks |
|---|---|
| `ant` (`gt_ant_production.csv`) | shift, error, `childAnnHash` for every node of selected chains |
| `positive` (`gt_ant_positive.csv`) | shift, error, `childAnnHash`, parent-indexed chains |
| `roots` (Qiner canonical root test) | P=64 root LUT digest, byte-equal |
| `production` (`gt_production.csv`) | standalone shift and error |

```
cargo run --release -p glyph-pool-scorer --bin scorer-vectors -- --vectors ant,positive,roots
cargo run --release -p glyph-pool-scorer --bin scorer-vectors -- --vectors production --rows 16
cargo run --release -p glyph-pool-scorer --bin scorer-vectors -- --all   # full files, slow
```

`cargo test -p glyph-pool-scorer` runs a representative subset: the three P=64
root digests, two production rows on both scalar and AVX2, and one complete
4-node ant chain with ANN-hash equality.

## Limits (not proven here)

- Live exactness is **not** claimed. Proving it still requires an accepted
  live receipt whose `computedScore`, `computedShift` and folded ANN hash match
  this build on the same epoch fingerprint.
- The epoch context, task snapshot, anchor and parent records must come from
  the node/indexer. The verifier returns `not_configured` for live jobs until
  that source is wired; it never accepts a self-contained request.
- `gt_production.csv` rows are verified as pinned data, but they are not a
  substitute for a live accepted receipt.
