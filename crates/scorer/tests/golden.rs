//! Golden vectors from the provider's own reference suite.
//!
//! `gt_ant_production.csv` and `gt_ant_positive.csv` are replayed through the
//! native kernel and checked on shift, error **and** the 32-bit child ANN hash
//! the node folds into consensus. The P=64 root digests are from Qiner's
//! canonical root test. Selected rows are the CI budget; `scorer-vectors
//! --all` replays the full files.

use std::path::Path;
use std::sync::Arc;

use glyph_pool_scorer::{build_pool, decode_hex32, pool_bytes, Engine, GpConfig, Scorer};

fn data_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data")
}

fn task() -> Vec<u8> {
    std::fs::read(data_dir().join("bpp9000.task")).expect("task file")
}

#[test]
fn p64_root_ann_digests_are_byte_equal() {
    let seed =
        decode_hex32("8b12add89bc264e01038b61b784e0778a03cd3025e1faeedda6598f197ceccc0").unwrap();
    let scorer = Scorer::new(&seed, &task(), GpConfig::production(), Engine::Scalar).unwrap();
    let vectors = [
        (
            "039cc1f1560aa96daa994a2b296f22d7f2fc9503ce95321d0b8193079e5f93dc",
            "6f782f3a0b53902e8a9b8d7eaad3d134ab8ef4c0d9d88dfb820144c2ce230100",
        ),
        (
            "d4aaeaf020007d1349590d77e2f779ad48f9a6cf720d04ca6a65fbbad81dc050",
            "a5a63aeca47c07a083759e5ffb98d10bddad204ee3292315b4ba772c0bb6df27",
        ),
        (
            "2cfd43630593e07902ff52948ce387aaf0e2bb0e11952f8a0c91a33672203bcc",
            "371dc2af0094a0ea99984edec4ea65c4f743d3150243f4c0857c651e7e021a64",
        ),
    ];
    for (pubkey, expected) in vectors {
        let pubkey = decode_hex32(pubkey).unwrap();
        let expected = decode_hex32(expected).unwrap();
        assert_eq!(
            scorer.root_lut_digest(&pubkey, 64),
            Some(expected),
            "root LUT digest"
        );
    }
}

/// One production solo row, scalar and AVX2 must both match the golden
/// `shift,error`.
#[test]
fn gt_production_rows_match_scalar_and_avx2() {
    let task = task();
    let rows = production_rows();
    assert!(!rows.is_empty());
    for row in rows.iter().take(2) {
        for engine in [Engine::Scalar, Engine::Avx2] {
            let mut scorer = Scorer::new(&row.seed, &task, GpConfig::production(), engine).unwrap();
            let outcome = scorer
                .compute_standalone(&row.pubkey, &row.nonce, false)
                .unwrap();
            assert_eq!(outcome.shift, row.shift, "shift ({engine:?})");
            assert_eq!(outcome.error, row.error, "error ({engine:?})");
        }
    }
}

/// A pool built once and shared across scorers must replay a golden row
/// byte-identically to a scorer that owns its pool.
#[test]
fn shared_epoch_pool_replays_a_golden_row_identically() {
    let task = task();
    let row = production_rows()
        .into_iter()
        .next()
        .expect("production row");
    let pool = Arc::new(build_pool(&row.seed));
    assert_eq!(pool.len(), pool_bytes());

    let mut owned = Scorer::new(&row.seed, &task, GpConfig::production(), Engine::Scalar).unwrap();
    let mut shared = Scorer::new_with_pool(
        &row.seed,
        &task,
        GpConfig::production(),
        Engine::Scalar,
        Arc::clone(&pool),
    )
    .unwrap();

    let owned_outcome = owned
        .compute_standalone(&row.pubkey, &row.nonce, true)
        .unwrap();
    let shared_outcome = shared
        .compute_standalone(&row.pubkey, &row.nonce, true)
        .unwrap();

    assert_eq!(owned_outcome.shift, row.shift);
    assert_eq!(owned_outcome.error, row.error);
    assert_eq!(shared_outcome.shift, row.shift);
    assert_eq!(shared_outcome.error, row.error);
    assert_eq!(owned_outcome.ann_digest, shared_outcome.ann_digest);
    assert_eq!(owned_outcome.ann, shared_outcome.ann);
}

/// One ant chain: every node's `shift,error` and `childAnnHash` must match.
#[test]
fn gt_ant_production_chain_matches_shift_error_and_ann() {
    let task = task();
    let text = std::fs::read_to_string(data_dir().join("gt_ant_production.csv")).unwrap();
    let mut nodes = Vec::new();
    for line in text.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        if parts[0] != "0" {
            continue;
        }
        nodes.push(AntNode {
            depth: parts[1].parse().unwrap(),
            pubkey: decode_hex32(parts[2]).unwrap(),
            nonce: decode_hex32(parts[3]).unwrap(),
            anchor: decode_hex32(parts[4]).unwrap(),
            seed: decode_hex32(parts[5]).unwrap(),
            shift: parts[6].parse().unwrap(),
            error: parts[7].parse().unwrap(),
            child_ann_hash: u32::from_str_radix(parts[8], 16).unwrap(),
        });
    }
    nodes.sort_by_key(|n| n.depth);
    assert_eq!(nodes.len(), 4, "chain 0 golden nodes");

    let first = &nodes[0];
    let mut scorer =
        Scorer::new(&first.seed, &task, GpConfig::production(), Engine::Scalar).unwrap();
    let (mut parent, _) = scorer.derive_root(&first.pubkey, true);
    let mut parent_shift = 0u32;
    for node in &nodes {
        let outcome = scorer
            .compute_from_parent(
                &parent,
                parent_shift,
                168,
                &node.pubkey,
                &node.nonce,
                &node.anchor,
                true,
            )
            .unwrap();
        assert_eq!(outcome.shift, node.shift, "depth {} shift", node.depth);
        assert_eq!(outcome.error, node.error, "depth {} error", node.depth);
        assert_eq!(
            outcome.child_ann_hash(),
            node.child_ann_hash,
            "depth {} child ANN hash",
            node.depth
        );
        parent = outcome.ann.expect("ann bytes");
        parent_shift = outcome.shift;
    }
}

struct CsvRow {
    pubkey: [u8; 32],
    nonce: [u8; 32],
    seed: [u8; 32],
    shift: u32,
    error: u32,
}

struct AntNode {
    depth: u32,
    pubkey: [u8; 32],
    nonce: [u8; 32],
    anchor: [u8; 32],
    seed: [u8; 32],
    shift: u32,
    error: u32,
    child_ann_hash: u32,
}

fn production_rows() -> Vec<CsvRow> {
    let text = std::fs::read_to_string(data_dir().join("gt_production.csv")).unwrap();
    text.lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let parts: Vec<&str> = line.split(',').map(str::trim).collect();
            CsvRow {
                pubkey: decode_hex32(parts[0]).unwrap(),
                nonce: decode_hex32(parts[1]).unwrap(),
                seed: decode_hex32(parts[2]).unwrap(),
                shift: parts[3].parse().unwrap(),
                error: parts[4].parse().unwrap(),
            }
        })
        .collect()
}
