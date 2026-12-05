//! Golden-vector runner for the bpp9000 scorer.
//!
//! Replays the provider's reference vectors and reports pass/fail counts and
//! timing. This is the hand-verification artifact; it never writes state.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use glyph_pool_scorer::{decode_hex32, Engine, GpConfig, Outcome, Scorer};

const DEFAULT_DATA_DIR: &str = env!("CARGO_MANIFEST_DIR");

struct Args {
    data_dir: PathBuf,
    vectors: Vec<String>,
    chain_limit: usize,
    row_limit: usize,
    engine: Engine,
    include_ann: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        data_dir: Path::new(DEFAULT_DATA_DIR).join("tests/data"),
        vectors: vec!["ant".into(), "positive".into(), "roots".into()],
        chain_limit: 2,
        row_limit: 32,
        engine: Engine::Scalar,
        include_ann: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--data-dir" => args.data_dir = PathBuf::from(next(&mut it, "--data-dir")?),
            "--vectors" => {
                args.vectors = next(&mut it, "--vectors")?
                    .split(',')
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty())
                    .collect();
            }
            "--chains" => {
                args.chain_limit = next(&mut it, "--chains")?
                    .parse()
                    .map_err(|_| "invalid --chains".to_owned())?;
            }
            "--rows" => {
                args.row_limit = next(&mut it, "--rows")?
                    .parse()
                    .map_err(|_| "invalid --rows".to_owned())?;
            }
            "--all" => {
                args.chain_limit = usize::MAX;
                args.row_limit = usize::MAX;
            }
            "--avx2" => args.engine = Engine::Avx2,
            "--include-ann" => args.include_ann = true,
            "--help" | "-h" => {
                println!(
                    "scorer-vectors [--data-dir DIR] [--vectors ant,positive,roots,production] \
                     [--chains N] [--rows N] [--all] [--avx2] [--include-ann]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(args)
}

fn next(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    it.next().ok_or_else(|| format!("{flag} needs a value"))
}

struct Tally {
    pass: usize,
    fail: usize,
    details: Vec<String>,
}

impl Tally {
    fn new() -> Self {
        Self {
            pass: 0,
            fail: 0,
            details: Vec::new(),
        }
    }

    fn check(&mut self, ok: bool, label: impl FnOnce() -> String) {
        if ok {
            self.pass += 1;
        } else {
            self.fail += 1;
            if self.details.len() < 20 {
                self.details.push(label());
            }
        }
    }

    fn report(&self, name: &str, started: Instant) {
        println!(
            "{name}: {} passed, {} failed ({:.2}s)",
            self.pass,
            self.fail,
            started.elapsed().as_secs_f64()
        );
        for detail in &self.details {
            println!("  FAIL {detail}");
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(message) => {
            eprintln!("scorer-vectors: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<bool, String> {
    let args = parse_args()?;
    let task_path = args.data_dir.join("bpp9000.task");
    let task = std::fs::read(&task_path)
        .map_err(|e| format!("cannot read {}: {e}", task_path.display()))?;
    println!(
        "task {} ({} bytes), engine {:?}, data dir {}",
        task_path.display(),
        task.len(),
        args.engine,
        args.data_dir.display()
    );

    let mut ok = true;
    let mut seed_for_context: Option<[u8; 32]> = None;
    for vector in &args.vectors {
        let section_ok = match vector.as_str() {
            "ant" => {
                seed_for_context = decode_hex32(
                    "8b12add89bc264e01038b61b784e0778a03cd3025e1faeedda6598f197ceccc0",
                );
                run_ant_production(&args, &task)?
            }
            "positive" => run_ant_positive(&args, &task)?,
            "roots" => run_roots(&args, &task, seed_for_context)?,
            "production" => run_production(&args, &task)?,
            other => return Err(format!("unknown vector set {other}")),
        };
        ok &= section_ok;
    }
    Ok(ok)
}

fn scorer_for(seed: &[u8; 32], task: &[u8], args: &Args) -> Result<Scorer, String> {
    Scorer::new(seed, task, GpConfig::production(), args.engine)
}

fn run_ant_production(args: &Args, task: &[u8]) -> Result<bool, String> {
    let started = Instant::now();
    let rows = read_ant_rows(&args.data_dir.join("gt_ant_production.csv"))?;
    let mut chains: Vec<Vec<AntRow>> = Vec::new();
    let mut chain_index: HashMap<String, usize> = HashMap::new();
    for row in rows {
        let idx = *chain_index.entry(row.chain.clone()).or_insert_with(|| {
            chains.push(Vec::new());
            chains.len() - 1
        });
        chains[idx].push(row);
    }
    for chain in &mut chains {
        chain.sort_by_key(|r| r.depth);
    }
    let take = args.chain_limit.min(chains.len());
    let mut tally = Tally::new();
    for chain in chains.iter().take(take) {
        let Some(first) = chain.first() else { continue };
        let mut scorer = scorer_for(&first.seed, task, args)?;
        let (mut parent, _) = scorer.derive_root(&first.pubkey, true);
        let mut parent_shift = 0u32;
        for node in chain {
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
                .map_err(|e| format!("chain {} depth {}: {e}", node.chain, node.depth))?;
            let label = || {
                format!(
                    "chain {} depth {}: got shift {} error {} hash {:08x}, expected shift {} error {} hash {:08x}",
                    node.chain,
                    node.depth,
                    outcome.shift,
                    outcome.error,
                    outcome.child_ann_hash(),
                    node.shift,
                    node.error,
                    node.child_ann_hash
                )
            };
            tally.check(
                outcome.shift == node.shift
                    && outcome.error == node.error
                    && outcome.child_ann_hash() == node.child_ann_hash,
                label,
            );
            parent = outcome
                .ann
                .clone()
                .unwrap_or_else(|| panic!("ant replay must keep ANN bytes"));
            parent_shift = outcome.shift;
        }
    }
    tally.report("gt_ant_production", started);
    Ok(tally.fail == 0)
}

fn run_ant_positive(args: &Args, task: &[u8]) -> Result<bool, String> {
    let started = Instant::now();
    let rows = read_ant_rows(&args.data_dir.join("gt_ant_positive.csv"))?;
    let mut chains: Vec<Vec<AntRow>> = Vec::new();
    let mut chain_index: HashMap<String, usize> = HashMap::new();
    for row in rows {
        let idx = *chain_index.entry(row.chain.clone()).or_insert_with(|| {
            chains.push(Vec::new());
            chains.len() - 1
        });
        chains[idx].push(row);
    }
    for chain in &mut chains {
        chain.sort_by_key(|r| r.depth);
    }
    let take = args.chain_limit.min(chains.len());
    let mut tally = Tally::new();
    for chain in chains.iter().take(take) {
        let Some(first) = chain.first() else { continue };
        let mut scorer = scorer_for(&first.seed, task, args)?;
        let (root, _) = scorer.derive_root(&first.pubkey, true);
        let mut nodes: Vec<Option<(Vec<u8>, u32)>> = vec![None; chain.len()];
        for (row_index, node) in chain.iter().enumerate() {
            let parent = node.parent;
            let (parent_ann, parent_shift) = if parent < 0 {
                (root.clone(), 0)
            } else {
                nodes
                    .get(parent as usize)
                    .and_then(|n| n.clone())
                    .ok_or_else(|| {
                        format!("chain {} references parent {parent} not seen", node.chain)
                    })?
            };
            let outcome = scorer
                .compute_from_parent(
                    &parent_ann,
                    parent_shift,
                    168,
                    &node.pubkey,
                    &node.nonce,
                    &node.anchor,
                    true,
                )
                .map_err(|e| format!("chain {} row {}: {e}", node.chain, node.depth))?;
            let label = || {
                format!(
                    "chain {} row {}: got shift {} error {} hash {:08x}, expected shift {} error {} hash {:08x}",
                    node.chain,
                    node.depth,
                    outcome.shift,
                    outcome.error,
                    outcome.child_ann_hash(),
                    node.shift,
                    node.error,
                    node.child_ann_hash
                )
            };
            tally.check(
                outcome.shift == node.shift
                    && outcome.error == node.error
                    && outcome.child_ann_hash() == node.child_ann_hash,
                label,
            );
            let ann = outcome
                .ann
                .clone()
                .unwrap_or_else(|| panic!("ant replay must keep ANN bytes"));
            if row_index < nodes.len() {
                nodes[row_index] = Some((ann, outcome.shift));
            }
        }
    }
    tally.report("gt_ant_positive", started);
    Ok(tally.fail == 0)
}

fn run_roots(args: &Args, task: &[u8], seed: Option<[u8; 32]>) -> Result<bool, String> {
    let started = Instant::now();
    let seed = seed.unwrap_or_else(|| {
        decode_hex32("8b12add89bc264e01038b61b784e0778a03cd3025e1faeedda6598f197ceccc0")
            .expect("seed literal")
    });
    let scorer = scorer_for(&seed, task, args)?;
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
    let mut tally = Tally::new();
    for (pubkey, expected) in vectors {
        let pubkey = decode_hex32(pubkey).expect("pubkey literal");
        let expected = decode_hex32(expected).expect("digest literal");
        let got = scorer
            .root_lut_digest(&pubkey, 64)
            .ok_or_else(|| "root digest failed".to_owned())?;
        tally.check(got == expected, || {
            format!("P64 root digest mismatch for {}", hex(&pubkey))
        });
    }
    tally.report("root-ann-digests (P=64)", started);
    Ok(tally.fail == 0)
}

fn run_production(args: &Args, task: &[u8]) -> Result<bool, String> {
    let started = Instant::now();
    let rows = read_production_rows(&args.data_dir.join("gt_production.csv"))?;
    let mut scorers: HashMap<[u8; 32], Scorer> = HashMap::new();
    let mut tally = Tally::new();
    for (index, row) in rows.iter().take(args.row_limit).enumerate() {
        let scorer = match scorers.get_mut(&row.seed) {
            Some(scorer) => scorer,
            None => {
                let scorer = scorer_for(&row.seed, task, args)?;
                scorers.entry(row.seed).or_insert(scorer)
            }
        };
        let outcome: Outcome = scorer
            .compute_standalone(&row.pubkey, &row.nonce, false)
            .map_err(|e| format!("gt_production row {index}: {e}"))?;
        tally.check(
            outcome.shift == row.shift && outcome.error == row.error,
            || {
                format!(
                    "row {index}: got shift {} error {}, expected shift {} error {}",
                    outcome.shift, outcome.error, row.shift, row.error
                )
            },
        );
    }
    tally.report("gt_production", started);
    Ok(tally.fail == 0)
}

struct AntRow {
    chain: String,
    depth: u32,
    parent: i64,
    pubkey: [u8; 32],
    nonce: [u8; 32],
    anchor: [u8; 32],
    seed: [u8; 32],
    shift: u32,
    error: u32,
    child_ann_hash: u32,
}

struct CsvRow {
    pubkey: [u8; 32],
    nonce: [u8; 32],
    seed: [u8; 32],
    shift: u32,
    error: u32,
}

fn read_ant_rows(path: &Path) -> Result<Vec<AntRow>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut lines = text.lines();
    let header = lines.next().unwrap_or_default();
    let fields: Vec<&str> = header.split(',').map(str::trim).collect();
    let positive = fields.get(2) == Some(&"parent");
    let mut out = Vec::new();
    for (line_no, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        let line = line_no + 2;
        let parse32 = |value: &str, what: &str| {
            decode_hex32(value).ok_or_else(|| format!("{}:{line}: bad {what}", path.display()))
        };
        let parse_u32 = |value: &str, what: &str| {
            value
                .parse::<u32>()
                .map_err(|_| format!("{}:{line}: bad {what}", path.display()))
        };
        let off = usize::from(positive);
        out.push(AntRow {
            chain: parts[0].to_owned(),
            depth: parse_u32(parts[1], "depth")?,
            parent: if positive {
                parts[2]
                    .parse::<i64>()
                    .map_err(|_| format!("{}:{line}: bad parent", path.display()))?
            } else {
                -1
            },
            pubkey: parse32(parts[2 + off], "pubkey")?,
            nonce: parse32(parts[3 + off], "nonce")?,
            anchor: parse32(parts[4 + off], "anchor")?,
            seed: parse32(parts[5 + off], "seed")?,
            shift: parse_u32(parts[6 + off], "shift")?,
            error: parse_u32(parts[7 + off], "score")?,
            child_ann_hash: u32::from_str_radix(parts[8 + off], 16)
                .map_err(|_| format!("{}:{line}: bad childAnnHash", path.display()))?,
        });
    }
    Ok(out)
}

fn read_production_rows(path: &Path) -> Result<Vec<CsvRow>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut lines = text.lines();
    lines.next();
    let mut out = Vec::new();
    for (line_no, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        let line = line_no + 2;
        let parse32 = |value: &str, what: &str| {
            decode_hex32(value).ok_or_else(|| format!("{}:{line}: bad {what}", path.display()))
        };
        out.push(CsvRow {
            pubkey: parse32(parts[0], "pubkey")?,
            nonce: parse32(parts[1], "nonce")?,
            seed: parse32(parts[2], "seed")?,
            shift: parts[3]
                .parse()
                .map_err(|_| format!("{}:{line}: bad shift", path.display()))?,
            error: parts[4]
                .parse()
                .map_err(|_| format!("{}:{line}: bad score", path.display()))?,
        });
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
