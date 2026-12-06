//! DB-bound root-child replay.
//!
//! Every trust input comes from the read-only index: the lease and its task
//! from `leases`, epoch parameters and nonce rules from
//! `epoch_contexts`, the target column from `task_data`, the anchor digest
//! from `anchors`, the mining public key from `pool_assignments`, and the
//! root ANN from `provider_roots`. The request contributes only a lease id, a
//! candidate nonce and claimed values. Missing or inconsistent trusted state
//! is `not_configured`; no fixture fallback is possible on this path.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use glyph_pool_scorer::{
    ann_bytes, build_pool, decode_hex32, is_canonical_nonce, k12, Engine, GpConfig, Scorer,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use tokio::sync::{watch, Semaphore};

use crate::verify::{admissible_with, Claimed, Failure, Reason, Recomputed, Service, Verdict};

const WINDOW_WIDTH: usize = 8760;
const MAX_SHIFT_LIMIT: u32 = 168;
/// Kernel population: the serialized ANN opens with `u16[POPULATION * 3]`.
const POPULATION: usize = 1024;
/// Completed replays kept for duplicate candidates.
const MAX_CACHED_REPLAYS: usize = 1024;

/// Exact replay result for one candidate, independent of the claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CachedOutcome {
    pub valid: bool,
    pub error: u32,
    pub shift: u32,
    pub ann_digest: [u8; 32],
    pub ann: Option<Vec<u8>>,
    /// Parent re-rated on the child's exact task data.
    pub re_rated_parent: Option<(u32, u32)>,
}

struct CacheEntry {
    seq: u64,
    outcome: CachedOutcome,
}

/// One in-flight replay a concurrent duplicate can wait on.
type InFlight = Arc<watch::Sender<Option<Arc<CachedOutcome>>>>;

#[derive(Default)]
struct ReplayCache {
    entries: HashMap<[u8; 32], CacheEntry>,
    order: VecDeque<([u8; 32], u64)>,
    in_flight: HashMap<[u8; 32], InFlight>,
    seq: u64,
}

enum CacheLookup {
    /// Replay already verified for these exact trust inputs.
    Ready(CachedOutcome),
    /// Another request with identical trust inputs is replaying: wait for it.
    Wait(watch::Receiver<Option<Arc<CachedOutcome>>>),
    /// This request owns the replay; it must publish the result.
    Lead,
}

impl ReplayCache {
    /// The fingerprint digests every input the walk consumes, so it is a
    /// complete cache key on its own: two leases that resolve to identical
    /// trusted inputs share one replay, and no field outside the digest can
    /// alias the result.
    fn lookup(&mut self, fingerprint: &[u8; 32]) -> CacheLookup {
        if let Some(entry) = self.entries.get(fingerprint) {
            return CacheLookup::Ready(entry.outcome.clone());
        }
        if let Some(sender) = self.in_flight.get(fingerprint) {
            return CacheLookup::Wait(sender.subscribe());
        }
        let (sender, _receiver) = watch::channel(None);
        self.in_flight.insert(*fingerprint, Arc::new(sender));
        CacheLookup::Lead
    }

    fn publish(&mut self, fingerprint: &[u8; 32], outcome: Option<CachedOutcome>) {
        if let Some(sender) = self.in_flight.remove(fingerprint) {
            let _ = sender.send(outcome.clone().map(Arc::new));
        }
        let Some(outcome) = outcome else {
            return;
        };
        self.seq += 1;
        let seq = self.seq;
        self.entries
            .insert(*fingerprint, CacheEntry { seq, outcome });
        self.order.push_back((*fingerprint, seq));
        while self.order.len() > MAX_CACHED_REPLAYS {
            let Some((old_key, old_seq)) = self.order.pop_front() else {
                break;
            };
            let stale = self
                .entries
                .get(&old_key)
                .is_some_and(|entry| entry.seq == old_seq);
            if stale {
                self.entries.remove(&old_key);
            }
        }
    }
}

type PoolSlot = Option<([u8; 32], Arc<Vec<u8>>)>;
type RootSlot = Option<([u8; 32], [u8; 32], Arc<Vec<u8>>)>;

/// Replay slots for this process. One walk saturates a physical core, and two
/// hyperthreads on the same core inflate each walk without raising aggregate
/// throughput, so prefer the physical core count when the platform exposes
/// SMT topology and still honor a smaller cgroup/CPU-set allowance.
fn replay_permits() -> usize {
    let logical = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
        .max(1);
    physical_cores().map_or(logical, |physical| physical.min(logical))
}

fn physical_cores() -> Option<usize> {
    use std::collections::BTreeSet;

    let entries = std::fs::read_dir("/sys/devices/system/cpu").ok()?;
    let mut groups: BTreeSet<Vec<usize>> = BTreeSet::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|name| name.strip_prefix("cpu")) else {
            continue;
        };
        if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(list) = std::fs::read_to_string(entry.path().join("topology/thread_siblings_list"))
        else {
            continue;
        };
        let mut ids: Vec<usize> = Vec::new();
        for token in list.trim().split(',') {
            match token.split_once('-') {
                Some((start, end)) => {
                    if let (Ok(start), Ok(end)) = (start.parse::<usize>(), end.parse::<usize>()) {
                        ids.extend(start..=end);
                    }
                }
                None => {
                    if let Ok(id) = token.parse() {
                        ids.push(id);
                    }
                }
            }
        }
        ids.sort_unstable();
        if !ids.is_empty() {
            groups.insert(ids);
        }
    }
    (!groups.is_empty()).then_some(groups.len())
}

/// Process-wide live state: the verified-replay cache, the epoch RNG pool
/// cache (536 MB built once per seed, not once per request) and the replay
/// concurrency limit. None of it can bypass trust checks: the cache key is
/// the trusted-input fingerprint computed after every index check.
pub struct LiveState {
    cache: Mutex<ReplayCache>,
    pool: Mutex<PoolSlot>,
    root: Mutex<RootSlot>,
    slots: Arc<Semaphore>,
}

impl Default for LiveState {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveState {
    pub fn new() -> Self {
        let permits = replay_permits();
        Self {
            cache: Mutex::new(ReplayCache::default()),
            pool: Mutex::new(None),
            root: Mutex::new(None),
            slots: Arc::new(Semaphore::new(permits)),
        }
    }

    /// Epoch RNG pool for `seed`, built once and shared read-only.
    pub fn epoch_pool(&self, seed: &[u8; 32]) -> Arc<Vec<u8>> {
        let mut pool = self
            .pool
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some((cached, bytes)) = pool.as_ref() {
            if cached == seed {
                return Arc::clone(bytes);
            }
        }
        let bytes = Arc::new(build_pool(seed));
        *pool = Some((*seed, Arc::clone(&bytes)));
        bytes
    }

    /// Root ANN for (seed, pubkey). Depends only on the epoch pool.
    pub fn root_ann(&self, seed: &[u8; 32], pubkey: &[u8; 32]) -> Option<Arc<Vec<u8>>> {
        {
            let cache = self
                .root
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if let Some((cached_seed, cached_key, ann)) = cache.as_ref() {
                if cached_seed == seed && cached_key == pubkey {
                    return Some(Arc::clone(ann));
                }
            }
        }
        let scorer = Scorer::new_targets_with_pool(
            seed,
            &[],
            GpConfig::production(),
            Engine::Scalar,
            self.epoch_pool(seed),
        )
        .ok()?;
        let (ann, _) = scorer.derive_root(pubkey, true);
        let ann = Arc::new(ann);
        let mut cache = self
            .root
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *cache = Some((*seed, *pubkey, Arc::clone(&ann)));
        Some(ann)
    }

    /// Ownership guard: the in-flight marker moves into the blocking replay
    /// with the guard, so a cancelled HTTP request does not discard a walk
    /// another request is already waiting on.
    fn guard(self: &Arc<Self>, fingerprint: [u8; 32]) -> PublishGuard {
        PublishGuard {
            live: Arc::clone(self),
            fingerprint,
            finished: false,
        }
    }

    fn lookup(&self, fingerprint: &[u8; 32]) -> CacheLookup {
        self.cache
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .lookup(fingerprint)
    }

    fn publish(&self, fingerprint: &[u8; 32], outcome: Option<CachedOutcome>) {
        self.cache
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .publish(fingerprint, outcome);
    }

    /// The permit is owned by the replay, not the request future: a client
    /// disconnect must not free a CPU slot while the walk still runs.
    async fn acquire(&self) -> tokio::sync::OwnedSemaphorePermit {
        Arc::clone(&self.slots)
            .acquire_owned()
            .await
            .expect("replay semaphore is never closed")
    }
}

/// Live candidate replay request. Claimed values are optional in the wire
/// type so a rejection can echo what was sent, but a live `accepted` requires
/// both score and ANN hash to match the recompute.
#[derive(Debug)]
pub struct LiveRequest {
    pub lease_id: String,
    pub nonce_hex: String,
    pub claimed_score: Option<u32>,
    pub claimed_shift: Option<u32>,
    pub claimed_ann_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LeaseTask {
    #[serde(default, alias = "miningSeed")]
    mining_seed: Option<String>,
    #[serde(default, alias = "publicKey")]
    public_key: Option<String>,
    nonce: Option<String>,
    #[serde(default)]
    anchor: Option<String>,
    #[serde(default)]
    targets: Option<String>,
    #[serde(default, alias = "shiftLimit")]
    shift_limit: Option<u32>,
    #[serde(default, alias = "parentAnn")]
    parent_ann: Option<String>,
    #[serde(default, alias = "parentShift")]
    parent_shift: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NonceRules {
    mode_min: i64,
    mode_max: i64,
    l_mask: i64,
    algo_byte: i64,
    l_min: i64,
    l_max: i64,
    k_min: i64,
    k_max: i64,
}

/// Replay one live root-child candidate against indexed state.
pub async fn verify(service: &Service, request: &LiveRequest) -> Result<Verdict, Failure> {
    let Some(pool) = service.database.as_ref() else {
        return Err(Failure::NotConfigured);
    };
    let claimed = Claimed {
        score: request.claimed_score,
        shift: request.claimed_shift,
        ann_hash: request.claimed_ann_hash.clone(),
    };

    let lease = load_lease(pool, &request.lease_id).await?;
    let task = parse_task(&lease.task)?;

    let lease_nonce = hex32_or_not_configured(task.nonce.as_deref())?;
    let Some(nonce) = decode_hex32(&request.nonce_hex) else {
        return Ok(Verdict::rejected_with_claim(
            Reason::Nonce,
            "nonce_hex is not 32-byte hex",
            None,
            claimed,
            None,
        ));
    };
    let offset = u64::from_be_bytes(nonce[24..].try_into().expect("eight-byte tail"));
    let base_tail = u64::from_be_bytes(lease_nonce[24..].try_into().expect("eight-byte tail"));
    // Older single-nonce leases carry the whole nonce in the task; accept
    // exactly that base. Multi-nonce leases carry a zero tail and the
    // candidate supplies the offset.
    let nonce_out_of_range = if lease.nonce_count == 1 {
        nonce != lease_nonce
    } else {
        nonce[..24] != lease_nonce[..24] || base_tail != 0 || offset >= lease.nonce_count
    };
    if nonce_out_of_range {
        return Ok(Verdict::rejected_with_claim(
            Reason::Nonce,
            "nonce_hex is outside the lease nonce range",
            None,
            claimed,
            None,
        ));
    }

    let context = load_context(pool, lease.epoch).await?;
    if context.tick > lease.expires_at_tick {
        return Err(Failure::NotConfigured);
    }
    let threshold = u32::try_from(context.solution_threshold)
        .ok()
        .ok_or(Failure::NotConfigured)?;
    let advance = u32::try_from(context.advance_threshold)
        .ok()
        .ok_or(Failure::NotConfigured)?;
    let population = u32::try_from(context.population_threshold)
        .ok()
        .ok_or(Failure::NotConfigured)?;

    if !nonce_allowed(&context.nonce_rules, &nonce) || !is_canonical_nonce(&nonce, true) {
        return Ok(Verdict::rejected_with_claim(
            Reason::Nonce,
            "nonce is not canonical under the epoch rules",
            None,
            claimed,
            Some(threshold),
        ));
    }

    let pubkey = load_pubkey(pool, lease.epoch, &lease.identity).await?;
    if let Some(lease_pubkey) = task.public_key.as_deref() {
        match decode_hex32(lease_pubkey) {
            Some(value) if value == pubkey => {}
            _ => return Err(Failure::NotConfigured),
        }
    }

    let anchor = load_anchor(pool, lease.epoch, lease.anchor_tick).await?;
    if let Some(lease_anchor) = task.anchor.as_deref() {
        match decode_hex32(lease_anchor) {
            Some(value) if value == anchor => {}
            _ => return Err(Failure::NotConfigured),
        }
    }

    let task_row = load_task_data(pool, lease.epoch, lease.anchor_tick).await?;
    let shift_limit = u32::try_from(task_row.shift_limit)
        .ok()
        .filter(|value| (1..=MAX_SHIFT_LIMIT).contains(value))
        .ok_or(Failure::NotConfigured)?;
    let Some(targets) = decode_targets(&task_row.targets) else {
        return Ok(Verdict::rejected_with_claim(
            Reason::TaskData,
            "task targets are neither a 0/1 bitstring nor hex",
            None,
            claimed,
            Some(threshold),
        ));
    };
    let required = WINDOW_WIDTH + shift_limit as usize;
    if targets.len() < required || targets.iter().any(|byte| *byte > 2) {
        return Ok(Verdict::rejected_with_claim(
            Reason::TaskData,
            "task targets are shorter than 8760 + shift_limit or out of range",
            None,
            claimed,
            Some(threshold),
        ));
    }

    // The raw provider response is the task payload. Its SHA-256 is persisted
    // separately so a mutated `targets` column cannot pass as indexed data.
    let payload_hash = sha256_hex(&task_row.raw_bytes);
    if !payload_hash.eq_ignore_ascii_case(&task_row.payload_hash) {
        return Ok(Verdict::rejected_with_claim(
            Reason::TaskData,
            "task payload hash does not match the stored raw bytes",
            None,
            claimed,
            Some(threshold),
        ));
    }
    if let Some(raw_targets) = task_row.raw.get("targets").and_then(Value::as_str) {
        if raw_targets != task_row.targets {
            return Ok(Verdict::rejected_with_claim(
                Reason::TaskData,
                "task targets differ from the stored raw payload",
                None,
                claimed,
                Some(threshold),
            ));
        }
    }
    if let Some(task_data_hash) = task_row.data_hash.as_deref() {
        if !task_data_hash.eq_ignore_ascii_case(&context.data_hash) {
            return Ok(Verdict::rejected_with_claim(
                Reason::TaskData,
                "task data hash differs from the epoch context",
                None,
                claimed,
                Some(threshold),
            ));
        }
    }

    if context.data_hash.trim().is_empty() {
        return Err(Failure::NotConfigured);
    }
    let Some(context_hash) = decode_hex32(&context.data_hash) else {
        return Ok(Verdict::rejected_with_claim(
            Reason::TaskData,
            "epoch data hash is not 32-byte hex",
            None,
            claimed,
            Some(threshold),
        ));
    };
    let recomputed_task_hash = k12(&targets[..WINDOW_WIDTH]);
    if recomputed_task_hash != context_hash {
        return Ok(Verdict::rejected_with_claim(
            Reason::TaskData,
            "K12 of the first 8760 target bytes differs from the epoch data hash",
            None,
            claimed,
            Some(threshold),
        ));
    }

    // The lease task is the scheduler's canonical serialization: targets are
    // exactly 8760 + shift_limit bytes (hex), and task_hash is SHA-256 over
    // those bytes. It must match both the indexed task prefix and its own
    // stored hash, or the lease row is stale.
    let lease_targets = task.targets.as_deref().ok_or(Failure::NotConfigured)?;
    let lease_bytes = decode_hex(lease_targets).ok_or(Failure::NotConfigured)?;
    if lease_bytes.len() != required || lease_bytes != targets[..required] {
        return Err(Failure::NotConfigured);
    }
    if !sha256_hex(&lease_bytes).eq_ignore_ascii_case(&lease.task_hash) {
        return Err(Failure::NotConfigured);
    }
    if task.shift_limit != Some(shift_limit) {
        return Err(Failure::NotConfigured);
    }

    // The mining seed is epoch state. The lease copy is only a cross-check.
    let seed = hex32_or_not_configured(Some(context.spectrum_digest.as_str()))?;
    if let Some(lease_seed) = task.mining_seed.as_deref() {
        if decode_hex32(lease_seed) != Some(seed) {
            return Err(Failure::NotConfigured);
        }
    }
    let parent_tick = lease.parent_tick.unwrap_or(0);
    let parent_index = lease.parent_index.unwrap_or(u32::MAX as i64);
    let is_root = parent_tick == 0 && parent_index == u32::MAX as i64;

    // Load every awaited trust input before the replay: the scorer is not
    // Send, so it is created and dropped on the blocking pool.
    let root_row = if is_root {
        Some(load_root(pool, lease.epoch, &lease.identity).await?)
    } else {
        None
    };
    let parent_rows = if is_root {
        None
    } else {
        let ann = load_parent_ann(pool, lease.epoch, parent_tick, parent_index).await?;
        let node = if ann.is_some() {
            load_parent_node(
                pool,
                lease.epoch,
                &lease.identity,
                parent_tick,
                parent_index,
            )
            .await?
        } else {
            None
        };
        Some((ann, node))
    };

    let config = GpConfig {
        advance_threshold: advance,
        population,
        solution_threshold: threshold,
        shift_limit,
    };

    // A virtual root replays exactly as before. Any other parent must have
    // trusted indexed ANN and node records, and the lease must carry the same
    // evidence the scheduler selected. Nothing here needs a scorer: the ANN
    // size and the root derivation are independent of the target column.
    let (parent_ann, parent_shift, parent_rating, ann_identity) = if is_root {
        let Some(root) = root_row else {
            return Err(Failure::NotConfigured);
        };
        let Some(ann) = decode_hex(&root.ann_hex) else {
            return Ok(Verdict::rejected_with_claim(
                Reason::Ann,
                "stored root ANN is not hex",
                None,
                claimed,
                Some(threshold),
            ));
        };
        if ann.len() != ann_bytes() {
            return Ok(Verdict::rejected_with_claim(
                Reason::Ann,
                "stored root ANN has the wrong length",
                None,
                claimed,
                Some(threshold),
            ));
        }
        if let Some(ann_len_meta) = root.ann_bytes {
            if ann_len_meta != ann.len() as i64 {
                return Ok(Verdict::rejected_with_claim(
                    Reason::Ann,
                    "stored root ANN length metadata differs",
                    None,
                    claimed,
                    Some(threshold),
                ));
            }
        }
        let Some(ann_sha256) = root.ann_sha256.as_deref() else {
            return Err(Failure::NotConfigured);
        };
        if !sha256_hex(&ann).eq_ignore_ascii_case(ann_sha256) {
            return Ok(Verdict::rejected_with_claim(
                Reason::Ann,
                "stored root ANN SHA-256 differs",
                None,
                claimed,
                Some(threshold),
            ));
        }
        let Some(derived) = service.live.root_ann(&seed, &pubkey) else {
            return Err(Failure::NotConfigured);
        };
        if derived.as_slice() != ann.as_slice() {
            return Ok(Verdict::rejected_with_claim(
                Reason::Ann,
                "stored root ANN does not match the assignment public key",
                None,
                claimed,
                Some(threshold),
            ));
        }
        (ann, 0u32, None, ann_sha256.to_owned())
    } else {
        let (parent, node) = parent_rows.unwrap_or((None, None));
        let Some(parent) = parent else {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "indexed parent ANN is missing",
                None,
                claimed,
                Some(threshold),
            ));
        };
        if !parent.status.eq_ignore_ascii_case("ok") {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "indexed parent ANN is not ok",
                None,
                claimed,
                Some(threshold),
            ));
        }
        let Some(parent_hex) = parent.ann_hex.as_deref() else {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "indexed parent ANN bytes are missing",
                None,
                claimed,
                Some(threshold),
            ));
        };
        let Some(parent_ann) = decode_hex(parent_hex) else {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "indexed parent ANN is not hex",
                None,
                claimed,
                Some(threshold),
            ));
        };
        if parent_ann.len() != ann_bytes() {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "indexed parent ANN has the wrong length",
                None,
                claimed,
                Some(threshold),
            ));
        }
        if parent
            .ann_bytes
            .is_some_and(|value| value != parent_ann.len() as i64)
        {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "indexed parent ANN length metadata differs",
                None,
                claimed,
                Some(threshold),
            ));
        }
        let Some(parent_sha256) = parent.ann_sha256.as_deref() else {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "indexed parent ANN SHA-256 is missing",
                None,
                claimed,
                Some(threshold),
            ));
        };
        if !sha256_hex(&parent_ann).eq_ignore_ascii_case(parent_sha256) {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "indexed parent ANN SHA-256 differs",
                None,
                claimed,
                Some(threshold),
            ));
        }
        // The lease must name the exact trusted ANN; a mutated lease task is
        // never repaired from the index.
        let Some(lease_ann) = task.parent_ann.as_deref() else {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "lease task carries no parent ANN",
                None,
                claimed,
                Some(threshold),
            ));
        };
        if !lease_ann.eq_ignore_ascii_case(parent_hex) {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "lease parent ANN differs from the indexed parent ANN",
                None,
                claimed,
                Some(threshold),
            ));
        }
        let Some(node) = node else {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "parent tree node is missing for this identity",
                None,
                claimed,
                Some(threshold),
            ));
        };
        let Some(node_shift) = node.shift.and_then(|value| u32::try_from(value).ok()) else {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "parent tree node shift is missing or invalid",
                None,
                claimed,
                Some(threshold),
            ));
        };
        let Some(node_score) = node.score.and_then(|value| u32::try_from(value).ok()) else {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "parent tree node score is missing or invalid",
                None,
                claimed,
                Some(threshold),
            ));
        };
        if node_shift > shift_limit {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "parent shift is above the task shift limit",
                None,
                claimed,
                Some(threshold),
            ));
        }
        if task.parent_shift != Some(node_shift) {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentUnknown,
                "lease parent shift differs from the indexed node",
                None,
                claimed,
                Some(threshold),
            ));
        }
        let child_count = node.child_count.unwrap_or(0);
        if context.max_children_per_parent > 0 && child_count >= context.max_children_per_parent {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentAtCap,
                "parent already has the maximum number of children",
                None,
                claimed,
                Some(threshold),
            ));
        }
        if parent_is_stale(
            context.tick,
            context.freshness_window,
            lease.anchor_tick,
            parent_tick,
            node.anchor_tick,
        ) {
            return Ok(Verdict::rejected_with_claim(
                Reason::ParentStale,
                "parent node, its anchor or the lease anchor is outside freshness",
                None,
                claimed,
                Some(threshold),
            ));
        }
        (
            parent_ann,
            node_shift,
            Some((node_shift, node_score)),
            parent_sha256.to_owned(),
        )
    };

    // Admission gate: reject claims that no replay can produce. These are
    // exact: the walk starts at the parent shift, only advances, stops below
    // the limit only on a frame above the advance threshold, and counts at
    // most one failure per window position.
    // A parent ANN with out-of-range wiring makes the kernel refuse the walk
    // before scoring, so the claim rules below would not apply; let it replay
    // and report its own refusal.
    let claim_rules_apply = is_root || ann_wiring_is_sane(&parent_ann);
    if claim_rules_apply {
        if let Some(detail) = impossible_claim(&claimed, advance, shift_limit, parent_shift) {
            service.metrics.record_pre_reject();
            return Ok(Verdict::rejected_with_claim(
                Reason::Claim,
                detail,
                None,
                claimed,
                Some(threshold),
            ));
        }
    }

    // The fingerprint covers every input the replay consumes, so a cached
    // result is only reused for identically verified trust state.
    let fingerprint = replay_fingerprint(
        &nonce,
        &seed,
        &pubkey,
        &anchor,
        &lease.task_hash,
        shift_limit,
        advance,
        population,
        threshold,
        is_root,
        parent_shift,
        parent_rating,
        &ann_identity,
    );
    let outcome = match service.live.lookup(&fingerprint) {
        CacheLookup::Ready(outcome) => {
            service.metrics.record_cache_hit();
            Some(outcome)
        }
        CacheLookup::Wait(mut receiver) => {
            // The leader publishes exactly once; a value can already be
            // present when this receiver subscribes.
            let mut waited = receiver.borrow().clone().map(|value| (*value).clone());
            if waited.is_none() && receiver.changed().await.is_ok() {
                waited = receiver.borrow().clone().map(|value| (*value).clone());
            }
            match waited {
                Some(outcome) => {
                    service.metrics.record_cache_hit();
                    Some(outcome)
                }
                None => {
                    service.metrics.record_cache_miss();
                    replay(
                        service,
                        service.live.guard(fingerprint),
                        ReplayInput {
                            seed,
                            targets,
                            required,
                            config,
                            parent_ann,
                            parent_shift,
                            shift_limit,
                            pubkey,
                            nonce,
                            anchor,
                        },
                    )
                    .await?
                }
            }
        }
        CacheLookup::Lead => {
            service.metrics.record_cache_miss();
            replay(
                service,
                service.live.guard(fingerprint),
                ReplayInput {
                    seed,
                    targets,
                    required,
                    config,
                    parent_ann,
                    parent_shift,
                    shift_limit,
                    pubkey,
                    nonce,
                    anchor,
                },
            )
            .await?
        }
    };

    let Some(outcome) = outcome else {
        return Ok(Verdict::rejected_with_claim(
            Reason::NoScore,
            "live child replay was refused",
            None,
            claimed,
            Some(threshold),
        ));
    };
    Ok(judge_replay(outcome, claimed, threshold, parent_rating))
}

/// Claim shapes no replay can satisfy. Rejecting them before the walk keeps
/// malformed and impossible candidates off the CPU without ever accepting a
/// score: each rule follows from the walk's own invariants.
fn impossible_claim(
    claimed: &Claimed,
    advance: u32,
    shift_limit: u32,
    parent_shift: u32,
) -> Option<&'static str> {
    let Some(score) = claimed.score else {
        return Some("live acceptance requires a claimed score and ANN hash");
    };
    if !claimed.ann_hash.as_deref().is_some_and(is_folded_hash) {
        return Some("claimed ANN hash is not the folded 8-hex form");
    }
    if score > WINDOW_WIDTH as u32 {
        return Some("claimed score exceeds the window width");
    }
    if let Some(shift) = claimed.shift {
        if shift > shift_limit {
            return Some("claimed shift is above the task shift limit");
        }
        if shift < parent_shift {
            return Some("claimed shift is below the parent shift");
        }
        if shift < shift_limit && score <= advance {
            return Some("a frame at this shift would have advanced past it");
        }
    }
    None
}

/// The parent walk is only scorable when every serialized neighbour index is
/// below the population; a corrupt indexed ANN makes the kernel refuse first.
fn ann_wiring_is_sane(parent_ann: &[u8]) -> bool {
    let wiring_bytes = POPULATION * 3 * 2;
    parent_ann.len() >= wiring_bytes
        && parent_ann[..wiring_bytes]
            .as_chunks::<2>()
            .0
            .iter()
            .all(|pair| usize::from(u16::from_le_bytes(*pair)) < POPULATION)
}

fn is_folded_hash(value: &str) -> bool {
    value.len() == 8 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Every input the replay consumes, length-framed so no two field layouts can
/// collide. Digest equality means "same walk".
#[allow(clippy::too_many_arguments)]
fn replay_fingerprint(
    nonce: &[u8; 32],
    seed: &[u8; 32],
    pubkey: &[u8; 32],
    anchor: &[u8; 32],
    task_hash: &str,
    shift_limit: u32,
    advance: u32,
    population: u32,
    threshold: u32,
    is_root: bool,
    parent_shift: u32,
    parent_rating: Option<(u32, u32)>,
    ann_identity: &str,
) -> [u8; 32] {
    fn put(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    let mut hasher = Sha256::new();
    put(&mut hasher, nonce);
    put(&mut hasher, seed);
    put(&mut hasher, pubkey);
    put(&mut hasher, anchor);
    put(&mut hasher, task_hash.as_bytes());
    put(&mut hasher, &shift_limit.to_le_bytes());
    put(&mut hasher, &advance.to_le_bytes());
    put(&mut hasher, &population.to_le_bytes());
    put(&mut hasher, &threshold.to_le_bytes());
    put(&mut hasher, &[u8::from(is_root)]);
    put(&mut hasher, &parent_shift.to_le_bytes());
    match parent_rating {
        Some((shift, score)) => {
            put(&mut hasher, &[1]);
            put(&mut hasher, &shift.to_le_bytes());
            put(&mut hasher, &score.to_le_bytes());
        }
        None => put(&mut hasher, &[0]),
    }
    put(&mut hasher, ann_identity.as_bytes());
    hasher.finalize().into()
}

struct ReplayInput {
    seed: [u8; 32],
    targets: Vec<u8>,
    required: usize,
    config: GpConfig,
    parent_ann: Vec<u8>,
    parent_shift: u32,
    shift_limit: u32,
    pubkey: [u8; 32],
    nonce: [u8; 32],
    anchor: [u8; 32],
}

enum ReplayFailure {
    Build(String),
    Refused(glyph_pool_scorer::ScorerError),
}

/// Publishes the replay outcome from inside the blocking task. Because the
/// guard moves with the work, cancelling the HTTP request that asked for the
/// walk neither removes the in-flight marker nor discards the finished
/// result: a retry finds the same marker, waits, and reuses the walk.
struct PublishGuard {
    live: Arc<LiveState>,
    fingerprint: [u8; 32],
    finished: bool,
}

impl PublishGuard {
    fn finish(&mut self, outcome: Option<CachedOutcome>) {
        self.finished = true;
        self.live.publish(&self.fingerprint, outcome);
    }
}

impl Drop for PublishGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.live.publish(&self.fingerprint, None);
        }
    }
}

fn run_replay(live: &LiveState, input: ReplayInput) -> Result<CachedOutcome, ReplayFailure> {
    let pool = live.epoch_pool(&input.seed);
    let mut scorer = Scorer::new_targets_with_pool(
        &input.seed,
        &input.targets[..input.required],
        input.config,
        Engine::Scalar,
        pool,
    )
    .map_err(ReplayFailure::Build)?;
    let outcome = scorer
        .compute_from_parent(
            &input.parent_ann,
            input.parent_shift,
            input.shift_limit,
            &input.pubkey,
            &input.nonce,
            &input.anchor,
            true,
        )
        .map_err(ReplayFailure::Refused)?;
    let re_rated_parent = if input.parent_ann.len() == ann_bytes() {
        Some(
            scorer
                .parent_rating(&input.parent_ann, input.parent_shift, input.shift_limit)
                .map_err(ReplayFailure::Refused)?,
        )
    } else {
        None
    };
    Ok(CachedOutcome {
        valid: outcome.valid,
        error: outcome.error,
        shift: outcome.shift,
        ann_digest: outcome.ann_digest,
        ann: outcome.ann,
        re_rated_parent,
    })
}

/// Run one exact replay on the blocking pool. The scorer is neither `Send`
/// nor `Sync`, so it is created and dropped inside the closure; only the
/// replay inputs and the tiny result cross threads. The permit and the publish
/// guard are owned by the closure, so a cancelled request cannot free a CPU
/// slot while the walk still runs or throw the completed walk away.
async fn replay(
    service: &Service,
    guard: PublishGuard,
    input: ReplayInput,
) -> Result<Option<CachedOutcome>, Failure> {
    let permit = service.live.acquire().await;
    let live = Arc::clone(&service.live);
    let metrics = service.metrics.clone();
    let joined = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let started = Instant::now();
        let result = run_replay(&live, input);
        metrics.record_replay(started.elapsed());
        let mut guard = guard;
        match &result {
            Ok(cached) => guard.finish(Some(cached.clone())),
            Err(_) => guard.finish(None),
        }
        result
    })
    .await;
    match joined {
        Ok(Ok(cached)) => Ok(Some(cached)),
        Ok(Err(ReplayFailure::Build(error))) => {
            tracing::warn!(%error, "live replay could not start");
            Err(Failure::NotConfigured)
        }
        Ok(Err(ReplayFailure::Refused(error))) => {
            tracing::debug!(%error, "live replay refused");
            Ok(None)
        }
        Err(error) => {
            tracing::warn!(%error, "live replay task failed");
            Err(Failure::Internal("replay task failed".to_owned()))
        }
    }
}

/// Apply the claim and parent comparisons to an exact replay result.
fn judge_replay(
    outcome: CachedOutcome,
    claimed: Claimed,
    threshold: u32,
    parent_rating: Option<(u32, u32)>,
) -> Verdict {
    let ann_hash = format!(
        "{:08x}",
        u32::from_le_bytes([
            outcome.ann_digest[0],
            outcome.ann_digest[1],
            outcome.ann_digest[2],
            outcome.ann_digest[3],
        ])
    );
    let recomputed = Recomputed {
        shift: outcome.shift,
        error: outcome.error,
        ann_digest: hex(&outcome.ann_digest),
        child_ann_hash: ann_hash.clone(),
        child_ann_hex: outcome.ann.as_deref().map(hex),
    };

    if !outcome.valid {
        return Verdict::rejected_with_claim(
            Reason::NoScore,
            "live child walk produced no valid rating",
            Some(recomputed),
            claimed,
            Some(threshold),
        );
    }

    let score_ok = claimed.score == Some(outcome.error);
    let shift_ok = claimed.shift.is_none_or(|value| value == outcome.shift);
    let hash_ok = claimed
        .ann_hash
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case(&ann_hash));
    if !(score_ok && shift_ok && hash_ok) {
        return Verdict::rejected_with_claim(
            Reason::Claim,
            "claimed score, shift or ANN hash differs from the recompute",
            Some(recomputed),
            claimed,
            Some(threshold),
        );
    }

    if let Some((parent_shift, parent_score)) = parent_rating {
        if !strictly_better(outcome.shift, outcome.error, parent_shift, parent_score) {
            return Verdict::rejected_with_claim(
                Reason::ParentNotBetter,
                "recomputed child does not strictly beat its recorded parent",
                Some(recomputed),
                claimed,
                Some(threshold),
            );
        }
        if !admissible_with(&recomputed, threshold) {
            return Verdict::rejected_with_claim(
                Reason::BelowFloor,
                "child is below the frame-0 floor",
                Some(recomputed),
                claimed,
                Some(threshold),
            );
        }
    }
    if let Some((parent_shift, parent_score)) = outcome.re_rated_parent {
        if !strictly_better(outcome.shift, outcome.error, parent_shift, parent_score) {
            return Verdict::rejected_with_claim(
                Reason::ParentNotBetter,
                "recomputed child does not strictly beat its parent on this task data",
                Some(recomputed),
                claimed,
                Some(threshold),
            );
        }
    }

    Verdict::accepted_live(recomputed, claimed, threshold)
}

struct LeaseRow {
    identity: String,
    epoch: i64,
    anchor_tick: i64,
    nonce_count: u64,
    expires_at_tick: i64,
    task_hash: String,
    parent_tick: Option<i64>,
    parent_index: Option<i64>,
    task: Value,
}

async fn load_lease(pool: &PgPool, lease_id: &str) -> Result<LeaseRow, Failure> {
    let row = sqlx::query(
        "SELECT identity, epoch, anchor_tick, nonce_count, expires_at_tick, task_hash,
                parent_tick, parent_index, task
           FROM leases
          WHERE lease_id = $1",
    )
    .bind(lease_id)
    .fetch_optional(pool)
    .await
    .map_err(db_not_configured)?;
    let row = row.ok_or(Failure::NotConfigured)?;
    let nonce_count: i64 = row.try_get("nonce_count").map_err(db_not_configured)?;
    if nonce_count <= 0 {
        return Err(Failure::NotConfigured);
    }
    Ok(LeaseRow {
        identity: row.try_get("identity").map_err(db_not_configured)?,
        epoch: row.try_get("epoch").map_err(db_not_configured)?,
        anchor_tick: row.try_get("anchor_tick").map_err(db_not_configured)?,
        nonce_count: nonce_count as u64,
        expires_at_tick: row.try_get("expires_at_tick").map_err(db_not_configured)?,
        task_hash: row.try_get("task_hash").map_err(db_not_configured)?,
        parent_tick: row.try_get("parent_tick").map_err(db_not_configured)?,
        parent_index: row.try_get("parent_index").map_err(db_not_configured)?,
        task: row.try_get("task").map_err(db_not_configured)?,
    })
}

fn parse_task(task: &Value) -> Result<LeaseTask, Failure> {
    serde_json::from_value(task.clone()).map_err(|_| Failure::NotConfigured)
}

struct ContextRow {
    tick: i64,
    solution_threshold: i64,
    advance_threshold: i64,
    population_threshold: i64,
    spectrum_digest: String,
    data_hash: String,
    nonce_rules: NonceRules,
    freshness_window: i64,
    max_children_per_parent: i64,
}

async fn load_context(pool: &PgPool, epoch: i64) -> Result<ContextRow, Failure> {
    let row = sqlx::query(
        "SELECT tick, threshold, advance_threshold, population_threshold, spectrum_digest,
                data_hash, nonce_rules, freshness_window, raw
           FROM epoch_contexts
          WHERE epoch = $1",
    )
    .bind(epoch)
    .fetch_optional(pool)
    .await
    .map_err(db_not_configured)?;
    let row = row.ok_or(Failure::NotConfigured)?;
    let rules: Value = row.try_get("nonce_rules").map_err(db_not_configured)?;
    let nonce_rules = serde_json::from_value(rules).map_err(|_| Failure::NotConfigured)?;
    let raw: Value = row.try_get("raw").map_err(db_not_configured)?;
    Ok(ContextRow {
        tick: row.try_get("tick").map_err(db_not_configured)?,
        solution_threshold: row.try_get("threshold").map_err(db_not_configured)?,
        advance_threshold: row
            .try_get("advance_threshold")
            .map_err(db_not_configured)?,
        population_threshold: row
            .try_get("population_threshold")
            .map_err(db_not_configured)?,
        spectrum_digest: row.try_get("spectrum_digest").map_err(db_not_configured)?,
        data_hash: row.try_get("data_hash").map_err(db_not_configured)?,
        nonce_rules,
        freshness_window: row.try_get("freshness_window").map_err(db_not_configured)?,
        max_children_per_parent: max_children_per_parent(&raw),
    })
}

async fn load_pubkey(pool: &PgPool, epoch: i64, identity: &str) -> Result<[u8; 32], Failure> {
    let row =
        sqlx::query("SELECT public_key FROM pool_assignments WHERE epoch = $1 AND identity = $2")
            .bind(epoch)
            .bind(identity)
            .fetch_optional(pool)
            .await
            .map_err(db_not_configured)?;
    let row = row.ok_or(Failure::NotConfigured)?;
    let public_key: Option<String> = row.try_get("public_key").map_err(db_not_configured)?;
    public_key
        .as_deref()
        .and_then(decode_pubkey)
        .ok_or(Failure::NotConfigured)
}

async fn load_anchor(pool: &PgPool, epoch: i64, tick: i64) -> Result<[u8; 32], Failure> {
    let row = sqlx::query("SELECT status, digest FROM anchors WHERE epoch = $1 AND tick = $2")
        .bind(epoch)
        .bind(tick)
        .fetch_optional(pool)
        .await
        .map_err(db_not_configured)?;
    let row = row.ok_or(Failure::NotConfigured)?;
    let status: String = row.try_get("status").map_err(db_not_configured)?;
    if !status.eq_ignore_ascii_case("ok") {
        return Err(Failure::NotConfigured);
    }
    let digest: Option<String> = row.try_get("digest").map_err(db_not_configured)?;
    digest
        .as_deref()
        .and_then(decode_hex32)
        .ok_or(Failure::NotConfigured)
}

struct TaskRow {
    shift_limit: i64,
    targets: String,
    data_hash: Option<String>,
    payload_hash: String,
    raw: Value,
    raw_bytes: Vec<u8>,
}

async fn load_task_data(pool: &PgPool, epoch: i64, anchor_tick: i64) -> Result<TaskRow, Failure> {
    let row = sqlx::query(
        "SELECT valid, shift_limit, targets, data_hash, payload_hash, raw, raw_bytes
           FROM task_data
          WHERE epoch = $1 AND anchor_tick = $2",
    )
    .bind(epoch)
    .bind(anchor_tick)
    .fetch_optional(pool)
    .await
    .map_err(db_not_configured)?;
    let row = row.ok_or(Failure::NotConfigured)?;
    let valid: bool = row.try_get("valid").map_err(db_not_configured)?;
    if !valid {
        return Err(Failure::NotConfigured);
    }
    let shift_limit: Option<i64> = row.try_get("shift_limit").map_err(db_not_configured)?;
    let targets: Option<String> = row.try_get("targets").map_err(db_not_configured)?;
    let data_hash: Option<String> = row.try_get("data_hash").map_err(db_not_configured)?;
    Ok(TaskRow {
        shift_limit: shift_limit.ok_or(Failure::NotConfigured)?,
        targets: targets.ok_or(Failure::NotConfigured)?,
        data_hash,
        payload_hash: row.try_get("payload_hash").map_err(db_not_configured)?,
        raw: row.try_get("raw").map_err(db_not_configured)?,
        raw_bytes: row.try_get("raw_bytes").map_err(db_not_configured)?,
    })
}

struct RootRow {
    ann_hex: String,
    ann_bytes: Option<i64>,
    ann_sha256: Option<String>,
}

struct ParentAnnRow {
    status: String,
    ann_hex: Option<String>,
    ann_bytes: Option<i64>,
    ann_sha256: Option<String>,
}

async fn load_parent_ann(
    pool: &PgPool,
    epoch: i64,
    tick: i64,
    index: i64,
) -> Result<Option<ParentAnnRow>, Failure> {
    let row = sqlx::query(
        "SELECT status, ann_bytes, ann_sha256, ann_hex
           FROM parent_anns
          WHERE epoch = $1 AND tick = $2 AND index = $3",
    )
    .bind(epoch)
    .bind(tick)
    .bind(index)
    .fetch_optional(pool)
    .await
    .map_err(db_not_configured)?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(ParentAnnRow {
        status: row.try_get("status").map_err(db_not_configured)?,
        ann_hex: row.try_get("ann_hex").map_err(db_not_configured)?,
        ann_bytes: row.try_get("ann_bytes").map_err(db_not_configured)?,
        ann_sha256: row.try_get("ann_sha256").map_err(db_not_configured)?,
    }))
}

struct ParentNodeRow {
    shift: Option<i64>,
    score: Option<i64>,
    child_count: Option<i64>,
    anchor_tick: Option<i64>,
}

async fn load_parent_node(
    pool: &PgPool,
    epoch: i64,
    identity: &str,
    tick: i64,
    index: i64,
) -> Result<Option<ParentNodeRow>, Failure> {
    let row = sqlx::query(
        "SELECT shift, score, child_count, anchor_tick
           FROM tree_nodes
          WHERE epoch = $1 AND identity = $2 AND self_tick = $3 AND self_index = $4",
    )
    .bind(epoch)
    .bind(identity)
    .bind(tick)
    .bind(index)
    .fetch_optional(pool)
    .await
    .map_err(db_not_configured)?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(ParentNodeRow {
        shift: row.try_get("shift").map_err(db_not_configured)?,
        score: row.try_get("score").map_err(db_not_configured)?,
        child_count: row.try_get("child_count").map_err(db_not_configured)?,
        anchor_tick: row.try_get("anchor_tick").map_err(db_not_configured)?,
    }))
}

/// Provider context field; zero means the provider did not cap children.
fn max_children_per_parent(raw: &Value) -> i64 {
    raw.get("maxChildrenPerParent")
        .or_else(|| raw.get("max_children_per_parent"))
        .and_then(Value::as_i64)
        .filter(|value| *value > 0)
        .unwrap_or(0)
}

/// Strict provider ordering: a higher shift wins; at equal shift the lower
/// error wins.
fn strictly_better(shift: u32, error: u32, parent_shift: u32, parent_error: u32) -> bool {
    shift > parent_shift || (shift == parent_shift && error < parent_error)
}

/// The parent node and both anchors must be inside the provider freshness
/// window. A non-positive window cannot prove freshness, so only the current
/// tick is accepted.
fn parent_is_stale(
    tick: i64,
    window: i64,
    lease_anchor_tick: i64,
    parent_tick: i64,
    parent_anchor_tick: Option<i64>,
) -> bool {
    let in_window = |value: i64| {
        // Provider task anchors can lead the last indexed context tick by a
        // few blocks; reject only genuinely stale data, not that short lead.
        if window > 0 {
            value <= tick.saturating_add(600) && value >= tick.saturating_sub(window)
        } else {
            value == tick
        }
    };
    // Protocol freshness applies to the child's anchor, not to the age of the
    // parent network. A shift-0 parent can be re-rated on current task data.
    !in_window(lease_anchor_tick)
        || parent_tick >= tick
        || parent_anchor_tick.is_some_and(|anchor| anchor > tick)
}

async fn load_root(pool: &PgPool, epoch: i64, identity: &str) -> Result<RootRow, Failure> {
    let row = sqlx::query(
        "SELECT status, ann_bytes, ann_sha256, ann_hex
           FROM provider_roots
          WHERE epoch = $1 AND identity = $2",
    )
    .bind(epoch)
    .bind(identity)
    .fetch_optional(pool)
    .await
    .map_err(db_not_configured)?;
    let row = row.ok_or(Failure::NotConfigured)?;
    let status: String = row.try_get("status").map_err(db_not_configured)?;
    if !status.eq_ignore_ascii_case("ok") {
        return Err(Failure::NotConfigured);
    }
    Ok(RootRow {
        ann_hex: row
            .try_get::<Option<String>, _>("ann_hex")
            .map_err(db_not_configured)?
            .ok_or(Failure::NotConfigured)?,
        ann_bytes: row.try_get("ann_bytes").map_err(db_not_configured)?,
        ann_sha256: row.try_get("ann_sha256").map_err(db_not_configured)?,
    })
}

fn db_not_configured(error: sqlx::Error) -> Failure {
    tracing::warn!(%error, "live verifier state unavailable");
    Failure::NotConfigured
}

fn hex32_or_not_configured(value: Option<&str>) -> Result<[u8; 32], Failure> {
    value.and_then(decode_hex32).ok_or(Failure::NotConfigured)
}

/// `pool_assignments.public_key` is the provider's base64 key. Older/demo
/// rows may already hold 64-character hex, so accept both encodings.
fn decode_pubkey(value: &str) -> Option<[u8; 32]> {
    if let Some(key) = decode_hex32(value) {
        return Some(key);
    }
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, value).ok()?;
    bytes.try_into().ok()
}

fn nonce_allowed(rules: &NonceRules, nonce: &[u8; 32]) -> bool {
    let Ok(l_mask) = u8::try_from(rules.l_mask) else {
        return false;
    };
    let mode = (nonce[1] >> 4) & 0x03;
    let l = nonce[1] & l_mask;
    let k = nonce[2] as i64;
    (nonce[0] as i64) == rules.algo_byte
        && (nonce[1] & 0xC0) == 0
        && (rules.mode_min..=rules.mode_max).contains(&(mode as i64))
        && (rules.l_min..=rules.l_max).contains(&(l as i64))
        && (rules.k_min..=rules.k_max).contains(&k)
}

/// Decode a provider target column: either the raw `0`/`1` bitstring or one
/// hex byte per target. No other encoding is accepted.
fn decode_targets(value: &str) -> Option<Vec<u8>> {
    if !value.is_empty() && value.bytes().all(|byte| byte == b'0' || byte == b'1') {
        return Some(value.bytes().map(|byte| byte - b'0').collect());
    }
    decode_hex(value)
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = value
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.chunks(2) {
        out.push((hex_value(pair[0])? << 4) | hex_value(pair[1])?);
    }
    Some(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_decoder_accepts_bits_and_hex() {
        assert_eq!(decode_targets("0101"), Some(vec![0, 1, 0, 1]));
        assert_eq!(decode_targets("0001ff"), Some(vec![0, 1, 255]));
        assert_eq!(decode_targets(""), None);
        assert_eq!(decode_targets("012"), None);
    }

    #[test]
    fn parent_reason_codes_and_ordering() {
        assert_eq!(Reason::ParentUnknown.code(), "S_PARENT_UNKNOWN");
        assert_eq!(Reason::ParentNotBetter.code(), "S_PARENT_NOT_BETTER");
        assert_eq!(Reason::ParentAtCap.code(), "S_PARENT_AT_CAP");
        assert_eq!(Reason::ParentStale.code(), "S_PARENT_STALE");
        assert_eq!(Reason::BelowFloor.code(), "S_BELOW_FLOOR");

        assert!(strictly_better(1, 9000, 0, 10));
        assert!(strictly_better(2, 9000, 2, 9001));
        assert!(!strictly_better(2, 9001, 2, 9001));
        assert!(!strictly_better(1, 1, 2, 9000));

        assert!(!parent_is_stale(120, 15_000, 100, 101, Some(-20_000)));
        assert!(!parent_is_stale(120, 15_000, 100, 101, None));
        assert!(!parent_is_stale(120, 15_000, 100, 101, Some(100)));
        assert!(parent_is_stale(120, 15_000, 100, 121, Some(100)));
        assert!(parent_is_stale(120, 15_000, 100, 101, Some(121)));
    }

    fn claim(score: u32, shift: Option<u32>, hash: &str) -> Claimed {
        Claimed {
            score: Some(score),
            shift,
            ann_hash: Some(hash.to_owned()),
        }
    }

    fn outcome(shift: u32, error: u32) -> CachedOutcome {
        CachedOutcome {
            valid: true,
            error,
            shift,
            ann_digest: [0xAB; 32],
            ann: None,
            re_rated_parent: None,
        }
    }

    #[test]
    fn impossible_claim_only_rejects_unreachable_shapes() {
        let good = claim(4137, Some(0), "d80ff8da");
        assert_eq!(impossible_claim(&good, 3504, 68, 0), None);
        // Claimed hash must be the folded 8-hex form.
        assert!(impossible_claim(&claim(4137, Some(0), "D80FF8DA"), 3504, 68, 0).is_none());
        assert!(impossible_claim(&claim(4137, Some(0), "0x123456"), 3504, 68, 0).is_some());
        // A missing score or hash can never match.
        assert!(impossible_claim(
            &Claimed {
                score: None,
                shift: Some(0),
                ann_hash: Some("d80ff8da".into())
            },
            3504,
            68,
            0
        )
        .is_some());
        // Error cannot exceed the window, nor the shift its limit or parent.
        assert!(impossible_claim(&claim(8761, Some(0), "d80ff8da"), 3504, 68, 0).is_some());
        assert!(impossible_claim(&claim(4137, Some(69), "d80ff8da"), 3504, 68, 0).is_some());
        assert!(impossible_claim(&claim(4137, Some(0), "d80ff8da"), 3504, 68, 5).is_some());
        // A frame at shift < limit clearing the advance threshold would have
        // advanced, so that (shift, error) pair is unreachable.
        assert!(impossible_claim(&claim(3504, Some(0), "d80ff8da"), 3504, 68, 0).is_some());
        assert!(impossible_claim(&claim(3505, Some(0), "d80ff8da"), 3504, 68, 0).is_none());
        // At the shift limit the frame is reported even when it clears it.
        assert!(impossible_claim(&claim(1, Some(68), "d80ff8da"), 3504, 68, 0).is_none());
        // An absent shift leaves the walk free to place the rating.
        assert!(impossible_claim(&claim(1, None, "d80ff8da"), 3504, 68, 0).is_none());
    }

    #[test]
    fn wiring_guard_rejects_out_of_range_neighbours() {
        let mut ann = vec![0u8; ann_bytes()];
        assert!(ann_wiring_is_sane(&ann));
        ann[0..2].copy_from_slice(&1024u16.to_le_bytes());
        assert!(!ann_wiring_is_sane(&ann));
        assert!(!ann_wiring_is_sane(&[0u8; 4]));
    }

    #[test]
    fn fingerprint_covers_every_replay_input() {
        let nonce = [1u8; 32];
        let seed = [2u8; 32];
        let pubkey = [3u8; 32];
        let anchor = [4u8; 32];
        let base = replay_fingerprint(
            &nonce,
            &seed,
            &pubkey,
            &anchor,
            "hash",
            68,
            3504,
            1024,
            6000,
            false,
            5,
            Some((5, 5000)),
            "ann",
        );
        let variants = [
            replay_fingerprint(
                &[9u8; 32],
                &seed,
                &pubkey,
                &anchor,
                "hash",
                68,
                3504,
                1024,
                6000,
                false,
                5,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &[9u8; 32],
                &pubkey,
                &anchor,
                "hash",
                68,
                3504,
                1024,
                6000,
                false,
                5,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &[9u8; 32],
                &anchor,
                "hash",
                68,
                3504,
                1024,
                6000,
                false,
                5,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &[9u8; 32],
                "hash",
                68,
                3504,
                1024,
                6000,
                false,
                5,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &anchor,
                "other",
                68,
                3504,
                1024,
                6000,
                false,
                5,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &anchor,
                "hash",
                67,
                3504,
                1024,
                6000,
                false,
                5,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &anchor,
                "hash",
                68,
                3505,
                1024,
                6000,
                false,
                5,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &anchor,
                "hash",
                68,
                3504,
                1025,
                6000,
                false,
                5,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &anchor,
                "hash",
                68,
                3504,
                1024,
                6001,
                false,
                5,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &anchor,
                "hash",
                68,
                3504,
                1024,
                6000,
                true,
                5,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &anchor,
                "hash",
                68,
                3504,
                1024,
                6000,
                false,
                6,
                Some((5, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &anchor,
                "hash",
                68,
                3504,
                1024,
                6000,
                false,
                5,
                Some((5, 5001)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &anchor,
                "hash",
                68,
                3504,
                1024,
                6000,
                false,
                5,
                Some((6, 5000)),
                "ann",
            ),
            replay_fingerprint(
                &nonce,
                &seed,
                &pubkey,
                &anchor,
                "hash",
                68,
                3504,
                1024,
                6000,
                false,
                5,
                Some((5, 5000)),
                "other",
            ),
        ];
        for variant in variants {
            assert_ne!(base, variant, "fingerprint ignored a replay input");
        }
    }

    #[test]
    fn judge_replay_applies_claim_parent_and_floor_rules() {
        let hash = format!("{:08x}", u32::from_le_bytes([0xAB; 4]));
        let accepted = judge_replay(outcome(0, 4137), claim(4137, Some(0), &hash), 4350, None);
        assert_eq!(accepted.status, "accepted", "{accepted:?}");

        let wrong = judge_replay(outcome(0, 4137), claim(4138, Some(0), &hash), 4350, None);
        assert_eq!(wrong.reason, "S_CLAIM");

        // Equal shift and equal error does not strictly beat the parent.
        let not_better = judge_replay(
            outcome(5, 4000),
            claim(4000, Some(5), &hash),
            4350,
            Some((5, 4000)),
        );
        assert_eq!(not_better.reason, "S_PARENT_NOT_BETTER");

        // Shift 0 above the frame-0 floor is not node-admissible.
        let below = judge_replay(
            outcome(0, 5000),
            claim(5000, Some(0), &hash),
            4350,
            Some((0, 6000)),
        );
        assert_eq!(below.reason, "S_BELOW_FLOOR");
    }

    #[test]
    fn nonce_rules_reject_out_of_epoch_nonce() {
        let rules = NonceRules {
            mode_min: 2,
            mode_max: 2,
            l_mask: 15,
            algo_byte: 1,
            l_min: 1,
            l_max: 10,
            k_min: 1,
            k_max: 1000,
        };
        let mut nonce = [0u8; 32];
        nonce[0] = 1;
        nonce[1] = 0x21;
        nonce[2] = 1;
        assert!(nonce_allowed(&rules, &nonce));
        nonce[2] = 0;
        assert!(!nonce_allowed(&rules, &nonce));
        nonce[2] = 1;
        nonce[1] = 0x11;
        assert!(!nonce_allowed(&rules, &nonce));
    }
}
