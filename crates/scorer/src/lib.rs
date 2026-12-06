//! Safe Rust wrapper around the vendored bpp9000 scoring kernel.
//!
//! The kernel is a deterministic replay of the provider's reference walk: the
//! epoch pool is bound once per [`Scorer`], and every compute call takes only
//! public candidate material. A [`Scorer`] is not `Sync`: the walk mutates
//! engine state, so callers create one scorer per worker.

use std::ffi::c_void;
use std::fmt;
use std::marker::PhantomData;
use std::ptr::NonNull;
use std::sync::Arc;

mod ffi {
    use super::GpConfig;

    #[repr(C)]
    pub struct GpScorer {
        _private: [u8; 0],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct GpResult {
        pub status: u32,
        pub reason: u32,
        pub error: u32,
        pub shift: u32,
        pub valid: u32,
        pub ann_len: u32,
        pub ann_digest: [u8; 32],
    }

    extern "C" {
        #[allow(clippy::too_many_arguments)]
        pub fn gp_scorer_new(
            seed: *const u8,
            task: *const u8,
            task_len: usize,
            config: *const GpConfig,
            engine_kind: i32,
            pool: *const u8,
            pool_len: usize,
            error: *mut std::ffi::c_char,
            error_len: usize,
        ) -> *mut GpScorer;
        pub fn gp_pool_bytes() -> u32;
        pub fn gp_pool_build(seed: *const u8, pool: *mut u8, pool_len: usize) -> u32;
        pub fn gp_scorer_free(handle: *mut GpScorer);
        pub fn gp_scorer_load_targets(
            handle: *mut GpScorer,
            targets: *const u8,
            count: usize,
        ) -> u32;
        pub fn gp_scorer_kernel(handle: *const GpScorer) -> i32;
        pub fn gp_scorer_ann_size() -> u32;
        pub fn gp_scorer_score(
            handle: *mut GpScorer,
            pubkey: *const u8,
            nonce: *const u8,
            ann_out: *mut u8,
            ann_cap: usize,
            result: *mut GpResult,
        ) -> u32;
        pub fn gp_scorer_score_from_parent(
            handle: *mut GpScorer,
            parent_ann: *const u8,
            parent_len: usize,
            parent_shift: u32,
            limit: u32,
            pubkey: *const u8,
            nonce: *const u8,
            anchor: *const u8,
            ann_out: *mut u8,
            ann_cap: usize,
            result: *mut GpResult,
        ) -> u32;
        pub fn gp_scorer_parent_rating(
            handle: *mut GpScorer,
            parent_ann: *const u8,
            parent_len: usize,
            parent_shift: u32,
            limit: u32,
            result: *mut GpResult,
        ) -> u32;
        pub fn gp_scorer_root(
            handle: *mut GpScorer,
            pubkey: *const u8,
            ann_out: *mut u8,
            digest_out: *mut u8,
        ) -> u32;
        pub fn gp_scorer_root_digest_population(
            handle: *mut GpScorer,
            pubkey: *const u8,
            population: u32,
            digest_out: *mut u8,
        ) -> u32;
        pub fn gp_scorer_is_canonical(nonce: *const u8, ant: i32) -> u32;
        pub fn gp_k12(data: *const u8, len: usize, out32: *mut u8) -> u32;
        pub fn gp_ann_digest(ann: *const u8, len: usize, out32: *mut u8) -> u32;
        pub fn gp_avx2_available() -> i32;
    }
}

pub use ffi::GpResult;

const STATUS_OK: u32 = 0;
const STATUS_ARGUMENT: u32 = 1;
const STATUS_CONFIG: u32 = 2;
const STATUS_TASK: u32 = 3;
const STATUS_NONCE: u32 = 4;
const STATUS_PARENT: u32 = 5;
const STATUS_TIMEOUT: u32 = 6;

/// Build parameters for the production network. The kernel compiles one
/// production layout; these values are validated, not substituted.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GpConfig {
    pub advance_threshold: u32,
    pub population: u32,
    pub solution_threshold: u32,
    pub shift_limit: u32,
}

impl GpConfig {
    /// Production parameters observed on the live network on 2026-12-05. The
    /// build's advance threshold is fixed; the solution floor is epoch state
    /// and does not affect the score.
    pub const fn production() -> Self {
        Self {
            advance_threshold: 3504,
            population: 1024,
            solution_threshold: 4350,
            shift_limit: 168,
        }
    }
}

/// Which tick kernel to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// Scalar reference oracle.
    Scalar,
    /// AVX2 kernel; must equal the scalar rating and ANN.
    Avx2,
}

impl Engine {
    fn ffi(self) -> i32 {
        match self {
            Engine::Scalar => 1,
            Engine::Avx2 => 2,
        }
    }
}

/// Errors raised before or while a walk can produce a rating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScorerError {
    InvalidArgument,
    InvalidConfig,
    TaskRejected,
    NonCanonicalNonce,
    InvalidParent,
    Timeout,
}

impl ScorerError {
    fn from_status(status: u32) -> Option<Self> {
        match status {
            STATUS_OK => None,
            STATUS_ARGUMENT => Some(Self::InvalidArgument),
            STATUS_CONFIG => Some(Self::InvalidConfig),
            STATUS_TASK => Some(Self::TaskRejected),
            STATUS_NONCE => Some(Self::NonCanonicalNonce),
            STATUS_PARENT => Some(Self::InvalidParent),
            STATUS_TIMEOUT => Some(Self::Timeout),
            _ => Some(Self::InvalidArgument),
        }
    }

    /// Stable reason code used by the verifier verdict mapping.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::InvalidArgument => "S_SCHEMA",
            Self::InvalidConfig => "S_PARAMS_UNKNOWN",
            Self::TaskRejected => "S_TASKDATA",
            Self::NonCanonicalNonce => "S_NONCE",
            Self::InvalidParent => "S_ANN",
            Self::Timeout => "S_NO_SCORE",
        }
    }
}

impl fmt::Display for ScorerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for ScorerError {}

/// A walk result: the rating and the identity of the network that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub valid: bool,
    pub error: u32,
    pub shift: u32,
    pub ann_digest: [u8; 32],
    /// Present only when the caller asked for the bytes.
    pub ann: Option<Vec<u8>>,
}

impl Outcome {
    /// The node folds the first 32 bits of `K12(childANN)` into consensus.
    pub fn child_ann_hash(&self) -> u32 {
        u32::from_le_bytes([
            self.ann_digest[0],
            self.ann_digest[1],
            self.ann_digest[2],
            self.ann_digest[3],
        ])
    }
}

/// An initialised scoring context: one epoch pool plus the task targets.
pub struct Scorer {
    handle: NonNull<ffi::GpScorer>,
    ann_size: usize,
    config: GpConfig,
    /// Keeps a caller-supplied epoch pool alive for as long as the engine
    /// points into it. `None` means the engine owns its own copy.
    _pool: Option<Arc<Vec<u8>>>,
    _not_sync: PhantomData<*mut c_void>,
}

impl Scorer {
    /// Create a scorer from a 32-byte epoch seed and a complete task file.
    ///
    /// The kernel verifies the task header and the K12 hash of the scored data
    /// block; a mismatch is rejected before any walk.
    pub fn new(
        seed: &[u8; 32],
        task: &[u8],
        config: GpConfig,
        engine: Engine,
    ) -> Result<Self, String> {
        Self::create(seed, Some(task), config, engine, None)
    }

    /// Create a scorer from a 32-byte seed and target bytes only.
    ///
    /// The verifier's live path has the provider's target column, not the
    /// serialized task file. Each byte is one target (0..=2); the kernel pads
    /// the remaining sequence positions with zero. Length and value checks are
    /// the caller's responsibility: the task hash and target count are bound
    /// against trusted indexed state before this point.
    pub fn new_targets(
        seed: &[u8; 32],
        targets: &[u8],
        config: GpConfig,
        engine: Engine,
    ) -> Result<Self, String> {
        Self::create(seed, None, config, engine, None).and_then(|mut scorer| {
            scorer.load_targets(targets)?;
            Ok(scorer)
        })
    }

    /// Like [`Scorer::new_targets`], but binds a process-wide epoch pool built
    /// by [`pool_bytes`] from the same seed. The engine reads it read-only, so
    /// many scorers can share one 536 MB pool instead of building their own.
    pub fn new_targets_with_pool(
        seed: &[u8; 32],
        targets: &[u8],
        config: GpConfig,
        engine: Engine,
        pool: Arc<Vec<u8>>,
    ) -> Result<Self, String> {
        Self::create(seed, None, config, engine, Some(pool)).and_then(|mut scorer| {
            scorer.load_targets(targets)?;
            Ok(scorer)
        })
    }

    /// Like [`Scorer::new`], but binds a shared epoch pool.
    pub fn new_with_pool(
        seed: &[u8; 32],
        task: &[u8],
        config: GpConfig,
        engine: Engine,
        pool: Arc<Vec<u8>>,
    ) -> Result<Self, String> {
        Self::create(seed, Some(task), config, engine, Some(pool))
    }

    fn create(
        seed: &[u8; 32],
        task: Option<&[u8]>,
        config: GpConfig,
        engine: Engine,
        pool: Option<Arc<Vec<u8>>>,
    ) -> Result<Self, String> {
        if let Some(pool) = pool.as_deref() {
            if pool.len() != pool_bytes() {
                return Err("epoch pool has the wrong length".to_owned());
            }
        }
        let mut error = [0i8; 256];
        let (task_ptr, task_len) = match task {
            Some(bytes) => (bytes.as_ptr(), bytes.len()),
            None => (std::ptr::null(), 0),
        };
        let (pool_ptr, pool_len) = match pool.as_deref() {
            Some(bytes) => (bytes.as_ptr(), bytes.len()),
            None => (std::ptr::null(), 0),
        };
        let handle = unsafe {
            ffi::gp_scorer_new(
                seed.as_ptr(),
                task_ptr,
                task_len,
                &config,
                engine.ffi(),
                pool_ptr,
                pool_len,
                error.as_mut_ptr(),
                error.len(),
            )
        };
        let handle = NonNull::new(handle).ok_or_else(|| c_error(&error))?;
        Ok(Self {
            handle,
            ann_size: unsafe { ffi::gp_scorer_ann_size() } as usize,
            config,
            _pool: pool,
            _not_sync: PhantomData,
        })
    }

    fn load_targets(&mut self, targets: &[u8]) -> Result<(), String> {
        let status = unsafe {
            ffi::gp_scorer_load_targets(self.handle.as_ptr(), targets.as_ptr(), targets.len())
        };
        if status != STATUS_OK {
            return Err("native scorer rejected the target bytes".to_owned());
        }
        Ok(())
    }

    pub fn ann_size(&self) -> usize {
        self.ann_size
    }

    pub fn config(&self) -> GpConfig {
        self.config
    }

    /// 1 = scalar, 2 = AVX2 (the engine falls back to scalar if unsupported).
    pub fn kernel(&self) -> i32 {
        unsafe { ffi::gp_scorer_kernel(self.handle.as_ptr()) }
    }

    pub fn avx2_available() -> bool {
        unsafe { ffi::gp_avx2_available() != 0 }
    }

    /// Root network of an identity: the depth-0 parent of its tree.
    pub fn derive_root(&self, pubkey: &[u8; 32], include_ann: bool) -> (Vec<u8>, [u8; 32]) {
        let mut ann = vec![0u8; if include_ann { self.ann_size } else { 0 }];
        let mut digest = [0u8; 32];
        let status = unsafe {
            ffi::gp_scorer_root(
                self.handle.as_ptr(),
                pubkey.as_ptr(),
                if include_ann {
                    ann.as_mut_ptr()
                } else {
                    std::ptr::null_mut()
                },
                digest.as_mut_ptr(),
            )
        };
        debug_assert_eq!(status, STATUS_OK);
        (ann, digest)
    }

    /// Root LUT digest at an arbitrary population (used to replay the P=64
    /// root vectors). Independent of the task file.
    pub fn root_lut_digest(&self, pubkey: &[u8; 32], population: u32) -> Option<[u8; 32]> {
        let mut digest = [0u8; 32];
        let status = unsafe {
            ffi::gp_scorer_root_digest_population(
                self.handle.as_ptr(),
                pubkey.as_ptr(),
                population,
                digest.as_mut_ptr(),
            )
        };
        (status == STATUS_OK).then_some(digest)
    }

    /// Standalone walk: root from the pubkey, K = 0. The nonce is used as
    /// given (call [`is_canonical_nonce`] to apply the node's admission rules).
    pub fn compute_standalone(
        &mut self,
        pubkey: &[u8; 32],
        nonce: &[u8; 32],
        include_ann: bool,
    ) -> Result<Outcome, ScorerError> {
        let handle = self.handle.as_ptr();
        self.run(
            |ann_out, cap, result| unsafe {
                ffi::gp_scorer_score(
                    handle,
                    pubkey.as_ptr(),
                    nonce.as_ptr(),
                    ann_out,
                    cap,
                    result,
                )
            },
            include_ann,
        )
    }

    /// Ant walk: inherit the parent network and shift, walk with the child's
    /// seeds, and stop at `limit` (the last frame with loaded targets).
    #[allow(clippy::too_many_arguments)]
    pub fn compute_from_parent(
        &mut self,
        parent_ann: &[u8],
        parent_shift: u32,
        limit: u32,
        pubkey: &[u8; 32],
        nonce: &[u8; 32],
        anchor: &[u8; 32],
        include_ann: bool,
    ) -> Result<Outcome, ScorerError> {
        self.run_from_parent(
            parent_ann,
            parent_shift,
            limit,
            pubkey,
            nonce,
            anchor,
            include_ann,
        )
    }

    pub fn parent_rating(
        &mut self,
        parent_ann: &[u8],
        parent_shift: u32,
        limit: u32,
    ) -> Result<(u32, u32), ScorerError> {
        if parent_ann.len() != ann_bytes() {
            return Err(ScorerError::InvalidParent);
        }
        let mut result: GpResult = unsafe { std::mem::zeroed() };
        let code = unsafe {
            ffi::gp_scorer_parent_rating(
                self.handle.as_ptr(),
                parent_ann.as_ptr(),
                parent_ann.len(),
                parent_shift,
                limit,
                &mut result,
            )
        };
        ScorerError::from_status(code).map_or(Ok((result.shift, result.error)), Err)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_from_parent(
        &mut self,
        parent_ann: &[u8],
        parent_shift: u32,
        limit: u32,
        pubkey: &[u8; 32],
        nonce: &[u8; 32],
        anchor: &[u8; 32],
        include_ann: bool,
    ) -> Result<Outcome, ScorerError> {
        let handle = self.handle.as_ptr();
        self.run(
            |ann_out, cap, result| unsafe {
                ffi::gp_scorer_score_from_parent(
                    handle,
                    parent_ann.as_ptr(),
                    parent_ann.len(),
                    parent_shift,
                    limit,
                    pubkey.as_ptr(),
                    nonce.as_ptr(),
                    anchor.as_ptr(),
                    ann_out,
                    cap,
                    result,
                )
            },
            include_ann,
        )
    }

    fn run(
        &mut self,
        call: impl FnOnce(*mut u8, usize, *mut ffi::GpResult) -> u32,
        include_ann: bool,
    ) -> Result<Outcome, ScorerError> {
        let mut ann = vec![0u8; if include_ann { self.ann_size } else { 0 }];
        let mut result = ffi::GpResult::default();
        let status = call(
            if include_ann {
                ann.as_mut_ptr()
            } else {
                std::ptr::null_mut()
            },
            ann.len(),
            &mut result,
        );
        if status != STATUS_OK {
            return Err(ScorerError::from_status(status).unwrap_or(ScorerError::InvalidArgument));
        }
        Ok(Outcome {
            valid: result.valid != 0,
            error: result.error,
            shift: result.shift,
            ann_digest: result.ann_digest,
            ann: include_ann.then_some(ann),
        })
    }
}

impl Drop for Scorer {
    fn drop(&mut self) {
        unsafe { ffi::gp_scorer_free(self.handle.as_ptr()) }
    }
}

impl fmt::Debug for Scorer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scorer")
            .field("ann_size", &self.ann_size)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Serialized ANN size for this build (independent of any scorer instance).
pub fn ann_bytes() -> usize {
    unsafe { ffi::gp_scorer_ann_size() as usize }
}

/// Size in bytes of the per-seed epoch RNG pool.
pub fn pool_bytes() -> usize {
    unsafe { ffi::gp_pool_bytes() as usize }
}

/// Build the per-seed epoch RNG pool once. Scorers created with
/// [`Scorer::new_targets_with_pool`] read it without copying.
pub fn build_pool(seed: &[u8; 32]) -> Vec<u8> {
    let len = pool_bytes();
    let mut pool = vec![0u8; len];
    let status = unsafe { ffi::gp_pool_build(seed.as_ptr(), pool.as_mut_ptr(), len) };
    debug_assert_eq!(status, STATUS_OK);
    pool
}

/// Node admission test for a nonce. `ant` selects the ant (K <= mutations)
/// variant instead of the standalone (K == 0) one.
pub fn is_canonical_nonce(nonce: &[u8; 32], ant: bool) -> bool {
    unsafe { ffi::gp_scorer_is_canonical(nonce.as_ptr(), ant as i32) != 0 }
}

/// K12 one-shot digest.
pub fn k12(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let status = unsafe { ffi::gp_k12(data.as_ptr(), data.len(), out.as_mut_ptr()) };
    debug_assert_eq!(status, STATUS_OK);
    out
}

/// K12 digest of a full serialized ANN.
pub fn ann_digest(ann: &[u8]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let status = unsafe { ffi::gp_ann_digest(ann.as_ptr(), ann.len(), out.as_mut_ptr()) };
    (status == STATUS_OK).then_some(out)
}

/// Parse a 64-character hex field, ignoring surrounding whitespace.
pub fn decode_hex32(field: &str) -> Option<[u8; 32]> {
    let cleaned: Vec<u8> = field.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in cleaned.chunks(2).enumerate() {
        let hi = hex_value(pair[0])?;
        let lo = hex_value(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn c_error(buffer: &[i8; 256]) -> String {
    let bytes: Vec<u8> = buffer
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_nonce_rules() {
        let mut nonce = [0u8; 32];
        nonce[0] = 1;
        nonce[1] = 0x2a; // L = 10, wiring mode
        assert!(is_canonical_nonce(&nonce, false));
        assert!(is_canonical_nonce(&nonce, true));
        nonce[2] = 1;
        assert!(!is_canonical_nonce(&nonce, false));
        assert!(is_canonical_nonce(&nonce, true));
        nonce[1] = 0x1a; // start-state mode
        assert!(!is_canonical_nonce(&nonce, true));
        nonce[1] = 0x2b; // L = 11
        assert!(!is_canonical_nonce(&nonce, true));
        nonce[1] = 0xea; // reserved high bits
        assert!(!is_canonical_nonce(&nonce, true));
    }

    #[test]
    fn target_bytes_constructor_scores_a_lease_target_set() {
        let config = GpConfig {
            advance_threshold: 3504,
            population: 1024,
            solution_threshold: 4350,
            shift_limit: 8,
        };
        let seed = [7u8; 32];
        let pubkey = [9u8; 32];
        let anchor = [3u8; 32];
        let targets = vec![0u8; 8760 + 8];
        let mut scorer = Scorer::new_targets(&seed, &targets, config, Engine::Scalar).unwrap();
        let (root, _) = scorer.derive_root(&pubkey, true);
        let mut nonce = [0u8; 32];
        nonce[0] = 1;
        nonce[1] = 0x21;
        nonce[2] = 1;
        let outcome = scorer
            .compute_from_parent(&root, 0, 8, &pubkey, &nonce, &anchor, false)
            .expect("root-child walk");
        assert!(outcome.valid);
        assert_ne!(outcome.error, u32::MAX);
    }

    #[test]
    fn hex_roundtrip() {
        let hex = "039cc1f1560aa96daa994a2b296f22d7f2fc9503ce95321d0b8193079e5f93dc";
        let bytes = decode_hex32(hex).unwrap();
        assert_eq!(bytes[0], 0x03);
        assert_eq!(bytes[31], 0xdc);
        assert!(decode_hex32("  ").is_none());
    }
}
