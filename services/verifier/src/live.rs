//! DB-bound root-child replay.
//!
//! Every trust input comes from the read-only index: the lease and its task
//! from `leases`, epoch parameters and nonce rules from
//! `epoch_contexts`, the target column from `task_data`, the anchor digest
//! from `anchors`, the mining public key from `pool_assignments`, and the
//! root ANN from `provider_roots`. The request contributes only a lease id, a
//! candidate nonce and claimed values. Missing or inconsistent trusted state
//! is `not_configured`; no fixture fallback is possible on this path.

use glyph_pool_scorer::{decode_hex32, is_canonical_nonce, k12, Engine, GpConfig, Scorer};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};

use crate::verify::{Claimed, Failure, Reason, Recomputed, Service, Verdict};

const WINDOW_WIDTH: usize = 8760;
const MAX_SHIFT_LIMIT: u32 = 168;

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
    let root = load_root(pool, lease.epoch, &lease.identity).await?;

    let config = GpConfig {
        advance_threshold: advance,
        population,
        solution_threshold: threshold,
        shift_limit,
    };
    let mut scorer = Scorer::new_targets(&seed, &targets[..required], config, Engine::Scalar)
        .map_err(|_| Failure::NotConfigured)?;
    let Some(ann) = decode_hex(&root.ann_hex) else {
        return Ok(Verdict::rejected_with_claim(
            Reason::Ann,
            "stored root ANN is not hex",
            None,
            claimed,
            Some(threshold),
        ));
    };
    if ann.len() != scorer.ann_size() {
        return Ok(Verdict::rejected_with_claim(
            Reason::Ann,
            "stored root ANN has the wrong length",
            None,
            claimed,
            Some(threshold),
        ));
    }
    if let Some(ann_bytes) = root.ann_bytes {
        if ann_bytes != ann.len() as i64 {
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
    let (derived, _) = scorer.derive_root(&pubkey, true);
    if derived != ann {
        return Ok(Verdict::rejected_with_claim(
            Reason::Ann,
            "stored root ANN does not match the assignment public key",
            None,
            claimed,
            Some(threshold),
        ));
    }

    let Ok(outcome) =
        scorer.compute_from_parent(&ann, 0, shift_limit, &pubkey, &nonce, &anchor, false)
    else {
        return Ok(Verdict::rejected_with_claim(
            Reason::NoScore,
            "live root-child replay was refused",
            None,
            claimed,
            Some(threshold),
        ));
    };

    let ann_hash = format!("{:08x}", outcome.child_ann_hash());
    let recomputed = Recomputed {
        shift: outcome.shift,
        error: outcome.error,
        ann_digest: hex(&outcome.ann_digest),
        child_ann_hash: ann_hash.clone(),
    };

    if !outcome.valid {
        return Ok(Verdict::rejected_with_claim(
            Reason::NoScore,
            "live root-child walk produced no valid rating",
            Some(recomputed),
            claimed,
            Some(threshold),
        ));
    }

    let score_ok = claimed.score == Some(outcome.error);
    let shift_ok = claimed.shift.is_none_or(|value| value == outcome.shift);
    let hash_ok = claimed
        .ann_hash
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case(&ann_hash));
    if !(score_ok && shift_ok && hash_ok) {
        return Ok(Verdict::rejected_with_claim(
            Reason::Claim,
            "claimed score, shift or ANN hash differs from the recompute",
            Some(recomputed),
            claimed,
            Some(threshold),
        ));
    }

    Ok(Verdict::accepted_live(recomputed, claimed, threshold))
}

struct LeaseRow {
    identity: String,
    epoch: i64,
    anchor_tick: i64,
    nonce_count: u64,
    expires_at_tick: i64,
    task_hash: String,
    task: Value,
}

async fn load_lease(pool: &PgPool, lease_id: &str) -> Result<LeaseRow, Failure> {
    let row = sqlx::query(
        "SELECT identity, epoch, anchor_tick, nonce_count, expires_at_tick, task_hash, task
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
}

async fn load_context(pool: &PgPool, epoch: i64) -> Result<ContextRow, Failure> {
    let row = sqlx::query(
        "SELECT tick, threshold, advance_threshold, population_threshold, spectrum_digest,
                data_hash, nonce_rules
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
