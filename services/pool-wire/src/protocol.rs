//! QLI / Jetski JSON-over-WebSocket compatibility surface.
//!
//! Both clients use PascalCase JSON bodies with numeric `MessageType` values.
//! Byte arrays arrive as standard base64; mining seeds are 64-character hex.
//! The models below accept every field either client may send, but only the
//! fields the adapter translates are read.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Deserialize;
use serde_json::{json, Map, Value};

pub const MSG_KEEP_ALIVE: u64 = 0;
pub const MSG_AUTH: u64 = 1;
pub const MSG_AUTH_RESPONSE: u64 = 2;
pub const MSG_REPORT: u64 = 5;
pub const MSG_TASK_REQUEST: u64 = 9;
pub const MSG_TASK_RESPONSE: u64 = 10;
pub const MSG_SUBMIT: u64 = 11;
pub const MSG_SUBMIT_RESPONSE: u64 = 12;
pub const MSG_WORKER_REQUEST: u64 = 13;
pub const MSG_WORKER_RESPONSE: u64 = 14;
pub const MSG_ANT_TUNNEL: u64 = 15;
pub const MSG_ANT_TUNNEL_RESPONSE: u64 = 16;
pub const MSG_SOLUTION_REJECTED: u64 = 44;

/// QLI `AuthenticateRequest` and the Jetski superset.
#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AuthRequest {
    pub token: Option<String>,
    pub device_id: Option<String>,
    pub payout_id: Option<String>,
    pub os: Option<String>,
    pub trainer_type: Option<Value>,
    pub pps: Option<bool>,
    pub version: Option<String>,
    pub alias: Option<String>,
    pub app_id: Option<String>,
    pub cpu_model: Option<String>,
    pub gpu_model: Option<String>,
    pub caps: Option<Value>,
    pub capabilities: Option<Value>,
}

/// QLI `SubmitSolutionRequest` and the Jetski variant.
#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SubmitRequest {
    pub device_id: Option<String>,
    pub epoch: Option<i64>,
    pub public_key: Option<Value>,
    pub solution: Option<Value>,
    pub random_mining_seed: Option<Value>,
    pub score: Option<Value>,
    pub parent_id: Option<Value>,
    pub anchor_tick_digest: Option<Value>,
    pub local_created_date: Option<String>,
    pub seconds_to_score_point: Option<Value>,
    pub iterations_per_seonc_for_score_point: Option<Value>,
    pub ant: Option<Value>,
}

/// Serialize one outbound frame. `fields` already contains the body.
pub fn frame(message_type: u64, mut fields: Map<String, Value>) -> String {
    fields.insert("MessageType".to_owned(), json!(message_type));
    fields.insert("MessageVersion".to_owned(), json!(0));
    Value::Object(fields).to_string()
}

pub fn message_type(value: &Value) -> Option<u64> {
    value.get("MessageType")?.as_u64()
}

pub fn auth_success(worker_id: &str, instance_index: u64) -> String {
    let mut fields = Map::new();
    fields.insert("Success".to_owned(), json!(true));
    fields.insert("Message".to_owned(), json!(""));
    fields.insert("Id".to_owned(), json!(worker_id));
    fields.insert("InstanceIndex".to_owned(), json!(instance_index));
    fields.insert("Caps".to_owned(), json!([]));
    fields.insert("IsLiveConnection".to_owned(), json!(true));
    fields.insert("MinimumClientVersion".to_owned(), json!(""));
    frame(MSG_AUTH_RESPONSE, fields)
}

pub fn auth_failure(message: &str) -> String {
    let mut fields = Map::new();
    fields.insert("Success".to_owned(), json!(false));
    fields.insert("Message".to_owned(), json!(message));
    fields.insert("InstanceIndex".to_owned(), json!(0));
    fields.insert("Caps".to_owned(), json!([]));
    fields.insert("IsLiveConnection".to_owned(), json!(false));
    fields.insert("MinimumClientVersion".to_owned(), json!(""));
    frame(MSG_AUTH_RESPONSE, fields)
}

pub fn task(
    epoch: u64,
    identity: &str,
    public_key_b64: &str,
    seed_hex: &str,
    miner_hash: &str,
    max_keep_seconds: u64,
) -> String {
    let mut fields = Map::new();
    fields.insert("Epoch".to_owned(), json!(epoch));
    fields.insert("PublicKey".to_owned(), json!(public_key_b64));
    fields.insert("Identity".to_owned(), json!(identity));
    fields.insert("MinerHash".to_owned(), json!(miner_hash));
    fields.insert("MaxKeepDuration".to_owned(), json!(max_keep_seconds));
    fields.insert("RandomMiningSeed".to_owned(), json!(seed_hex));
    frame(MSG_TASK_RESPONSE, fields)
}

/// An empty assignment. Both clients treat a missing identity/seed as "no
/// lease right now" and poll again instead of mining.
pub fn empty_task() -> String {
    let mut fields = Map::new();
    fields.insert("Epoch".to_owned(), json!(0));
    frame(MSG_TASK_RESPONSE, fields)
}

pub fn submit_accepted(submission_id: &str) -> String {
    let mut fields = Map::new();
    fields.insert("SubmissionId".to_owned(), json!(submission_id));
    fields.insert("Accepted".to_owned(), json!(true));
    frame(MSG_SUBMIT_RESPONSE, fields)
}

/// Jetski-shaped rejection. QLI additionally receives a type-44 message.
pub fn submit_rejected(reason: &str, submission_id: Option<&str>) -> String {
    let mut fields = Map::new();
    if let Some(id) = submission_id {
        fields.insert("SubmissionId".to_owned(), json!(id));
    }
    fields.insert("Accepted".to_owned(), json!(false));
    fields.insert("Message".to_owned(), json!(reason));
    frame(MSG_SUBMIT_RESPONSE, fields)
}

/// QLI `SolutionSubmitRejected`; QLI correlates it to the local nonce.
pub fn submit_rejected_qli(nonce_b64: &str, reason: &str, epoch: u64) -> String {
    let mut fields = Map::new();
    fields.insert("Nonce".to_owned(), json!(nonce_b64));
    fields.insert("Reason".to_owned(), json!(reason));
    fields.insert("Epoch".to_owned(), json!(epoch));
    frame(MSG_SOLUTION_REJECTED, fields)
}

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Decode a JSON byte array. QLI/Jetski serialize `byte[]` as base64; the
/// array form is accepted for simple test clients and forward compatibility.
pub fn decode_bytes32(value: &Value) -> Option<[u8; 32]> {
    let bytes = match value {
        Value::String(text) => STANDARD.decode(text.trim()).ok()?,
        Value::Array(items) => {
            if items.len() != 32 {
                return None;
            }
            let mut bytes = Vec::with_capacity(32);
            for item in items {
                bytes.push(u8::try_from(item.as_u64()?).ok()?);
            }
            bytes
        }
        _ => return None,
    };
    bytes.try_into().ok()
}

/// Decode a mining seed. QLI serializes the 32-byte seed as base64, Jetski as
/// 64-character hex; both are accepted.
pub fn parse_seed(value: &Value) -> Option<[u8; 32]> {
    if let Value::String(text) = value {
        let text = text.trim();
        if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return parse_hex32(text);
        }
    }
    decode_bytes32(value)
}

/// Parse a 32-byte lowercase/uppercase hex string, with optional `0x`.
pub fn parse_hex32(value: &str) -> Option<[u8; 32]> {
    let value = value.trim();
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks(2).enumerate() {
        out[index] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

pub fn value_u64(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(number) => number
            .as_u64()
            .or_else(|| number.as_i64().and_then(|value| u64::try_from(value).ok())),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_bytes32, frame, parse_hex32, submit_accepted};
    use serde_json::{json, Map};

    #[test]
    fn frames_carry_message_type_and_version() {
        let mut fields = Map::new();
        fields.insert("Epoch".to_owned(), json!(242));
        let value: serde_json::Value = serde_json::from_str(&frame(10, fields)).unwrap();
        assert_eq!(value["MessageType"], 10);
        assert_eq!(value["MessageVersion"], 0);
        assert_eq!(value["Epoch"], 242);
    }

    #[test]
    fn submit_accepts_base64_and_array_bytes() {
        let bytes = [7u8; 32];
        assert_eq!(decode_bytes32(&json!(super::b64(&bytes))), Some([7u8; 32]));
        assert_eq!(
            decode_bytes32(&json!(bytes.iter().map(|b| *b as u64).collect::<Vec<_>>())),
            Some([7u8; 32])
        );
        assert!(decode_bytes32(&json!("AAAA")).is_none());
    }

    #[test]
    fn seed_accepts_hex_and_base64() {
        let bytes = [0x11u8; 32];
        assert_eq!(super::parse_seed(&json!(super::b64(&bytes))), Some(bytes));
        assert_eq!(super::parse_seed(&json!("11".repeat(32))), Some(bytes));
        assert!(super::parse_seed(&json!("short")).is_none());
    }

    #[test]
    fn hex32_rejects_wrong_length() {
        assert!(parse_hex32(&"11".repeat(32)).is_some());
        assert!(parse_hex32(&"11".repeat(31)).is_none());
        assert!(parse_hex32("zz").is_none());
    }

    #[test]
    fn accepted_frame_is_jetski_shaped() {
        let value: serde_json::Value = serde_json::from_str(&submit_accepted("c_1")).unwrap();
        assert_eq!(value["MessageType"], 12);
        assert_eq!(value["Accepted"], true);
        assert_eq!(value["SubmissionId"], "c_1");
    }
}
