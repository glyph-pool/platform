//! Hand-written protobuf messages for the worker binary transport.
//!
//! The messages are intentionally small: the lease, candidate and verdict
//! bodies are the exact JSON documents produced by the existing HTTP contract,
//! carried as opaque `bytes`. No `protoc`/`build.rs` step is involved.

use std::{fmt, str};

use prost::Message;

/// Binary protocol version carried in every envelope.
pub const PROTO_VERSION: u32 = 1;
/// Oldest protocol version this build can speak.
pub const MIN_SUPPORTED_PROTO: u32 = 1;
/// Largest accepted WebSocket binary frame, in bytes.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
/// WebSocket subprotocol selecting the binary stream (advisory on `/v1/stream`).
pub const SUBPROTOCOL: &str = "glyph.protobuf.v1";

/// Protocol envelope. Tags are append-only; never renumber them.
#[derive(Clone, PartialEq, Message)]
pub struct Envelope {
    /// Protocol version. `1` for this slice.
    #[prost(uint32, tag = "1")]
    pub proto: u32,
    /// Per-session server sequence, monotone. Echoed by clients as a request id.
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    /// Gateway estimate of the network tick. Advisory in this slice.
    #[prost(uint64, tag = "3")]
    pub ts_tick: u64,
    /// Optional request correlation id, echoed in errors.
    #[prost(string, tag = "4")]
    pub correlation_id: String,
    #[prost(oneof = "envelope::Body", tags = "12, 14, 15, 20, 22, 24, 26, 27, 28")]
    pub body: Option<envelope::Body>,
}

pub mod envelope {
    /// Envelope payload variants. Tag numbers are part of the wire contract.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Body {
        #[prost(message, tag = "12")]
        Welcome(super::Welcome),
        #[prost(message, tag = "14")]
        LeaseRequest(super::LeaseRequest),
        #[prost(message, tag = "15")]
        LeaseGrant(super::LeaseGrant),
        #[prost(message, tag = "20")]
        Submit(super::Submit),
        #[prost(message, tag = "22")]
        Verdict(super::Verdict),
        #[prost(message, tag = "24")]
        Error(super::Error),
        #[prost(message, tag = "26")]
        Ping(super::Ping),
        #[prost(message, tag = "27")]
        Pong(super::Pong),
        #[prost(message, tag = "28")]
        NoLease(super::NoLease),
    }
}

/// Server greeting. Always the first frame of a binary session.
#[derive(Clone, PartialEq, Message)]
pub struct Welcome {
    #[prost(uint32, tag = "1")]
    pub proto: u32,
    #[prost(uint32, tag = "2")]
    pub min_supported: u32,
}

/// Worker request for leases. `want` is a hint; the gateway may grant fewer.
#[derive(Clone, PartialEq, Message)]
pub struct LeaseRequest {
    #[prost(uint32, tag = "1")]
    pub want: u32,
    #[prost(uint32, tag = "2")]
    pub max_cpu_ms: u32,
    #[prost(uint64, tag = "4")]
    pub epoch: u64,
}

/// A lease, carrying the exact outer `Lease` JSON from `/v1/leases:pull`.
#[derive(Clone, PartialEq, Message)]
pub struct LeaseGrant {
    #[prost(bytes = "vec", tag = "1")]
    pub lease_json: Vec<u8>,
}

/// A candidate submission, carrying the exact `CandidateSubmitRequest` JSON.
#[derive(Clone, PartialEq, Message)]
pub struct Submit {
    #[prost(bytes = "vec", tag = "1")]
    pub candidate_json: Vec<u8>,
}

/// A verdict, carrying the exact `CandidateSubmitResponse` JSON.
#[derive(Clone, PartialEq, Message)]
pub struct Verdict {
    #[prost(bytes = "vec", tag = "1")]
    pub verdict_json: Vec<u8>,
}

/// Protocol/application error.
#[derive(Clone, PartialEq, Message)]
pub struct Error {
    #[prost(enumeration = "ErrorCode", tag = "1")]
    pub code: i32,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(uint32, tag = "3")]
    pub retry_after_ms: u32,
    #[prost(bool, tag = "4")]
    pub fatal: bool,
    #[prost(string, tag = "5")]
    pub correlation_id: String,
}

/// Append-only error codes from the worker protocol spec, plus `invalid_frame`
/// added by the transport slice. Unknown values decode to [`ErrorCode::Internal`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, prost::Enumeration)]
#[repr(i32)]
pub enum ErrorCode {
    Unspecified = 0,
    UnsupportedProtocol = 1,
    AuthFailed = 2,
    RateLimited = 3,
    EpochStale = 4,
    EpochUnready = 5,
    LeaseUnknown = 6,
    LeaseExpired = 7,
    SeedOutOfRange = 8,
    DuplicateNonce = 9,
    BarNotMet = 10,
    BacktestFailed = 11,
    ParentAtCap = 12,
    UpstreamUnavailable = 13,
    Internal = 14,
    InvalidFrame = 15,
}

impl ErrorCode {
    /// Stable spec name used in logs and error messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::UnsupportedProtocol => "unsupported_protocol",
            Self::AuthFailed => "auth_failed",
            Self::RateLimited => "rate_limited",
            Self::EpochStale => "epoch_stale",
            Self::EpochUnready => "epoch_unready",
            Self::LeaseUnknown => "lease_unknown",
            Self::LeaseExpired => "lease_expired",
            Self::SeedOutOfRange => "seed_out_of_range",
            Self::DuplicateNonce => "duplicate_nonce",
            Self::BarNotMet => "bar_not_met",
            Self::BacktestFailed => "backtest_failed",
            Self::ParentAtCap => "parent_at_cap",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::Internal => "internal",
            Self::InvalidFrame => "invalid_frame",
        }
    }

    /// Decode a wire value, mapping unknown codes to `internal` so a newer peer
    /// cannot produce an invalid Rust value.
    pub fn from_wire(value: i32) -> Self {
        Self::from_i32(value).unwrap_or(Self::Internal)
    }
}

/// Application heartbeat; `ts_tick` is echoed by the peer.
#[derive(Clone, PartialEq, Message)]
pub struct Ping {
    #[prost(uint64, tag = "1")]
    pub ts_tick: u64,
}

/// Application heartbeat reply.
#[derive(Clone, PartialEq, Message)]
pub struct Pong {
    #[prost(uint64, tag = "1")]
    pub ts_tick: u64,
}

/// Explicit "no work right now" reply to a lease request.
#[derive(Clone, PartialEq, Message)]
pub struct NoLease {
    #[prost(uint32, tag = "1")]
    pub retry_after_ms: u32,
}

impl Envelope {
    /// Build an envelope for this protocol version with no correlation id.
    pub fn new(seq: u64, body: envelope::Body) -> Self {
        Self {
            proto: PROTO_VERSION,
            seq,
            ts_tick: 0,
            correlation_id: String::new(),
            body: Some(body),
        }
    }

    /// Reject envelopes that do not speak this protocol version.
    pub fn validate_proto(&self) -> Result<(), CodecError> {
        if self.proto != PROTO_VERSION {
            return Err(CodecError::UnsupportedProtocol(self.proto));
        }
        Ok(())
    }

    /// Encode one WebSocket binary frame, enforcing the 64 KiB cap.
    pub fn encode_frame(&self) -> Result<Vec<u8>, CodecError> {
        let len = self.encoded_len();
        if len > MAX_FRAME_BYTES {
            return Err(CodecError::Oversize { len });
        }
        let mut buf = Vec::with_capacity(len);
        self.encode(&mut buf)
            .map_err(|error| CodecError::Malformed(error.to_string()))?;
        Ok(buf)
    }

    /// Decode one WebSocket binary frame. A frame without a known body tag is
    /// rejected instead of silently decoding to an empty envelope.
    pub fn decode_frame(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(CodecError::Oversize { len: bytes.len() });
        }
        let envelope =
            Envelope::decode(bytes).map_err(|error| CodecError::Malformed(error.to_string()))?;
        if envelope.body.is_none() {
            return Err(CodecError::UnknownBody);
        }
        Ok(envelope)
    }
}

/// Failure while encoding or decoding a binary frame.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CodecError {
    /// Encoded or received frame exceeds [`MAX_FRAME_BYTES`].
    Oversize { len: usize },
    /// Protobuf wire error from `prost`.
    Malformed(String),
    /// No known `oneof` body tag was present.
    UnknownBody,
    /// Envelope `proto` is not [`PROTO_VERSION`].
    UnsupportedProtocol(u32),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversize { len } => write!(
                f,
                "frame is {len} bytes, exceeds the {MAX_FRAME_BYTES}-byte cap"
            ),
            Self::Malformed(error) => write!(f, "malformed protobuf frame: {error}"),
            Self::UnknownBody => f.write_str("envelope has no known body tag"),
            Self::UnsupportedProtocol(proto) => {
                write!(f, "unsupported protocol version {proto}")
            }
        }
    }
}

impl std::error::Error for CodecError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_body(value: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "value": value })).unwrap()
    }

    fn sample_envelopes() -> Vec<Envelope> {
        let lease = json_body("lease");
        let candidate = json_body("candidate");
        let verdict = json_body("verdict");
        vec![
            Envelope::new(
                1,
                envelope::Body::Welcome(Welcome {
                    proto: PROTO_VERSION,
                    min_supported: MIN_SUPPORTED_PROTO,
                }),
            ),
            Envelope::new(
                2,
                envelope::Body::LeaseRequest(LeaseRequest {
                    want: 2,
                    max_cpu_ms: 500,
                    epoch: 242,
                }),
            ),
            Envelope::new(
                3,
                envelope::Body::LeaseGrant(LeaseGrant {
                    lease_json: lease.clone(),
                }),
            ),
            Envelope::new(
                4,
                envelope::Body::Submit(Submit {
                    candidate_json: candidate,
                }),
            ),
            Envelope::new(
                5,
                envelope::Body::Verdict(Verdict {
                    verdict_json: verdict,
                }),
            ),
            Envelope::new(
                6,
                envelope::Body::Error(Error {
                    code: ErrorCode::InvalidFrame as i32,
                    message: "bad frame".into(),
                    retry_after_ms: 0,
                    fatal: true,
                    correlation_id: "c_1".into(),
                }),
            ),
            Envelope::new(
                7,
                envelope::Body::Ping(Ping {
                    ts_tick: 92_900_000,
                }),
            ),
            Envelope::new(
                8,
                envelope::Body::Pong(Pong {
                    ts_tick: 92_900_001,
                }),
            ),
            Envelope::new(
                9,
                envelope::Body::NoLease(NoLease {
                    retry_after_ms: 250,
                }),
            ),
        ]
    }

    #[test]
    fn every_body_round_trips() {
        for envelope in sample_envelopes() {
            let encoded = envelope.encode_frame().expect("encode");
            let decoded = Envelope::decode_frame(&encoded).expect("decode");
            assert_eq!(decoded, envelope);
        }
    }

    #[test]
    fn body_tags_match_the_contract() {
        let cases = [
            (
                envelope::Body::Welcome(Welcome {
                    proto: PROTO_VERSION,
                    min_supported: MIN_SUPPORTED_PROTO,
                }),
                12,
            ),
            (
                envelope::Body::LeaseRequest(LeaseRequest {
                    want: 1,
                    max_cpu_ms: 0,
                    epoch: 0,
                }),
                14,
            ),
            (
                envelope::Body::LeaseGrant(LeaseGrant {
                    lease_json: b"{}".to_vec(),
                }),
                15,
            ),
            (
                envelope::Body::Submit(Submit {
                    candidate_json: b"{}".to_vec(),
                }),
                20,
            ),
            (
                envelope::Body::Verdict(Verdict {
                    verdict_json: b"{}".to_vec(),
                }),
                22,
            ),
            (
                envelope::Body::Error(Error {
                    code: ErrorCode::Internal as i32,
                    message: String::new(),
                    retry_after_ms: 0,
                    fatal: false,
                    correlation_id: String::new(),
                }),
                24,
            ),
            (envelope::Body::Ping(Ping { ts_tick: 0 }), 26),
            (envelope::Body::Pong(Pong { ts_tick: 0 }), 27),
            (envelope::Body::NoLease(NoLease { retry_after_ms: 0 }), 28),
        ];
        for (body, tag) in cases {
            let mut envelope = Envelope::new(0, body);
            envelope.proto = 0; // Keep the body as the first encoded field.
            let bytes = envelope.encode_frame().unwrap();
            let (key, consumed) = read_varint(&bytes);
            assert_eq!(key >> 3, tag, "unexpected tag in {bytes:?}");
            assert_eq!(key & 0x07, 2, "oneof bodies are length-delimited");
            assert!(consumed > 0);
        }
    }

    #[test]
    fn unknown_body_tag_is_rejected() {
        // proto = 1, then field 99 (wire type 2) with an empty payload.
        let mut bytes = vec![0x08, 0x01];
        write_varint((99 << 3) | 2, &mut bytes);
        bytes.push(0x00);
        assert_eq!(Envelope::decode_frame(&bytes), Err(CodecError::UnknownBody));
    }

    #[test]
    fn malformed_frame_is_rejected() {
        let error = Envelope::decode_frame(&[0x08]).expect_err("truncated varint");
        assert!(matches!(error, CodecError::Malformed(_)), "{error:?}");
    }

    #[test]
    fn oversized_frame_is_rejected_on_decode_and_encode() {
        let oversized = vec![0u8; MAX_FRAME_BYTES + 1];
        assert_eq!(
            Envelope::decode_frame(&oversized),
            Err(CodecError::Oversize {
                len: MAX_FRAME_BYTES + 1
            })
        );

        let envelope = Envelope::new(
            1,
            envelope::Body::Submit(Submit {
                candidate_json: vec![b'a'; MAX_FRAME_BYTES],
            }),
        );
        assert!(matches!(
            envelope.encode_frame(),
            Err(CodecError::Oversize { .. })
        ));
    }

    #[test]
    fn protocol_version_is_checked() {
        let mut envelope = Envelope::new(1, envelope::Body::Ping(Ping { ts_tick: 1 }));
        assert_eq!(envelope.validate_proto(), Ok(()));
        envelope.proto = 2;
        assert_eq!(
            envelope.validate_proto(),
            Err(CodecError::UnsupportedProtocol(2))
        );
    }

    #[test]
    fn error_codes_have_stable_names_and_unknowns_decode_to_internal() {
        assert_eq!(ErrorCode::InvalidFrame.as_str(), "invalid_frame");
        assert_eq!(
            ErrorCode::from_wire(ErrorCode::AuthFailed as i32),
            ErrorCode::AuthFailed
        );
        assert_eq!(ErrorCode::from_wire(9_999), ErrorCode::Internal);
        assert_eq!(
            ErrorCode::UnsupportedProtocol.as_str(),
            "unsupported_protocol"
        );
    }

    fn read_varint(bytes: &[u8]) -> (u64, usize) {
        let mut value = 0u64;
        for (index, byte) in bytes.iter().copied().enumerate().take(10) {
            value |= u64::from(byte & 0x7f) << (index * 7);
            if byte & 0x80 == 0 {
                return (value, index + 1);
            }
        }
        panic!("truncated varint in {bytes:?}");
    }

    fn write_varint(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }
}
