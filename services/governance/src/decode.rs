//! Byte-level decoders for the public Glyph contract query responses.
//!
//! All decoders are total: they never index past the input and never panic on
//! short or odd hex. Every malformed shape maps to a stable [`DecodeError`].

use thiserror::Error;

use crate::config::MAX_INDICES_PER_CONTRACT;

/// Fixed size of the `GetProposalIndexList` output: `u16 count` plus 64 slots.
pub const INDEX_LIST_BYTES: usize = 2 + MAX_INDICES_PER_CONTRACT * 2;
/// Fixed size of a `GetProposal` output prefix: 8 reserved bytes, the 32-byte
/// proposer key and the 256-byte URL.
pub const PROPOSAL_FIXED_BYTES: usize = 8 + 32 + 256 + 8;
/// Fixed size of a `GetVotingResults` output: 8 reserved bytes then
/// `ProposalSummarizedVotingDataV1` (16 bytes + 8 option counts).
pub const RESULTS_BYTES: usize = 8 + 16 + 8 * 4;
/// Maximum number of option vote counts in the summarized result.
pub const MAX_OPTIONS: usize = 8;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("hex string has an odd number of characters")]
    OddHex,
    #[error("hex string contains a non-hex character")]
    InvalidHex,
    #[error("output too short: need at least {needed} bytes, got {actual}")]
    TooShort { needed: usize, actual: usize },
    #[error("index count {count} exceeds the {max}-slot limit")]
    CountTooLarge { count: usize, max: usize },
    #[error("option count {count} exceeds the {max}-option limit")]
    OptionCountTooLarge { count: u16, max: usize },
}

/// Strict lowercase hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Strict hex decoding. Rejects odd lengths and non-hex characters.
pub fn hex_decode(value: &str) -> Result<Vec<u8>, DecodeError> {
    let value = value.trim();
    if !value.len().is_multiple_of(2) {
        return Err(DecodeError::OddHex);
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    for chunk in bytes.as_chunks::<2>().0 {
        let high = hex_value(chunk[0]).ok_or(DecodeError::InvalidHex)?;
        let low = hex_value(chunk[1]).ok_or(DecodeError::InvalidHex)?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parse `GetProposalIndexList`: `u16 count` followed by `count` little-endian
/// `u16` indices in a fixed 64-slot array.
pub fn parse_indices(bytes: &[u8]) -> Result<Vec<u16>, DecodeError> {
    if bytes.len() < 2 {
        return Err(DecodeError::TooShort {
            needed: 2,
            actual: bytes.len(),
        });
    }
    let count = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    if count > MAX_INDICES_PER_CONTRACT {
        return Err(DecodeError::CountTooLarge {
            count,
            max: MAX_INDICES_PER_CONTRACT,
        });
    }
    let needed = 2 + count * 2;
    if bytes.len() < needed {
        return Err(DecodeError::TooShort {
            needed,
            actual: bytes.len(),
        });
    }
    Ok((0..count)
        .map(|slot| {
            let offset = 2 + slot * 2;
            u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
        })
        .collect())
}

/// A decoded `GetProposal` (input type 2) response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalData {
    /// Lowercase hex of the 32-byte proposer public key.
    pub proposer_hex: String,
    /// NUL-terminated URL describing the proposal.
    pub url: String,
    /// Epoch the proposal is active in, as stored on chain.
    pub epoch: u16,
    /// Qubic proposal type (class | option count). Zero means undecodable.
    pub proposal_type: u16,
    /// Tick the proposal was set.
    pub tick: u32,
    /// Exact full response bytes, kept for `raw_payload` and hashing.
    pub raw: Vec<u8>,
}

impl ProposalData {
    pub fn proposal_type_text(&self) -> Option<String> {
        (self.proposal_type != 0).then(|| self.proposal_type.to_string())
    }
}

/// Parse a `GetProposal` response. The fixed prefix is 8 reserved bytes, a
/// 32-byte proposer key, a 256-byte URL, and a `u16 epoch`, `u16 type`,
/// `u32 tick` trailer. The proposal payload follows and is kept verbatim.
pub fn parse_proposal(bytes: &[u8]) -> Result<ProposalData, DecodeError> {
    if bytes.len() < PROPOSAL_FIXED_BYTES {
        return Err(DecodeError::TooShort {
            needed: PROPOSAL_FIXED_BYTES,
            actual: bytes.len(),
        });
    }
    let proposer_hex = hex_encode(&bytes[8..40]);
    let url_bytes = &bytes[40..40 + 256];
    let url_end = url_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(url_bytes.len());
    let url = String::from_utf8_lossy(&url_bytes[..url_end])
        .trim()
        .to_owned();
    let epoch = u16::from_le_bytes([bytes[296], bytes[297]]);
    let proposal_type = u16::from_le_bytes([bytes[298], bytes[299]]);
    let tick = u32::from_le_bytes([bytes[300], bytes[301], bytes[302], bytes[303]]);
    Ok(ProposalData {
        proposer_hex,
        url,
        epoch,
        proposal_type,
        tick,
        raw: bytes.to_vec(),
    })
}

/// A decoded `GetVotingResults` (input type 4) response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VotingResults {
    pub index: u16,
    pub option_count: u16,
    pub tick: u32,
    pub total_votes_authorized: u32,
    pub total_votes_casted: u32,
    /// Only the first `option_count` entries are exposed.
    pub option_counts: Vec<u32>,
    pub raw: Vec<u8>,
}

impl VotingResults {
    /// True once every authorized vote has been cast. The contract exposes no
    /// explicit finality marker, so this is the conservative signal.
    pub fn is_final(&self) -> bool {
        self.total_votes_authorized > 0 && self.total_votes_casted >= self.total_votes_authorized
    }
}

/// Parse a `GetVotingResults` response: 8 reserved bytes, then
/// `u16 index`, `u16 optionCount`, `u32 proposalTick`, `u32 authorized`,
/// `u32 casted`, and eight little-endian `u32` option vote counts.
pub fn parse_results(bytes: &[u8]) -> Result<VotingResults, DecodeError> {
    if bytes.len() < RESULTS_BYTES {
        return Err(DecodeError::TooShort {
            needed: RESULTS_BYTES,
            actual: bytes.len(),
        });
    }
    let index = u16::from_le_bytes([bytes[8], bytes[9]]);
    let option_count = u16::from_le_bytes([bytes[10], bytes[11]]);
    if option_count as usize > MAX_OPTIONS {
        return Err(DecodeError::OptionCountTooLarge {
            count: option_count,
            max: MAX_OPTIONS,
        });
    }
    let tick = read_u32(bytes, 12);
    let total_votes_authorized = read_u32(bytes, 16);
    let total_votes_casted = read_u32(bytes, 20);
    let mut option_counts = Vec::with_capacity(option_count as usize);
    for slot in 0..option_count as usize {
        option_counts.push(read_u32(bytes, 24 + slot * 4));
    }
    Ok(VotingResults {
        index,
        option_count,
        tick,
        total_votes_authorized,
        total_votes_casted,
        option_counts,
        raw: bytes.to_vec(),
    })
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Human title from the proposal URL basename, falling back to a stable label.
pub fn proposal_title(url: &str, contract: &str, index: u16) -> String {
    let fallback = match contract {
        "6" => format!("GQMPROP proposal {index}"),
        _ => format!("CCF proposal {index}"),
    };
    let basename = url::Url::parse(url)
        .ok()
        .and_then(|url| {
            url.path_segments()
                .and_then(|segments| segments.rev().find(|segment| !segment.is_empty()))
                .map(percent_decode)
        })
        .unwrap_or_default();
    let basename = basename.trim();
    if basename.is_empty() {
        fallback
    } else {
        basename.to_owned()
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut position = 0;
    while position < bytes.len() {
        if bytes[position] == b'%' && position + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (
                hex_value(bytes[position + 1]),
                hex_value(bytes[position + 2]),
            ) {
                out.push((high << 4) | low);
                position += 3;
                continue;
            }
        }
        out.push(bytes[position]);
        position += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDICES_6: &str = "2c000100020003000400050006000700080009000a000b000c000d000e00\
    0f0010001100120013001400150016001700180019001a001b001c001d00\
    1e001f0020002100220023002400250026002700280029002a002b002c00\
    000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000";

    const INDICES_8: &str = "40000100020003000400050006000700080009000a000b000c000d000e00\
    0f0010001100120013001400150016001700180019001a001b001c001d00\
    1e001f0020002100220023002400250026002700280029002a002b002c00\
    2d002e002f0030003100320033003400350036003700380039003a003b00\
    3c003d003e003f004000";

    // GetProposal for contract 6, index 1 (epoch 212, type 2, tick 51507507).
    const PROPOSAL_6_1: &str = "0100000000000000c945f30a47fa83c72fb0e1ff3b387c269d1e29482484\
    bdb374d80768ecd4031168747470733a2f2f7072697661746562696e2e6e\
    65742f3f303065316561323137373339336336302335593637675a533969\
    5469775153774252337a55424831744d68546f3571523573654237777758\
    686d78536a00000000000000000000000000000000000000000000000000\
    000000000000000000000000000000000000000000000000000000000000\
    000000000000000000000000000000000000000000000000000000000000\
    000000000000000000000000000000000000000000000000000000000000\
    000000000000000000000000000000000000000000000000000000000000\
    0000000000000000000000000000000000000000000000000000d4000200\
    33f111030000000000000000000000000000000000000000000000000000\
    000000000000000000000000000000000000000000000000000000000000\
    0000000000000000";

    // GetVotingResults for contract 6, index 1: optionCount 2, authorized 676,
    // casted 648, counts 165 / 483.
    const RESULTS_6_1: &str = "010000000000000001000200ec1fcf03a402000088020000a5000000e301\
    0000000000000000000000000000000000000000000000000000";

    #[test]
    fn parses_contract_6_index_list() {
        let bytes = hex_decode(INDICES_6).unwrap();
        assert_eq!(bytes.len(), INDEX_LIST_BYTES);
        let indices = parse_indices(&bytes).unwrap();
        assert_eq!(indices.len(), 44);
        assert_eq!(indices.first(), Some(&1));
        assert_eq!(indices.last(), Some(&44));
    }

    #[test]
    fn parses_contract_8_index_list() {
        let bytes = hex_decode(INDICES_8).unwrap();
        assert_eq!(bytes.len(), INDEX_LIST_BYTES);
        let indices = parse_indices(&bytes).unwrap();
        assert_eq!(indices.len(), 64);
        assert_eq!(indices, (1..=64).collect::<Vec<u16>>());
    }

    #[test]
    fn parses_proposal_sample() {
        let bytes = hex_decode(PROPOSAL_6_1).unwrap();
        assert_eq!(bytes.len(), 368);
        let proposal = parse_proposal(&bytes).unwrap();
        assert_eq!(
            proposal.proposer_hex,
            "c945f30a47fa83c72fb0e1ff3b387c269d1e29482484bdb374d80768ecd40311"
        );
        assert_eq!(
            proposal.url,
            "https://privatebin.net/?00e1ea2177393c60#5Y67gZS9iTiwQSwBR3zUBH1tMhTo5qR5seB7wwXhmxSj"
        );
        assert_eq!(proposal.epoch, 212);
        assert_eq!(proposal.proposal_type, 2);
        assert_eq!(proposal.tick, 51_507_507);
        assert_eq!(proposal.raw, bytes);
    }

    #[test]
    fn parses_results_sample() {
        let bytes = hex_decode(RESULTS_6_1).unwrap();
        assert_eq!(bytes.len(), RESULTS_BYTES);
        let results = parse_results(&bytes).unwrap();
        assert_eq!(results.index, 1);
        assert_eq!(results.option_count, 2);
        assert_eq!(results.tick, 63_905_772);
        assert_eq!(results.total_votes_authorized, 676);
        assert_eq!(results.total_votes_casted, 648);
        assert_eq!(results.option_counts, vec![165, 483]);
        assert!(!results.is_final());
        assert_eq!(results.raw, bytes);
    }

    #[test]
    fn short_index_list_is_typed() {
        assert_eq!(
            parse_indices(&[0x01]),
            Err(DecodeError::TooShort {
                needed: 2,
                actual: 1
            })
        );
        assert_eq!(
            parse_indices(&[0x02, 0x00, 0x01]),
            Err(DecodeError::TooShort {
                needed: 6,
                actual: 3
            })
        );
    }

    #[test]
    fn count_above_cap_is_typed() {
        let mut bytes = vec![65, 0];
        bytes.resize(2 + 65 * 2, 0);
        assert_eq!(
            parse_indices(&bytes),
            Err(DecodeError::CountTooLarge { count: 65, max: 64 })
        );
    }

    #[test]
    fn short_results_is_typed() {
        let mut bytes = vec![0; RESULTS_BYTES - 1];
        assert_eq!(
            parse_results(&bytes),
            Err(DecodeError::TooShort {
                needed: RESULTS_BYTES,
                actual: RESULTS_BYTES - 1
            })
        );
        bytes.push(0);
        let mut grown = bytes.clone();
        grown[10] = 9;
        assert_eq!(
            parse_results(&grown),
            Err(DecodeError::OptionCountTooLarge { count: 9, max: 8 })
        );
    }

    #[test]
    fn short_proposal_is_typed() {
        let bytes = vec![0; PROPOSAL_FIXED_BYTES - 1];
        assert_eq!(
            parse_proposal(&bytes),
            Err(DecodeError::TooShort {
                needed: PROPOSAL_FIXED_BYTES,
                actual: PROPOSAL_FIXED_BYTES - 1
            })
        );
    }

    #[test]
    fn odd_and_invalid_hex_are_typed() {
        assert_eq!(hex_decode("0"), Err(DecodeError::OddHex));
        assert_eq!(hex_decode("zz"), Err(DecodeError::InvalidHex));
    }

    #[test]
    fn title_uses_basename_or_fallback() {
        assert_eq!(
            proposal_title("https://privatebin.net/?abc#key", "6", 7),
            "GQMPROP proposal 7"
        );
        assert_eq!(
            proposal_title(
                "https://github.com/Qubic-Core-Services/Proposals/blob/9b22ee2/CCF%20Proposal%20%20-%20Ambassador%20Program%20S04%20%28Revised%29.md",
                "8",
                1
            ),
            "CCF Proposal  - Ambassador Program S04 (Revised).md"
        );
        assert_eq!(proposal_title("", "8", 3), "CCF proposal 3");
    }
}
