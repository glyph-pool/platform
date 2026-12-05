//! Read-only governance ingester for the GQMPROP (contract 6) and CCF
//! (contract 8) governance contracts.
//!
//! The service only reads the public Glyph API and writes local evidence rows.
//! It cannot cast votes, submit transactions or claim work.

pub mod api;
pub mod config;
pub mod decode;
pub mod glyph;
pub mod ingest;
pub mod state;

pub use api::{router, ProposalsResponse, PublicProposal, PublicResults};
pub use config::{GovernanceConfig, DEFAULT_BASE_URL, DEFAULT_REFRESH_SECS};
pub use decode::{
    parse_indices, parse_proposal, parse_results, proposal_title, DecodeError, ProposalData,
    VotingResults,
};
pub use glyph::{GlyphClient, GlyphError, LiveStatus};
pub use ingest::{spawn_background, IngestError, IngestReport};
pub use state::{GovernanceCounts, GovernanceState, GovernanceStatus, StatusSnapshot};
