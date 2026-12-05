//! Provider indexer library: configuration, poll loop and status contract.

pub mod config;
pub mod indexer;
pub mod status;

pub use config::IndexerConfig;
pub use indexer::{router, IndexerState, PollFailure, PollOutcome};
pub use status::{IndexerStatus, Snapshot};
