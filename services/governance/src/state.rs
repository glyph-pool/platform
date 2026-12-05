//! In-process state and public status shapes for the governance service.

use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::config::GovernanceConfig;
use crate::glyph::{GlyphClient, GlyphError};

/// Mutable view exposed by `GET /v1/governance/status`.
#[derive(Debug, Clone, Default)]
pub struct StatusSnapshot {
    pub last_refresh_at: Option<DateTime<Utc>>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub last_run_stored: i64,
    pub last_run_results: i64,
    pub last_run_failed: i64,
}

#[derive(Clone)]
pub struct GovernanceState {
    pub config: Arc<GovernanceConfig>,
    pub glyph: GlyphClient,
    pub pool: Option<PgPool>,
    snapshot: Arc<RwLock<StatusSnapshot>>,
    pub(crate) ingest_lock: Arc<tokio::sync::Mutex<()>>,
}

impl GovernanceState {
    pub fn new(config: Arc<GovernanceConfig>, pool: Option<PgPool>) -> Result<Self, GlyphError> {
        let glyph = GlyphClient::new(config.glyph_base_url.clone())?;
        Ok(Self {
            config,
            glyph,
            pool,
            snapshot: Arc::new(RwLock::new(StatusSnapshot::default())),
            ingest_lock: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    pub fn snapshot(&self) -> StatusSnapshot {
        self.snapshot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) fn write_snapshot(&self) -> std::sync::RwLockWriteGuard<'_, StatusSnapshot> {
        self.snapshot
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Response body of `GET /v1/governance/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceStatus {
    pub service: String,
    pub database_configured: bool,
    pub refresh_enabled: bool,
    pub last_refresh_at: Option<DateTime<Utc>>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub counts: GovernanceCounts,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GovernanceCounts {
    pub proposals: i64,
    pub contract_6: i64,
    pub contract_8: i64,
    pub results: i64,
}
