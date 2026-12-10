mod access;
mod admin;
mod catalog;
mod format;
mod tail_probe;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
mod workspace;

use std::time::Instant;

use evertrace_domain::evidence::SourceRevision;
use evertrace_store::{SessionMetadata, SourceIngestWatermark};
use thiserror::Error;

use crate::WriterActorError;

pub use admin::SessionImportAdminService;
pub use catalog::{SessionCatalogService, SourceObservationPermit};
pub use evertrace_protocol::command::SessionImportAdminAction;
pub use evertrace_protocol::response::SessionImportAdminResponse as SessionImportAdminOutcome;

pub(crate) use access::{
    blocked_source_instances, blocked_source_observations, blocked_source_rows_from_rows_before,
    preflight_import_context_with_fence_scans, source_closed_handoff_allowed_with_header,
    source_header_current_in_root, source_ingest_read_allowed_with_header,
    source_instance_read_assessment, source_observations_read_assessment, source_read_allowed,
    source_rows_read_assessment, source_rows_read_assessment_with_episode_auth,
    source_summary_receipts, validate_source_summary_receipts,
};
pub(crate) use admin::session_import_job_budget;
pub(crate) use evertrace_codex::session_import::MAX_RECORD_BYTES;
pub(crate) use format::{
    ExternalSliceError, NormalizedSessionHeader, agy_config_dir_from_brain_root, identity_mtime_us,
    parse_transcript_path, qualified_roots_for_kind, read_external_indexed_protected_bytes,
    read_normalized_session_header, session_root_kind_for_format, session_source_fingerprint,
    source_ids_from_relative,
};
pub(crate) use tail_probe::{ClosedFenceScanCache, is_active_prospective_session};

const SOURCE_FORMAT: &str = "codex_rollout_jsonl_v1";
pub(crate) const PI_SOURCE_FORMAT: &str = evertrace_pi::PI_SOURCE_FORMAT;
pub(crate) const AGY_SOURCE_FORMAT: &str = evertrace_agy::AGY_SOURCE_FORMAT;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionCatalogBudget {
    pub max_entries: usize,
    pub max_metadata_bytes: usize,
    pub deadline: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogedSession {
    pub session_id: String,
    pub source_instance_id: String,
    pub metadata: SessionMetadata,
    pub has_parent_session: bool,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SessionCatalogError {
    #[error("session catalog authority is unavailable")]
    Unavailable,
    #[error("session catalog layout is unsupported")]
    Unsupported,
    #[error("session catalog budget is exhausted")]
    Budget,
    #[error("session catalog changed during the read")]
    Changed,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SessionImportServiceError {
    #[error("session import scope or authority is unavailable")]
    Unavailable,
    #[error("session import state is corrupt")]
    Corrupt,
    #[error("session import writer failed")]
    Writer,
    #[error("session import command is invalid")]
    InvalidCommand,
    #[error("session import frontier changed")]
    StaleFrontier,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProspectiveWatermarkState {
    pub(crate) prefix_end: u64,
    pub(crate) suffix_end: u64,
}

impl ProspectiveWatermarkState {
    pub(crate) fn from_watermark(
        watermark: Option<&SourceIngestWatermark>,
        fence: u64,
        strict: bool,
    ) -> Result<Self, ()> {
        let Some(wm) = watermark else {
            return Ok(Self {
                prefix_end: 0,
                suffix_end: fence,
            });
        };
        let Some(prefix) = wm
            .earlier_prefix
            .as_ref()
            .filter(|prefix| prefix.fence_byte == fence)
        else {
            return if strict {
                Err(())
            } else {
                Ok(Self {
                    prefix_end: 0,
                    suffix_end: fence,
                })
            };
        };
        let suffix_end = if wm.confirmed_prefix_digest.is_some() {
            if strict && wm.source_sequence <= fence {
                return Err(());
            }
            wm.source_sequence.max(fence)
        } else {
            if strict && wm.source_sequence != fence {
                return Err(());
            }
            fence
        };
        Ok(Self {
            prefix_end: prefix.through_byte,
            suffix_end,
        })
    }
}

pub(crate) fn durable_suffix_end(
    watermark: Option<&SourceIngestWatermark>,
    source_revision: &SourceRevision,
    fence: u64,
) -> u64 {
    match watermark.filter(|wm| wm.source_revision == *source_revision) {
        Some(wm) if wm.confirmed_prefix_digest.is_some() => wm.source_sequence.max(fence),
        _ => fence,
    }
}

fn map_writer(error: WriterActorError) -> SessionImportServiceError {
    match error {
        WriterActorError::InvalidInput | WriterActorError::IdempotencyConflict => {
            SessionImportServiceError::InvalidCommand
        }
        WriterActorError::StaleFrontier => SessionImportServiceError::StaleFrontier,
        WriterActorError::Stopped | WriterActorError::StoreCorrupt | WriterActorError::Store => {
            SessionImportServiceError::Writer
        }
    }
}

fn valid_session_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.chars().any(char::is_control)
        && value != "."
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn now_us() -> Result<i64, ()> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_micros()).ok())
        .ok_or(())
}
