use evertrace_domain::repository::{RecoveryOmission, WorktreeSnapshot};
use evertrace_store::StoreError;
use thiserror::Error;

pub const RECOVERY_ALGORITHM_REVISION: &str = "s16_recovery_v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryRuntimeSettings {
    pub generation: u64,
    pub effective_config_hash: [u8; 32],
    pub gate: evertrace_capture::RecoveryGateMode,
    pub adapter_manifest_id: Option<String>,
    pub classifier_revision: u32,
    pub capture_timeout_ms: u32,
    pub max_bundle_bytes: u64,
    pub max_untracked_file_bytes: u64,
    pub max_untracked_total_bytes: u64,
    pub recall_cue_gate: evertrace_capture::RecallCueGateMode,
    pub recall_cue_adapter_manifest_id: Option<String>,
}

impl RecoveryRuntimeSettings {
    pub fn compile(
        config: &evertrace_domain::config::EffectiveConfig,
        report: Option<&evertrace_codex::CodexCapabilities>,
        generation: u64,
    ) -> Result<Self, RecoveryError> {
        let recovery = &config.config().recovery;
        let capture_timeout_ms = recovery
            .capture_timeout
            .seconds()
            .checked_mul(1_000)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(RecoveryError::InvalidInput)?;
        let mib = |value: u32| {
            u64::from(value)
                .checked_mul(1 << 20)
                .ok_or(RecoveryError::InvalidInput)
        };
        let active_manifest = report
            .filter(|value| value.recovery_barrier_active())
            .map(|value| value.adapter_manifest_id.clone());
        let recall_cue_manifest = report
            .filter(|value| value.recall_cue_active())
            .map(|value| value.adapter_manifest_id.clone());
        Ok(Self {
            generation,
            effective_config_hash: config.hash(),
            gate: if active_manifest.is_some() {
                evertrace_capture::RecoveryGateMode::Active
            } else {
                evertrace_capture::RecoveryGateMode::Disabled
            },
            adapter_manifest_id: active_manifest,
            classifier_revision: evertrace_codex::recovery::RECOVERY_CLASSIFIER_REVISION,
            capture_timeout_ms,
            max_bundle_bytes: mib(recovery.max_bundle_mib)?,
            max_untracked_file_bytes: mib(recovery.max_untracked_file_mib)?,
            max_untracked_total_bytes: mib(recovery.max_untracked_total_mib)?,
            recall_cue_gate: if recall_cue_manifest.is_some() {
                evertrace_capture::RecallCueGateMode::Active
            } else {
                evertrace_capture::RecallCueGateMode::Disabled
            },
            recall_cue_adapter_manifest_id: recall_cue_manifest,
        })
    }
}

pub fn publish_recovery_runtime(
    data_dir: &std::path::Path,
    config: &evertrace_domain::config::EffectiveConfig,
    report: Option<&evertrace_codex::CodexCapabilities>,
) -> Result<evertrace_capture::RuntimeSnapshot, RecoveryError> {
    let snapshot = prepare_recovery_runtime(data_dir, config, report)?;
    snapshot
        .publish(&evertrace_capture::RuntimeSnapshot::snapshot_path(data_dir))
        .map_err(|_| RecoveryError::InvalidInput)?;
    Ok(snapshot)
}

pub(crate) fn prepare_recovery_runtime(
    data_dir: &std::path::Path,
    config: &evertrace_domain::config::EffectiveConfig,
    report: Option<&evertrace_codex::CodexCapabilities>,
) -> Result<evertrace_capture::RuntimeSnapshot, RecoveryError> {
    evertrace_capture::DeviceKeyStore::new(data_dir.join("keys"))
        .load_or_create()
        .map_err(|_| RecoveryError::Protection)?;
    let path = evertrace_capture::RuntimeSnapshot::snapshot_path(data_dir);
    let (generation, spool_limits) = match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            let current = evertrace_capture::RuntimeSnapshot::load(&path)
                .map_err(|_| RecoveryError::InvalidInput)?;
            (
                current
                    .generation
                    .checked_add(1)
                    .ok_or(RecoveryError::InvalidInput)?,
                current
                    .spool_limits()
                    .map_err(|_| RecoveryError::InvalidInput)?,
            )
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (
            1,
            evertrace_capture::SpoolLimits {
                high_watermark_bytes: 64 << 20,
                low_watermark_bytes: 48 << 20,
                max_main_files: 64,
                emergency_slots: 8,
            },
        ),
        Err(_) => return Err(RecoveryError::InvalidInput),
    };
    let settings = RecoveryRuntimeSettings::compile(config, report, generation)?;
    let snapshot = evertrace_capture::RuntimeSnapshot::for_data_dir(
        data_dir,
        settings.generation,
        spool_limits,
        evertrace_capture::RecoverySnapshotSettings {
            gate: settings.gate,
            preflight_timeout_ms: settings.capture_timeout_ms,
            effective_config_hash: settings.effective_config_hash,
            adapter_manifest_id: settings.adapter_manifest_id,
            classifier_revision: settings.classifier_revision,
            max_bundle_bytes: settings.max_bundle_bytes,
            max_untracked_file_bytes: settings.max_untracked_file_bytes,
            max_untracked_total_bytes: settings.max_untracked_total_bytes,
            recall_cue_gate: settings.recall_cue_gate,
            recall_cue_adapter_manifest_id: settings.recall_cue_adapter_manifest_id,
        },
    )
    .map_err(|_| RecoveryError::InvalidInput)?;
    Ok(snapshot)
}

/// Called only after the daemon has acquired its writer. Existing spool state
/// stays read-only here; repair/gap handling remains with the ordinary ingestor.
pub fn initialize_runtime_spool(
    snapshot: &evertrace_capture::RuntimeSnapshot,
) -> Result<(), RecoveryError> {
    let limits = snapshot
        .spool_limits()
        .map_err(|_| RecoveryError::InvalidInput)?;
    match std::fs::symlink_metadata(&snapshot.spool_dir) {
        Ok(_) => {
            evertrace_capture::DurableSpool::open_read_only(snapshot.spool_dir.clone(), limits)
                .map(|_| ())
                .map_err(|_| RecoveryError::InvalidInput)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let (_, recovery) =
                evertrace_capture::DurableSpool::open(snapshot.spool_dir.clone(), limits)
                    .map_err(|_| RecoveryError::InvalidInput)?;
            if recovery.repaired_tail_bytes != 0 || !recovery.gaps.is_empty() {
                return Err(RecoveryError::InvalidInput);
            }
            Ok(())
        }
        Err(_) => Err(RecoveryError::InvalidInput),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryItemKind {
    TrackedDiff,
    TrackedFile,
    IndexState,
    UntrackedFile,
}

#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryCaptureItem {
    pub item_ref: String,
    pub kind: RecoveryItemKind,
    pub bytes: Vec<u8>,
    pub relative_path: Option<Vec<u8>>,
    pub critical: bool,
    pub metadata_only: bool,
}

impl std::fmt::Debug for RecoveryCaptureItem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryCaptureItem")
            .field("item_ref", &self.item_ref)
            .field("kind", &self.kind)
            .field("byte_length", &self.bytes.len())
            .field("has_protected_relative_path", &self.relative_path.is_some())
            .field("critical", &self.critical)
            .field("metadata_only", &self.metadata_only)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryCaptureFacts {
    pub snapshot: WorktreeSnapshot,
    pub request_id: evertrace_domain::ids::RecoveryCaptureRequestId,
    pub adapter_manifest_id: String,
    pub mutation_manifest_version: u32,
    pub before_fingerprint: Option<String>,
    pub after_fingerprint: Option<String>,
    pub items: Vec<RecoveryCaptureItem>,
    pub omissions: Vec<RecoveryOmission>,
    pub artifact_refs: Vec<String>,
    pub metadata_artifact_refs: Vec<String>,
    pub config_and_run_refs: Vec<String>,
    pub attempt_anchor_ids: Vec<evertrace_domain::ids::AttemptId>,
    pub captured_at_us: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryBudget {
    pub max_item_bytes: u64,
    pub max_untracked_item_bytes: u64,
    pub max_bundle_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum RecoveryError {
    #[error("recovery input is invalid")]
    InvalidInput,
    #[error("recovery current view is stale or missing")]
    StaleCurrent,
    #[error("recovery revision successor is invalid")]
    InvalidSuccessor,
    #[error("recovery protection failed")]
    Protection,
    #[error("recovery CAS write failed")]
    Cas,
    #[error("recovery budget was exceeded")]
    Budget,
    #[error("recovery bundle is invalid")]
    InvalidBundle,
    #[error("recovery journal command is invalid")]
    Store,
    #[error("recovery gate is inactive")]
    GateInactive,
    #[error("durable recovery pending intent is unavailable")]
    PendingUnavailable,
    #[error("durable recovery pending intent was not authoritatively admitted")]
    NotAdmitted,
    #[error("recovery spool lookup failed")]
    Spool,
    #[error("worktree mutation fence is busy")]
    FenceBusy,
    #[error("bounded recovery probe failed")]
    Probe,
    #[error("recovery capture deadline expired")]
    Deadline,
}

impl From<StoreError> for RecoveryError {
    fn from(_: StoreError) -> Self {
        Self::Store
    }
}

mod action;
mod barrier;
mod bundle;
mod canary;
mod capture;
mod patch;

pub use action::{
    RecoveryActionOutcome, RecoveryActionService, RecoveryRequest, RecoveryUnsupportedReason,
};
pub use barrier::{RecoveryBarrierLocator, RecoveryBarrierService, RecoveryTerminalAck};
pub use bundle::{
    capture_recovery_bundle_until, pending_request_command, terminal_capture_command,
};
pub use canary::{
    HostCanaryDiagnostic, HostCanaryRequest, HostCanaryService, HostCanaryStatus,
    RegisteredHostInfo,
};
