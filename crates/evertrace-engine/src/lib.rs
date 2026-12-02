#![forbid(unsafe_code)]
#![deny(warnings)]

//! Minimal engine service boundary for the local daemon.

pub mod capture;
mod config_reload;
pub use config_reload::{ConfigReloadError, ConfigReloadResult, ConfigReloadService};
pub mod ingest;
pub mod jobs;
pub mod maintenance;
pub mod normalize;
pub mod procedure;
pub mod provider;
pub mod purge;
pub mod recall;
pub mod recovery;
pub mod repository;
pub mod search;
pub mod segmentation;
pub mod semantic;
mod service;
pub mod session_import;
pub mod work;

pub use evertrace_capture::RuntimeSnapshot;
pub use evertrace_codex::CodexCapabilities;
pub use evertrace_domain::config::EffectiveConfig;
pub use ingest::{DrainProgress, EvidenceIngestor, IngestError};
pub use jobs::{
    JobResultDisposition, RecoveryAction, SessionImportBudget, SessionImportError,
    SessionImportProgress, SessionImportWorker, SupportClosureAction, SynthesisPlanner,
    WriterActorError, WriterHandle, WriterTask, classify_job_result, expired_leases, open_writer,
    spawn_writer, support_closure_result,
};
pub use maintenance::{
    BackgroundLane, BackgroundProgress, BackgroundScheduler, BackgroundSchedulerError,
    QuiescedBackupRequest, ScheduledJob, select_jobs,
};
pub use normalize::{NormalizationSnapshot, NormalizeError, PhysicalNormalizer};
pub use recall::{RecallCueError, RecallCueOutcome, RecallCueService};
pub use recovery::*;
pub use service::{
    CompiledProjectionReader, ConfigReloadAudit, ConfigReloadOutcome, ConfigReloadSource,
    DeletionPreviewStatus, EXPORT_DOWNLOAD_MAX_CHUNK, EngineError, EngineService,
    HealthDispatchError, HealthSnapshot, HumanActionOutcome, HumanCompetingDetail,
    HumanContentState, HumanDeletionPreview, HumanDiagnosticCheck, HumanDiagnosticState,
    HumanDiagnostics, HumanExportDownloadFailure, HumanExportDownloadResult, HumanExportFileEntry,
    HumanExportResult, HumanExportSelection, HumanExportStatus, HumanForgetPreview,
    HumanGovernanceError, HumanGovernanceService, HumanJobState, HumanJobTerminalReason,
    HumanNegativeDecision, HumanNegativeReviewEvidence, HumanProposalReview, HumanProposalSummary,
    HumanRepositoryAccess, HumanRepositoryAccessAction, HumanRepositoryPurgePreview,
    HumanSemanticContent, HumanSemanticDetail, HumanTableDiagnostic, McpActionService,
    McpBindingAuthority, McpBindingError, McpBindingGrant, McpBindingIssue, McpItemPartition,
    McpResolvedScope, McpScopeMechanism, McpServiceAction, McpServiceError, McpServiceItem,
    McpServiceRequest, McpServiceResult, McpServiceStatus, RepositoryAccessEntry,
    RepositoryAccessOverview, RepositoryAccessWorktree, RepositoryInventoryRef, RuntimeMode,
    WebManagementOutcomeQuery, WebManagementOutcomeResult, WebProposalReview,
};
