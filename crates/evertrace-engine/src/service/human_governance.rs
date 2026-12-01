use crate::semantic::human_acceptance::{
    ALGORITHM_REVISION, command_context, core_membership_already_active, now_us,
    proposal_acceptance_eligibility,
};
pub use crate::semantic::human_acceptance::{
    HumanActionOutcome, HumanGovernanceError, HumanProposalDecision,
};

mod diagnostics;
mod export;
mod presentation;
mod reading;
mod searching;
pub use diagnostics::{
    HumanDiagnosticCheck, HumanDiagnosticState, HumanDiagnostics, HumanTableDiagnostic,
};
pub use export::{
    EXPORT_DOWNLOAD_MAX_CHUNK, HumanExportDownloadFailure, HumanExportDownloadResult,
    HumanExportFileEntry, HumanExportResult, HumanExportSelection, HumanExportStatus,
};
pub use presentation::{HumanContentState, HumanSemanticContent, HumanSemanticDetail, WebProposalReview};
pub use reading::HumanMemoryPreview;

use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use evertrace_capture::{CasDigest, CasStore, RuntimeSnapshot};
use evertrace_domain::{
    config::GlobalPromotionConfig,
    evidence::hex,
    ids::{
        AtomId, AttemptId, CommandId, CoreMembershipId, IntegrationEventId, JobId, ProcedureId,
        ProcedureNegativeEvidenceId, RepositoryId, RequestId, ResultEvidenceId, RevisionProposalId,
        SourceObservationId, WorktreeId,
    },
    procedure::{
        ProcedureNegativeReviewEvent, ProcedureNegativeReviewStatus, ProcedurePublicationState,
        ProcedureStateEvent, ProcedureStateReason,
    },
    purge::{ObjectDeletionTarget, ObjectReauthorizationRef, RepositoryPurgeBlocker},
    revision::RevisionId,
    semantic::{
        AtomProposalPayload, GlobalSuccessorSupportContract, GlobalSupportState,
        GlobalSupportValidationEvent, ProcedureProposalPayload, ProposalCreatedBy,
        ProposalEligibility, ProposalOperation, ProposalPayload, ProposalStatus, ProposalTargetId,
        ProposalTargetKind, RevisionProposal, SupportThresholdSnapshot,
    },
    work::{BoundaryStatus, CompetingResolutionStatus},
};
use evertrace_store::{
    BackupSummary as StoreBackupSummary, DurableJob, JobBudget, JobStatus, JobTerminalReason,
    JournalCommand, JournalEventDraft, JournalPayload, ObjectDeletionCandidateAdmissionView,
    ObjectDeletionCurrentView, ObjectFamily, ObjectRow, ObjectRowClass, ObjectRowKind,
    ProjectionSnapshot, QUIESCED_BACKUP_ALGORITHM_REVISION, QUIESCED_BACKUP_CREATE_JOB_KIND,
    QUIESCED_BACKUP_VERIFY_JOB_KIND, RuntimeSchedulerView, SemanticCurrentView, SourceKind,
    projections::{MarkNewAttemptCurrentView, WEB_PROCEDURE_SUSPEND_REVISION},
};

use crate::{
    WriterHandle,
    procedure::{
        ProcedureNegativeReviewDecision, ProcedureRevisionRequestResolution,
        ProcedureUsageCurrentView, request_procedure_revision, review_procedure_negative,
    },
    purge::{
        ObjectForgetLookup, RepositoryPurgeLookup, pending_object_forget_command,
        pending_repository_purge_command, select_object_forget, select_repository_purge,
    },
    semantic::{
        ProposalResolution, SupportDeprecateLookup, SupportReplacementLookup,
        compose_support_deprecate, compose_support_replacement, select_support_deprecate,
        select_support_replacement,
    },
    work::{
        WorkCommandContext,
        attempt::{
            MarkNewAttemptLookup, MarkNewAttemptResolution, mark_new_attempt,
            resolve_competing_selected, select_mark_new_attempt,
        },
    },
};

const MAX_PAGE: u16 = 64;
const MAX_REF: usize = 512;
const ATTEMPT_ACTION_UNAVAILABLE: HumanActionOutcome = HumanActionOutcome::Unavailable {
    reason: "attempt_source_unavailable",
};
const COMPETING_ACTION_UNAVAILABLE: HumanActionOutcome = HumanActionOutcome::Unavailable {
    reason: "competing_group_source_unavailable",
};
const COMPETING_GROUP_KIND: &str = "competing_attempt_group";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanSurface {
    Inbox,
    Explorer,
    System,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanRelationKind {
    ProposalEvidence,
    SupportDependencies,
}

#[derive(Clone, Copy, Debug)]
pub struct HumanRelatedRequest<'a> {
    pub relation: HumanRelationKind,
    pub source_stable_key: &'a str,
    pub expected_source_revision_ref: &'a str,
    pub expected_frontier: u64,
    pub after: Option<&'a str>,
    pub limit: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanRowClass {
    Object,
    Runtime,
    Projection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanObjectFamily {
    Evidence,
    Work,
    Atom,
    Procedure,
    RevisionProposal,
    Runtime,
    Projection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanItemCategory {
    Proposal,
    ProposalRevision,
    Support,
    NegativeReview,
    SegmentationCorrection,
    RecoveryCorrection,
    Assignment,
    CompetingResolution,
    AttemptResume,
    LaneLifecycle,
    CaptureIntegrity,
    WorktreeLineage,
    ReviewHold,
    Repository,
    Work,
    Semantic,
    Procedure,
    Research,
    RecoveryEvidence,
    Evidence,
    Runtime,
    Projection,
    SessionImport,
    SemanticDerivation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanSummary {
    pub reading_preview: Option<HumanMemoryPreview>,
    pub semantic_detail: Option<HumanSemanticDetail>,
    pub proposal_base: Option<HumanSemanticDetail>,
    pub proposal: Option<HumanProposalSummary>,
    pub proposal_review: Option<HumanProposalReview>,
    pub support_detail: Option<HumanSupportDetail>,
    pub competing_detail: Option<HumanCompetingDetail>,
    pub forget_preview: Option<Box<HumanForgetPreview>>,
    pub repository_purge_preview: Option<Box<HumanRepositoryPurgePreview>>,
    pub negative_review: Option<HumanNegativeReviewSummary>,
    pub system_detail: Option<HumanSystemDetail>,
    pub stable_key: String,
    pub row_class: HumanRowClass,
    pub family: HumanObjectFamily,
    pub category: HumanItemCategory,
    pub object_kind: String,
    pub object_ref: Option<String>,
    pub revision_ref: Option<String>,
    pub lifecycle: Option<String>,
    pub epistemic: Option<String>,
    pub authority: Option<String>,
    pub publication_state: Option<String>,
    pub support_state: Option<String>,
    pub scope_ref: Option<String>,
    pub native_event_time_us: Option<i64>,
    pub source_event_seq: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanJobState {
    Queued,
    Leased,
    Succeeded,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanJobTerminalReason {
    Completed,
    StaleGeneration,
    BudgetExhausted,
    SourceUnavailable,
    Unsupported,
    SourceReplaced,
    Revoked,
    IntegrityFailure,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanJobBudget {
    pub max_items: u32,
    pub max_bytes: Option<u64>,
    pub max_input_tokens: Option<u64>,
    pub max_output_tokens: Option<u64>,
    pub max_calls: Option<u32>,
    pub max_wall_time_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanBackupTableState {
    pub version: Option<u64>,
    pub frontier: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanBackupValidationResult {
    VerifiedBeforePublish,
    VerifyJobPassed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanBackupSummary {
    pub frontier: u64,
    pub journal: HumanBackupTableState,
    pub objects: HumanBackupTableState,
    pub relations: Option<HumanBackupTableState>,
    pub search: Option<HumanBackupTableState>,
    pub committed_source_watermark_count: u32,
    pub spool_source_watermark_count: u32,
    pub live_cas_count: u32,
    pub spool_cas_count: u32,
    pub spool_file_count: u32,
    pub spool_generation_count: u32,
    pub normal_spool_frame_count: u32,
    pub isolated_spool_frame_count: u32,
    pub emergency_gap_count: u32,
    pub quarantine_count: u32,
    pub runtime_outbox_watermark: u64,
    pub index_generation: u64,
    pub compiler_watermark: u64,
    pub effective_config_hash: [u8; 32],
    pub runtime_generation: u64,
    pub hook_current_generation: Option<u64>,
    pub hook_retained_generations: Vec<u64>,
    pub hook_pin_count: u32,
    pub session_pinned_hook_artifact_count: u32,
    pub object_deletion_generation: u64,
    pub repository_purge_generation: u64,
    pub file_count: u32,
    pub total_bytes: u64,
    pub required_space_bytes: u64,
    pub available_space_bytes_at_preflight: u64,
    pub validation_result: HumanBackupValidationResult,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HumanNativeHistoryCleanupAvailability {
    ExternalReaderExclusionUnverified,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanJobDetail {
    /// Current capability, not a historical execution or terminal result.
    pub native_history_cleanup_availability: Option<HumanNativeHistoryCleanupAvailability>,
    pub job_id: JobId,
    pub target_revision: String,
    pub target_watermark: u64,
    pub target_generation: u64,
    pub job_kind: String,
    pub algorithm_revision: String,
    pub model_id: Option<String>,
    pub priority: i16,
    pub state: HumanJobState,
    pub attempt: u32,
    pub backoff_until_us: Option<i64>,
    pub lease_until_us: Option<i64>,
    pub config_hash: [u8; 32],
    pub budget: HumanJobBudget,
    pub terminal_reason: Option<HumanJobTerminalReason>,
    pub terminal_result_ref: Option<String>,
    pub backup_summary: Option<HumanBackupSummary>,
    pub gc_report: Option<evertrace_store::optimize::GcReport>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HumanSystemDetail {
    Repository {
        repository_id: RepositoryId,
        repository_revision: u32,
        user_disabled: bool,
        trust_revoked: bool,
        revalidated_inventory_ref: Option<JobId>,
        worktree_id: Option<WorktreeId>,
    },
    CapabilityInventory {
        job_id: JobId,
        repository_id: RepositoryId,
        repository_revision: u32,
        worktree_id: WorktreeId,
        cwd: String,
        state: String,
        source_count: Option<u32>,
        signature_count: Option<u32>,
        unobserved_source_count: Option<u32>,
        unknown_contract_count: Option<u32>,
        asset_names: Vec<String>,
    },
    SessionImport {
        session_id: String,
        source_instance_id: String,
        body_state: String,
        access: String,
        workspace: String,
        repository_read_restrictions: Option<Vec<evertrace_domain::ids::RepositoryId>>,
    },
    Job {
        detail: Box<HumanJobDetail>,
    },
    Config {
        config_version: u32,
        effective_config_hash: [u8; 32],
        reload: Option<evertrace_store::ConfigReloadAudit>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanNegativeReviewSummary {
    pub negative_evidence_id: ProcedureNegativeEvidenceId,
    pub current_review_revision_id: RevisionId,
    pub status: ProcedureNegativeReviewStatus,
    pub available_decisions: Vec<HumanNegativeDecision>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanNegativeReviewEvidence {
    pub review_revision_id: RevisionId,
    pub status: ProcedureNegativeReviewStatus,
    pub choices: Vec<(HumanNegativeDecision, Vec<RevisionId>)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanProposalSummary {
    pub proposal_id: RevisionProposalId,
    pub current_revision_id: RevisionId,
    pub fingerprint: String,
    pub target_kind: ProposalTargetKind,
    pub target_id: Option<ProposalTargetId>,
    pub operation: ProposalOperation,
    pub base_revision_id: Option<RevisionId>,
    pub source_cohort_refs: Vec<String>,
    pub eligibility: ProposalEligibility,
    pub status: ProposalStatus,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanProposalReview {
    pub proposal: Box<RevisionProposal>,
    pub plain_accept_eligible: bool,
    pub merge_and_accept_eligible: bool,
    pub reauthorization: Option<ObjectReauthorizationRef>,
    pub capability_coverage: Option<evertrace_domain::inventory::CapabilityCoverageSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanSupportDetail {
    pub support_contract_revision_id: RevisionId,
    pub successor_ref: String,
    pub validation_revision_id: RevisionId,
    pub state: GlobalSupportState,
    pub dependency_generation: u64,
    pub provenance_degraded: bool,
    pub threshold: SupportThresholdSnapshot,
    pub support_revision_refs: Vec<RevisionId>,
    pub authorization_revision_refs: Vec<RevisionId>,
    pub surviving_support_refs: Vec<RevisionId>,
    pub invalid_or_missing_refs: Vec<RevisionId>,
    pub trigger_refs: Vec<String>,
    pub initial_replacement_payload: Option<Box<ProposalPayload>>,
    pub deprecate_available: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanCompetingDetail {
    pub expected_group_revision_id: RevisionId,
    pub eligible_attempt_ids: Vec<AttemptId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanForgetPreview {
    pub target: ObjectDeletionTarget,
    pub current_revision_id: RevisionId,
    pub exact_revision_ids: Vec<RevisionId>,
    pub deletion_generation: u64,
    pub shared_source_count: u32,
    pub suppressed_source_count: u32,
    pub suppression_ref_count: u32,
    pub downstream_support_revalidation_count: u32,
    pub dependent_procedure_review_hold_count: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanRepositoryPurgePreview {
    pub repository_id: RepositoryId,
    pub repository_revision: u32,
    pub deletion_generation: u64,
    pub planned_exclusive_cas_count: u32,
    pub shared_cas_retained_count: u32,
    pub repository_derived_global_dependency_count: u32,
    pub affected_session_count: u32,
    pub affected_evidence_receipt_capture_count: u32,
    pub affected_work_count: u32,
    pub affected_atom_count: u32,
    pub affected_procedure_count: u32,
    pub affected_experiment_run_count: u32,
    pub affected_result_evidence_count: u32,
    pub affected_artifact_count: u32,
    pub affected_recovery_count: u32,
    pub affected_recall_derived_count: u32,
    pub relationship_only_count: u32,
    pub estimated_reclaimable_bytes: Option<u64>,
    pub blockers: Vec<RepositoryPurgeBlocker>,
    pub downstream_support_revalidation_count: u32,
    pub dependent_procedure_review_hold_count: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanMemoryBrowsePage {
    pub page: HumanPage,
    pub query: evertrace_domain::query::MemoryBrowseQuery,
    pub total_count: Option<u64>,
    pub matching_count: Option<u64>,
    pub scope_available: bool,
    pub counts_complete: bool,
    pub unresolved_scope_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanPage {
    pub diagnostics: Option<HumanDiagnostics>,
    pub frontier: u64,
    pub status: HumanSnapshotStatus,
    pub degraded_reasons: Vec<HumanDegradedReason>,
    pub items: Vec<HumanSummary>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanSnapshotStatus {
    Ready,
    Degraded,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HumanDegradedReason {
    CurrentJobFailed,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HumanNegativeDecision {
    ResolveAsIneffective,
    DismissAttribution,
    ConfirmHarm,
    RequestRevision,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanRepositoryAccessAction {
    Disable,
    Enable,
    Rescan,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanRepositoryAccess {
    pub repository_id: RepositoryId,
    pub expected_repository_revision: u32,
    pub action: HumanRepositoryAccessAction,
    pub worktree_id: Option<WorktreeId>,
    pub inventory_ref: Option<JobId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeletionPreviewStatus {
    Available,
    NoDelta,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanDeletionPreview<T> {
    pub frontier: u64,
    pub status: DeletionPreviewStatus,
    pub preview: Option<T>,
    pub current_revision_ref: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryAccessWorktree {
    pub worktree_id: WorktreeId,
    pub worktree_revision: u32,
    pub kind: evertrace_domain::repository::WorktreeKind,
    pub label: Option<String>,
    pub has_path: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryInventoryRef {
    pub job_id: JobId,
    pub worktree_id: WorktreeId,
    pub repository_revision: u32,
    pub recorded_at_us: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryAccessEntry {
    pub repository_id: RepositoryId,
    pub repository_revision: u32,
    pub display_name: Option<String>,
    pub user_disabled: bool,
    pub trust_revoked: bool,
    pub read_allowed: bool,
    pub purged: bool,
    pub revalidated_inventory_ref: Option<JobId>,
    pub worktrees: Vec<RepositoryAccessWorktree>,
    pub latest_inventory_refs: Vec<RepositoryInventoryRef>,
    pub active_inventory_jobs: Vec<JobId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryAccessOverview {
    pub frontier: u64,
    pub items: Vec<RepositoryAccessEntry>,
    pub next_cursor: Option<RepositoryId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WebManagementOutcomeQuery {
    SessionImport {
        session_id: String,
        action: String,
    },
    RepositoryAccess {
        repository_id: RepositoryId,
        expected_repository_revision: u32,
        action: HumanRepositoryAccessAction,
    },
    ForgetObject {
        target: ObjectDeletionTarget,
        expected_deletion_generation: u64,
    },
    PurgeRepository {
        repository_id: RepositoryId,
        expected_repository_revision: u32,
        expected_deletion_generation: u64,
    },
    MaintenanceJob {
        kind: String,
    },
    Recovery {
        recovery_bundle_id: evertrace_domain::ids::RecoveryBundleId,
        target_worktree_instance_id: WorktreeId,
    },
    ConfigReload,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebManagementOutcomeResult {
    pub status: String,
    pub current_revision_ref: Option<String>,
    pub audit_event_ref: Option<String>,
    pub reason: Option<String>,
    pub job_id: Option<JobId>,
    pub job_status: Option<HumanJobState>,
    pub job_terminal_reason: Option<HumanJobTerminalReason>,
    pub deletion_phase: Option<evertrace_domain::purge::ObjectDeletionPhase>,
    pub purge_stage: Option<evertrace_domain::purge::ScopePurgeStage>,
    pub recovery_application_id: Option<evertrace_domain::ids::RecoveryApplicationId>,
    pub recovery_status: Option<evertrace_domain::repository::RecoveryApplicationStatus>,
    pub config_outcome: Option<evertrace_store::ConfigReloadOutcome>,
    pub config_source: Option<evertrace_store::ConfigReloadSource>,
    pub config_hash: Option<String>,
}

#[derive(Clone)]
pub struct HumanGovernanceService {
    writer: WriterHandle,
    effective_config_hash: [u8; 32],
    runtime_snapshot: Option<RuntimeSnapshot>,
    global_promotion: GlobalPromotionConfig,
    session_report:
        Option<std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::HostProbeReport>>>>,
    inventory_bindings: Option<crate::McpBindingAuthority>,
}

enum ActionRecordArchive<'a> {
    WorkResult(&'a mut crate::search::read_context::RelationArchiveBudget),
    CoreSources {
        cas_dir: &'a std::path::Path,
        budget: &'a mut crate::search::read_context::RelationArchiveBudget,
        verified: &'a mut BTreeSet<String>,
    },
}

impl HumanGovernanceService {
    pub fn acceptance(&self) -> crate::semantic::HumanAcceptanceService {
        crate::semantic::HumanAcceptanceService::new(
            self.writer.clone(),
            self.effective_config_hash,
            self.runtime_snapshot.clone(),
            self.global_promotion.clone(),
        )
    }

    pub fn with_inventory_bindings(mut self, bindings: crate::McpBindingAuthority) -> Self {
        self.inventory_bindings = Some(bindings);
        self
    }

    async fn inventory_detail(
        &self,
        snapshot: &ProjectionSnapshot,
        items: &mut [HumanSummary],
    ) -> Result<(), HumanGovernanceError> {
        for item in items {
            if let Some(review) = item.proposal_review.as_mut() {
                review.capability_coverage = self.proposal_coverage(snapshot, &review.proposal).await?;
            }
            if let Some(HumanSystemDetail::Repository {
                repository_id,
                worktree_id,
                ..
            }) = item.system_detail.as_mut()
            {
                let mut matches = snapshot
                    .data_rows()
                    .filter(|row| row.object_kind.as_deref() == Some("worktree"))
                    .filter_map(|row| row.payload_json.as_deref())
                    .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
                    .filter_map(|payload| match payload {
                        JournalPayload::WorktreeInstanceRecorded(value)
                            if value.repository_instance_id == *repository_id
                                && !value.lifecycle.is_terminal()
                                && value.current_path.is_some() =>
                        {
                            Some(value.worktree_instance_id)
                        }
                        _ => None,
                    });
                let first = matches.next();
                if matches.next().is_none() {
                    *worktree_id = first;
                }
            }
            let Some(HumanSystemDetail::CapabilityInventory {
                job_id,
                repository_revision,
                state,
                source_count,
                signature_count,
                unobserved_source_count,
                unknown_contract_count,
                asset_names,
                ..
            }) = item.system_detail.as_mut()
            else {
                continue;
            };
            let fact = snapshot
                .data_rows()
                .find(|row| row.row_id == item.stable_key)
                .and_then(|row| row.payload_json.as_deref())
                .and_then(|json| serde_json::from_str::<JournalPayload>(json).ok());
            let Some(JournalPayload::CapabilityInventoryRecorded(fact)) = fact else {
                return Err(HumanGovernanceError::Store);
            };
            if fact.job_id != *job_id {
                return Err(HumanGovernanceError::Store);
            }
            let current = self
                .writer
                .inventory_context(&fact.context, None)
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            let Some(repository) = current.repository else {
                *state = "unobserved".into();
                continue;
            };
            *repository_revision = repository.repository_revision;
            *state = if current.purge_pending_or_purged {
                "purged"
            } else if repository.user_disabled {
                "disabled"
            } else if repository
                .capability_state
                .as_ref()
                .is_some_and(|state| state.trust_revoked)
            {
                "revoked"
            } else {
                "stale"
            }
            .into();
            if matches!(state.as_str(), "purged" | "disabled" | "revoked") {
                continue;
            }
            let (Some(runtime), Some(bindings)) =
                (&self.runtime_snapshot, &self.inventory_bindings)
            else {
                continue;
            };
            if let Some(body) = crate::repository::inventory_read_assessment(
                &self.writer,
                bindings,
                runtime,
                &fact,
                std::time::Instant::now() + crate::repository::SESSION_ROOT_PROBE_BUDGET,
            )
            .await
            .map_err(|_| HumanGovernanceError::Store)?
            {
                *state = "ready".into();
                *source_count = Some(
                    body.sources
                        .len()
                        .try_into()
                        .map_err(|_| HumanGovernanceError::Store)?,
                );
                *signature_count = Some(
                    body.signatures
                        .len()
                        .try_into()
                        .map_err(|_| HumanGovernanceError::Store)?,
                );
                *unobserved_source_count = Some(
                    body.sources
                        .iter()
                        .filter(|source| !source.observed)
                        .count() as u32,
                );
                *unknown_contract_count = Some(
                    body.signatures
                        .iter()
                        .filter(|signature| {
                            signature.triggers.is_none()
                                || signature.preconditions.is_none()
                                || signature.key_actions.is_none()
                                || signature.outputs.is_none()
                                || signature.validation.is_none()
                                || signature.failure_boundaries.is_none()
                        })
                        .count() as u32,
                );
                *asset_names = body
                    .signatures
                    .iter()
                    .take(16)
                    .map(|signature| {
                        signature
                            .authored_name
                            .as_deref()
                            .unwrap_or("authored name unknown")
                            .chars()
                            .filter(|character| !character.is_control())
                            .take(128)
                            .collect()
                    })
                    .collect();
            }
        }
        Ok(())
    }

    pub fn with_session_report(
        mut self,
        report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::HostProbeReport>>>,
    ) -> Self {
        self.session_report = Some(report);
        self
    }

    async fn restrict_import_evidence(
        &self,
        snapshot: &ProjectionSnapshot,
        items: &mut [HumanSummary],
    ) -> Result<(), HumanGovernanceError> {
        let selected = items
            .iter()
            .map(|item| item.stable_key.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let rows = snapshot
            .data_rows()
            .filter(|row| selected.contains(row.row_id.as_str()))
            .collect::<Vec<_>>();
        let report = match &self.session_report {
            Some(report) => report.read().await.clone(),
            None => None,
        };
        let mut blocked = crate::session_import::blocked_source_rows(
            &self.writer,
            report.as_ref(),
            snapshot,
            &rows,
        )
        .await
        .map_err(|_| HumanGovernanceError::Store)?;
        let scopes = crate::repository::row_repository_contexts(snapshot, &rows)
            .map_err(|_| HumanGovernanceError::Store)?;
        let ids = scopes.values().flatten().copied().collect();
        let (repositories, _) = crate::repository::repository_read_assessment(
            &self.writer,
            ids,
            &crate::repository::RepositoryReadAuthority::observed(report.as_ref()),
            std::time::Instant::now() + crate::repository::SESSION_ROOT_PROBE_BUDGET,
        )
        .await
        .map_err(|_| HumanGovernanceError::Store)?;
        blocked.extend(
            scopes
                .into_iter()
                .filter(|(_, ids)| !ids.is_disjoint(&repositories))
                .map(|(row, _)| row.to_owned()),
        );
        for item in items {
            if blocked.contains(&item.stable_key) {
                item.proposal_review = None;
                item.semantic_detail = None;
                item.proposal_base = None;
                item.support_detail = None;
            }
        }
        Ok(())
    }
    pub fn for_config(
        &self,
        config: &evertrace_domain::config::EffectiveConfig,
    ) -> Result<Self, crate::ConfigReloadError> {
        let mut operation = self.clone();
        operation.effective_config_hash = config.hash();
        operation.global_promotion = config.config().global_promotion.clone();
        operation.runtime_snapshot = self
            .runtime_snapshot
            .as_ref()
            .map(|runtime| crate::config_reload::operation_runtime(runtime, config))
            .transpose()?;
        Ok(operation)
    }

    pub fn new(writer: WriterHandle, effective_config_hash: [u8; 32]) -> Self {
        Self {
            writer,
            effective_config_hash,
            runtime_snapshot: None,
            global_promotion: GlobalPromotionConfig::default(),
            session_report: None,
            inventory_bindings: None,
        }
    }

    pub fn with_acceptance(
        writer: WriterHandle,
        effective_config_hash: [u8; 32],
        runtime_snapshot: RuntimeSnapshot,
        global_promotion: GlobalPromotionConfig,
    ) -> Self {
        Self {
            writer,
            effective_config_hash,
            runtime_snapshot: Some(runtime_snapshot),
            global_promotion,
            session_report: None,
            inventory_bindings: None,
        }
    }

    pub(crate) async fn proposal_accessible(
        &self,
        snapshot: &ProjectionSnapshot,
        proposal: &RevisionProposal,
    ) -> Result<bool, HumanGovernanceError> {
        let id = proposal.proposal_id.to_string();
        let revision = proposal.proposal_revision_id.to_string();
        let Some(row) = snapshot.data_rows().find(|row| {
            row.object_kind.as_deref() == Some("revision_proposal_revision")
                && row.object_id.as_deref() == Some(id.as_str())
                && row.current_revision_id.as_deref() == Some(revision.as_str())
        }) else {
            return Ok(false);
        };
        match self
            .readable_row(
                snapshot,
                row,
                std::time::Instant::now() + presentation::READ_DEADLINE,
            )
            .await
        {
            Ok(()) => Ok(true),
            Err(export::Failure::Denied) => Ok(false),
            Err(_) => Err(HumanGovernanceError::Store),
        }
    }

    pub async fn reconcile_reserved_once(&self) -> Result<(), HumanGovernanceError> {
        self.acceptance().reconcile_reserved_once().await
    }

    pub async fn list(
        &self,
        surface: HumanSurface,
        expected_frontier: Option<u64>,
        after: Option<&str>,
        limit: u16,
    ) -> Result<Result<HumanPage, u64>, HumanGovernanceError> {
        self.list_selected(surface, expected_frontier, after, limit, None)
            .await
    }

    pub async fn browse_memories(
        &self,
        query: evertrace_domain::query::MemoryBrowseQuery,
        expected_frontier: Option<u64>,
        after: Option<&str>,
        limit: u16,
    ) -> Result<Result<HumanMemoryBrowsePage, u64>, HumanGovernanceError> {
        query
            .validate()
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        if limit == 0 || limit > MAX_PAGE {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let cursor = after
            .map(|raw| {
                if raw.len() > 2048 {
                    return Err(HumanGovernanceError::InvalidInput);
                }
                let value: evertrace_domain::query::MemoryBrowseCursor =
                    serde_json::from_str(raw).map_err(|_| HumanGovernanceError::InvalidInput)?;
                value
                    .validate_for(&query)
                    .map_err(|_| HumanGovernanceError::InvalidInput)?;
                Ok(value)
            })
            .transpose()?;
        if cursor
            .as_ref()
            .is_some_and(|cursor| expected_frontier != Some(cursor.frontier))
        {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let context = self
            .writer
            .memory_browse_context(&query, cursor.as_ref(), usize::from(limit))
            .await
            .map_err(|error| match error {
                crate::WriterActorError::InvalidInput => HumanGovernanceError::InvalidInput,
                _ => HumanGovernanceError::Store,
            })?;
        if expected_frontier.is_some_and(|frontier| frontier != context.page.frontier) {
            return Ok(Err(context.page.frontier));
        }
        let mut page = memories_page(context.page)?;
        for item in &mut page.items {
            item.native_event_time_us = context.event_times.get(&item.source_event_seq).copied();
        }
        self.reading_previews(&mut page.items).await;
        Ok(Ok(HumanMemoryBrowsePage {
            page,
            query,
            total_count: context.total_count,
            matching_count: context.matching_count,
            scope_available: context.scope_available,
            counts_complete: context.counts_complete,
            unresolved_scope_count: context.unresolved_scope_count,
        }))
    }

    pub async fn list_selected(
        &self,
        surface: HumanSurface,
        expected_frontier: Option<u64>,
        after: Option<&str>,
        limit: u16,
        selection: Option<HumanExplorerListSelection>,
    ) -> Result<Result<HumanPage, u64>, HumanGovernanceError> {
        if selection.is_some() && surface != HumanSurface::Explorer {
            return Err(HumanGovernanceError::InvalidInput);
        }
        if limit == 0 || limit > MAX_PAGE || after.is_some_and(|value| !valid_ref(value)) {
            return Err(HumanGovernanceError::InvalidInput);
        }
        if surface == HumanSurface::Inbox {
            let context = self
                .writer
                .inbox_current_context(after.map(str::to_owned), usize::from(limit), true)
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            if expected_frontier.is_some_and(|frontier| frontier != context.frontier) {
                return Ok(Err(context.frontier));
            }
            return Ok(Ok(inbox_page(context)?));
        }
        if selection == Some(HumanExplorerListSelection::Capture) {
            let context = self
                .writer
                .capture_current_context(after.map(str::to_owned), None, usize::from(limit))
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            if expected_frontier.is_some_and(|frontier| frontier != context.frontier) {
                return Ok(Err(context.frontier));
            }
            return Ok(Ok(presentation::capture_page(context)));
        }
        if selection == Some(HumanExplorerListSelection::Memories) {
            let context = self
                .writer
                .memories_current_context(after.map(str::to_owned), usize::from(limit))
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            if expected_frontier.is_some_and(|frontier| frontier != context.frontier) {
                return Ok(Err(context.frontier));
            }
            return Ok(Ok(memories_page(context)?));
        }
        let snapshot = if surface == HumanSurface::System {
            self.writer
                .read_diagnostics()
                .await
                .map_err(|_| HumanGovernanceError::Store)?
                .objects
                .ok_or(HumanGovernanceError::Store)?
        } else {
            self.writer
                .project_objects()
                .await
                .map_err(|_| HumanGovernanceError::Store)?
        };
        if expected_frontier.is_some_and(|frontier| frontier != snapshot.frontier) {
            return Ok(Err(snapshot.frontier));
        }
        let mut result = page_selected(
            &snapshot,
            surface,
            after,
            usize::from(limit),
            false,
            selection,
        )?;
        if surface == HumanSurface::Explorer {
            self.restrict_import_evidence(&snapshot, &mut result.items)
                .await?;
        }
        Ok(Ok(result))
    }

    pub async fn diagnostics(
        &self,
        config: &evertrace_domain::config::EffectiveConfig,
        host: Option<crate::HostCanaryDiagnostic>,
    ) -> Result<(u64, HumanDiagnostics), HumanGovernanceError> {
        let native = self
            .writer
            .read_diagnostics()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let observed_frontier = native.tables[0]
            .checkpoint
            .or(native.tables[1].checkpoint)
            .ok_or(HumanGovernanceError::Store)?;
        let mut diagnostic =
            diagnostics::compile(config, self.runtime_snapshot.as_ref(), &native, host);
        if native.objects.is_none()
            && let Some(check) = diagnostic
                .checks
                .iter_mut()
                .find(|check| check.name == "objects_rows")
        {
            check.state = HumanDiagnosticState::Unavailable;
        }
        Ok((observed_frontier, diagnostic))
    }

    pub async fn repository_access_overview(
        &self,
        after: Option<RepositoryId>,
        limit: u16,
    ) -> Result<RepositoryAccessOverview, HumanGovernanceError> {
        use evertrace_store::projections::INVENTORY_JOB_KIND;
        if limit == 0 || limit > MAX_PAGE {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let repositories =
            evertrace_store::repository::RepositoryCurrentView::from_snapshot(&snapshot)
                .map_err(|_| HumanGovernanceError::Store)?;
        let purges = evertrace_store::ScopePurgeCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let jobs = RuntimeSchedulerView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let mut inventories = BTreeMap::<RepositoryId, Vec<RepositoryInventoryRef>>::new();
        for row in snapshot
            .data_rows()
            .filter(|row| row.object_kind.as_deref() == Some("capability_inventory"))
        {
            if let Some(json) = row.payload_json.as_deref()
                && let Ok(JournalPayload::CapabilityInventoryRecorded(fact)) =
                    serde_json::from_str::<JournalPayload>(json)
            {
                inventories
                    .entry(fact.context.repository_id)
                    .or_default()
                    .push(RepositoryInventoryRef {
                        job_id: fact.job_id,
                        worktree_id: fact.context.worktree_id,
                        repository_revision: fact.repository_revision,
                        recorded_at_us: fact.recorded_at_us,
                    });
            }
        }
        for list in inventories.values_mut() {
            list.sort_by(|left, right| {
                right
                    .recorded_at_us
                    .cmp(&left.recorded_at_us)
                    .then_with(|| right.job_id.cmp(&left.job_id))
            });
            list.truncate(8);
        }
        let mut all_ids = repositories
            .repositories
            .keys()
            .copied()
            .filter(|id| after.is_none_or(|cursor| *id > cursor))
            .collect::<Vec<_>>();
        all_ids.sort();
        let next_cursor = (all_ids.len() > usize::from(limit))
            .then(|| all_ids.get(usize::from(limit) - 1).copied())
            .flatten();
        let mut items = Vec::new();
        for repo_id in all_ids.into_iter().take(usize::from(limit)) {
            let repo = &repositories.repositories[&repo_id];
            let purged = purges.events.contains_key(&repo_id);
            let mut worktrees = repositories
                .worktrees
                .values()
                .filter(|wt| wt.repository_instance_id == repo_id && !wt.lifecycle.is_terminal())
                .map(|wt| RepositoryAccessWorktree {
                    worktree_id: wt.worktree_instance_id,
                    worktree_revision: wt.worktree_revision,
                    kind: wt.kind,
                    label: wt.current_path.as_deref().and_then(path_basename),
                    has_path: wt.current_path.is_some(),
                })
                .collect::<Vec<_>>();
            worktrees.sort_by_key(|item| item.worktree_id);
            let active_inventory_jobs = jobs
                .jobs
                .iter()
                .filter(|job| {
                    job.kind == INVENTORY_JOB_KIND
                        && matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                        && job.target_revision.starts_with(&format!("{repo_id}@"))
                })
                .map(|job| job.job_id)
                .collect();
            items.push(RepositoryAccessEntry {
                repository_id: repo_id,
                repository_revision: repo.repository_revision,
                display_name: path_basename(&repo.current_path),
                user_disabled: repo.user_disabled,
                trust_revoked: repo
                    .capability_state
                    .as_ref()
                    .is_some_and(|state| state.trust_revoked),
                read_allowed: crate::repository::repository_read_gate(repo, purged),
                purged,
                revalidated_inventory_ref: repo
                    .capability_state
                    .as_ref()
                    .and_then(|state| state.revalidated_inventory_ref),
                worktrees,
                latest_inventory_refs: inventories.remove(&repo_id).unwrap_or_default(),
                active_inventory_jobs,
            });
        }
        Ok(RepositoryAccessOverview {
            frontier: snapshot.frontier,
            items,
            next_cursor,
        })
    }

    pub async fn forget_preview(
        &self,
        target: ObjectDeletionTarget,
    ) -> Result<HumanDeletionPreview<HumanForgetPreview>, HumanGovernanceError> {
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        match select_object_forget(&snapshot, target).map_err(|_| HumanGovernanceError::Store)? {
            ObjectForgetLookup::Available(preview) => Ok(HumanDeletionPreview {
                frontier: snapshot.frontier,
                status: DeletionPreviewStatus::Available,
                current_revision_ref: Some(preview.current_revision_id.to_string()),
                preview: Some(HumanForgetPreview {
                    target: preview.target,
                    current_revision_id: preview.current_revision_id,
                    exact_revision_ids: preview.exact_revision_ids,
                    deletion_generation: preview.deletion_generation,
                    shared_source_count: preview.shared_source_count,
                    suppressed_source_count: preview.suppressed_source_count,
                    suppression_ref_count: preview.suppression_ref_count,
                    downstream_support_revalidation_count: u32::try_from(
                        preview.downstream_support_impacts.len(),
                    )
                    .map_err(|_| HumanGovernanceError::Store)?,
                    dependent_procedure_review_hold_count: u32::try_from(
                        preview.dependent_procedure_impacts.len(),
                    )
                    .map_err(|_| HumanGovernanceError::Store)?,
                }),
            }),
            ObjectForgetLookup::NoDelta(event) => Ok(HumanDeletionPreview {
                frontier: snapshot.frontier,
                status: DeletionPreviewStatus::NoDelta,
                preview: None,
                current_revision_ref: Some(deletion_revision_ref(&event)),
            }),
            ObjectForgetLookup::Unavailable => Ok(HumanDeletionPreview {
                frontier: snapshot.frontier,
                status: DeletionPreviewStatus::Unavailable,
                preview: None,
                current_revision_ref: current_object_deletion_revision(&snapshot, target),
            }),
        }
    }

    pub async fn repository_purge_preview(
        &self,
        repository_id: RepositoryId,
        expected_repository_revision: u32,
    ) -> Result<HumanDeletionPreview<HumanRepositoryPurgePreview>, HumanGovernanceError> {
        if expected_repository_revision == 0 {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        match select_repository_purge(&snapshot, repository_id, expected_repository_revision)
            .map_err(|_| HumanGovernanceError::Store)?
        {
            RepositoryPurgeLookup::Available(preview) => {
                let estimated_reclaimable_bytes = self.runtime_snapshot.as_ref().and_then(|rt| {
                    let cas = CasStore::open(rt.cas_dir.clone()).ok()?;
                    preview
                        .exclusive_cas_refs
                        .iter()
                        .try_fold(0_u64, |total, reference| {
                            let digest = CasDigest::from_str(reference).ok()?;
                            total.checked_add(cas.encoded_blob_length(&digest).ok()?)
                        })
                });
                Ok(HumanDeletionPreview {
                    frontier: snapshot.frontier,
                    status: DeletionPreviewStatus::Available,
                    current_revision_ref: Some(format!(
                        "{repository_id}@{expected_repository_revision}"
                    )),
                    preview: Some(HumanRepositoryPurgePreview {
                        repository_id,
                        repository_revision: expected_repository_revision,
                        deletion_generation: preview.deletion_generation,
                        planned_exclusive_cas_count: preview
                            .physical_item_count()
                            .map_err(|_| HumanGovernanceError::Store)?,
                        shared_cas_retained_count: preview.shared_cas_count,
                        repository_derived_global_dependency_count: preview
                            .repository_derived_global_dependency_count,
                        affected_session_count: preview.affected_session_count,
                        affected_evidence_receipt_capture_count: preview
                            .affected_evidence_receipt_capture_count,
                        affected_work_count: preview.affected_work_count,
                        affected_atom_count: preview.affected_atom_count,
                        affected_procedure_count: preview.affected_procedure_count,
                        affected_experiment_run_count: preview.affected_experiment_run_count,
                        affected_result_evidence_count: preview.affected_result_evidence_count,
                        affected_artifact_count: preview.affected_artifact_count,
                        affected_recovery_count: preview.affected_recovery_count,
                        affected_recall_derived_count: preview.affected_recall_derived_count,
                        relationship_only_count: preview.relationship_only_count,
                        estimated_reclaimable_bytes,
                        blockers: preview.blockers,
                        downstream_support_revalidation_count: u32::try_from(
                            preview.downstream_support_impacts.len(),
                        )
                        .map_err(|_| HumanGovernanceError::Store)?,
                        dependent_procedure_review_hold_count: u32::try_from(
                            preview.dependent_procedure_impacts.len(),
                        )
                        .map_err(|_| HumanGovernanceError::Store)?,
                    }),
                })
            }
            RepositoryPurgeLookup::NoDelta(progress) => Ok(HumanDeletionPreview {
                frontier: snapshot.frontier,
                status: DeletionPreviewStatus::NoDelta,
                preview: None,
                current_revision_ref: Some(scope_purge_revision_ref(&progress)),
            }),
            RepositoryPurgeLookup::Unavailable => Ok(HumanDeletionPreview {
                frontier: snapshot.frontier,
                status: DeletionPreviewStatus::Unavailable,
                preview: None,
                current_revision_ref: current_repository_purge_revision(&snapshot, repository_id),
            }),
        }
    }

    pub async fn web_management_outcome(
        &self,
        request_id: RequestId,
        query: WebManagementOutcomeQuery,
    ) -> Result<WebManagementOutcomeResult, HumanGovernanceError> {
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let committed = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let job_id = JobId::from_uuid(request_id.as_uuid()).ok();
        let scheduler = RuntimeSchedulerView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let find_job = |id: JobId| scheduler.jobs.iter().find(|job| job.job_id == id).cloned();
        let mut base = WebManagementOutcomeResult {
            status: "unknown".into(),
            current_revision_ref: None,
            audit_event_ref: None,
            reason: None,
            job_id: None,
            job_status: None,
            job_terminal_reason: None,
            deletion_phase: None,
            purge_stage: None,
            recovery_application_id: None,
            recovery_status: None,
            config_outcome: None,
            config_source: None,
            config_hash: None,
        };
        let Some(committed) = committed else {
            return Ok(base);
        };
        match query {
            WebManagementOutcomeQuery::SessionImport { session_id, action } => {
                use evertrace_store::{SessionAccessDecision, SessionBodyState, SessionImportEventKind};
                let matched = committed.payloads.iter().enumerate().find(|(_, payload)| {
                    matches!(
                        payload,
                        JournalPayload::SessionImportEventRecorded(event)
                            if event.session_id == session_id
                                && matches!(
                                    (&event.event, action.as_str()),
                                    (
                                        SessionImportEventKind::BodyStateAdvanced {
                                            body_state: SessionBodyState::Queued,
                                            ..
                                        },
                                        "queue_import"
                                    ) | (
                                        SessionImportEventKind::AccessDecision {
                                            decision: SessionAccessDecision::Revoked,
                                            ..
                                        },
                                        "revoke_access"
                                    )
                                )
                    )
                });
                if let Some((ordinal, _)) = matched {
                    base.status = "applied".into();
                    base.audit_event_ref = committed.event_ids.get(ordinal).cloned();
                }
            }
            WebManagementOutcomeQuery::RepositoryAccess {
                repository_id,
                expected_repository_revision,
                action,
            } => {
                let matched = committed.payloads.iter().enumerate().find_map(|(ordinal, p)| {
                    match p {
                        JournalPayload::RepositoryInstanceRecorded(repo)
                            if action == HumanRepositoryAccessAction::Disable
                                && repo.repository_id == repository_id
                                && repo.user_disabled
                                && repo.predecessor_revision
                                    == Some(expected_repository_revision) =>
                        {
                            Some((ordinal, format!("{}@{}", repo.repository_id, repo.repository_revision), None))
                        }
                        JournalPayload::JobState(job)
                            if action != HumanRepositoryAccessAction::Disable
                                && Some(job.job_id) == job_id =>
                        {
                            Some((ordinal, job.job_id.to_string(), Some(job.job_id)))
                        }
                        _ => None,
                    }
                });
                if let Some((ordinal, rev_ref, jid)) = matched {
                    base.status = "applied".into();
                    base.current_revision_ref = Some(rev_ref);
                    base.audit_event_ref = committed.event_ids.get(ordinal).cloned();
                    if let Some(jid) = jid {
                        attach_job_outcome(&mut base, find_job(jid).as_ref(), jid);
                    }
                }
            }
            WebManagementOutcomeQuery::ForgetObject {
                target,
                expected_deletion_generation,
            } => {
                let matched = committed.payloads.iter().enumerate().find_map(|(ordinal, p)| {
                    match p {
                        JournalPayload::ObjectDeletionLedgerRecorded(event)
                            if event.target == target
                                && event.deletion_generation == expected_deletion_generation =>
                        {
                            Some((ordinal, event))
                        }
                        _ => None,
                    }
                });
                if let Some((ordinal, event)) = matched {
                    base.status = "applied".into();
                    base.current_revision_ref = Some(deletion_revision_ref(event));
                    base.audit_event_ref = committed.event_ids.get(ordinal).cloned();
                    let current = ObjectDeletionCurrentView::from_snapshot(&snapshot)
                        .map_err(|_| HumanGovernanceError::Store)?;
                    base.deletion_phase = current.events.get(&target).map(|item| item.phase);
                    attach_job_outcome(
                        &mut base,
                        find_job(event.purge_job_id).as_ref(),
                        event.purge_job_id,
                    );
                }
            }
            WebManagementOutcomeQuery::PurgeRepository {
                repository_id,
                expected_repository_revision,
                expected_deletion_generation,
            } => {
                let matched = committed.payloads.iter().enumerate().find_map(|(ordinal, p)| {
                    match p {
                        JournalPayload::ScopePurgeProgressRecorded(progress)
                            if progress.target.repository_id() == repository_id
                                && progress.target.repository_revision()
                                    == expected_repository_revision
                                && progress.deletion_generation
                                    == expected_deletion_generation =>
                        {
                            Some((ordinal, progress))
                        }
                        _ => None,
                    }
                });
                if let Some((ordinal, progress)) = matched {
                    base.status = "applied".into();
                    base.current_revision_ref = Some(scope_purge_revision_ref(progress));
                    base.audit_event_ref = committed.event_ids.get(ordinal).cloned();
                    let current = evertrace_store::ScopePurgeCurrentView::from_snapshot(&snapshot)
                        .map_err(|_| HumanGovernanceError::Store)?;
                    base.purge_stage = current
                        .events
                        .get(&repository_id)
                        .map(|item| item.stage);
                    attach_job_outcome(
                        &mut base,
                        find_job(progress.purge_job_id).as_ref(),
                        progress.purge_job_id,
                    );
                }
            }
            WebManagementOutcomeQuery::MaintenanceJob { kind } => {
                let expected_kind = match kind.as_str() {
                    "create_backup" => QUIESCED_BACKUP_CREATE_JOB_KIND,
                    "verify_backup" => QUIESCED_BACKUP_VERIFY_JOB_KIND,
                    "collect_garbage" => evertrace_store::optimize::GC_ALGORITHM_REVISION,
                    _ => return Err(HumanGovernanceError::InvalidInput),
                };
                let matched = committed.payloads.iter().enumerate().find_map(|(ordinal, p)| {
                    match p {
                        JournalPayload::JobState(job)
                            if Some(job.job_id) == job_id && job.kind == expected_kind =>
                        {
                            Some((ordinal, job))
                        }
                        _ => None,
                    }
                });
                if let Some((ordinal, job)) = matched {
                    base.status = "applied".into();
                    base.current_revision_ref = Some(job.job_id.to_string());
                    base.audit_event_ref = committed.event_ids.get(ordinal).cloned();
                    let live = find_job(job.job_id);
                    attach_job_outcome(&mut base, live.as_ref().or(Some(job)), job.job_id);
                }
            }
            WebManagementOutcomeQuery::Recovery {
                recovery_bundle_id,
                target_worktree_instance_id,
            } => {
                let app_id = evertrace_domain::ids::RecoveryApplicationId::from_uuid(
                    request_id.as_uuid(),
                )
                .map_err(|_| HumanGovernanceError::InvalidInput)?;
                let matched = committed.payloads.iter().enumerate().find_map(|(ordinal, p)| {
                    match p {
                        JournalPayload::RecoveryApplicationRecorded(app)
                            if app.recovery_application_id == app_id
                                && app.recovery_bundle_id == recovery_bundle_id
                                && app.target_worktree_instance_id
                                    == target_worktree_instance_id =>
                        {
                            Some((ordinal, app))
                        }
                        _ => None,
                    }
                });
                if let Some((ordinal, app)) = matched {
                    let current =
                        evertrace_store::projections::RecoveryCurrentView::from_snapshot(&snapshot)
                            .map_err(|_| HumanGovernanceError::Store)?
                            .state
                            .applications
                            .get(&app_id)
                            .cloned();
                    let active = current.as_ref().unwrap_or(app);
                    base.status = "applied".into();
                    base.current_revision_ref = Some(active.revision_id.to_string());
                    base.audit_event_ref = committed.event_ids.get(ordinal).cloned();
                    base.recovery_application_id = Some(app_id);
                    base.recovery_status = Some(active.application_status);
                }
            }
            WebManagementOutcomeQuery::ConfigReload => {
                let matched = committed.payloads.iter().enumerate().find_map(|(ordinal, p)| {
                    match p {
                        JournalPayload::ConfigAudit(audit) => Some((ordinal, audit)),
                        _ => None,
                    }
                });
                if let Some((ordinal, audit)) = matched {
                    base.status = "applied".into();
                    base.config_hash = Some(hex(&audit.effective_config_hash));
                    base.audit_event_ref = committed.event_ids.get(ordinal).cloned();
                    if let Some(detail) = &audit.reload {
                        base.config_outcome = Some(detail.outcome);
                        base.config_source = Some(detail.source);
                    }
                }
            }
        }
        Ok(base)
    }

    pub async fn list_system(
        &self,
        config: &evertrace_domain::config::EffectiveConfig,
        host: Option<crate::HostCanaryDiagnostic>,
        jobs_only: bool,
        expected_frontier: Option<u64>,
        after: Option<&str>,
        limit: u16,
    ) -> Result<Result<HumanPage, u64>, HumanGovernanceError> {
        if limit == 0 || limit > MAX_PAGE || after.is_some_and(|value| !valid_ref(value)) {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let native = self
            .writer
            .read_diagnostics()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let observed_frontier = native.tables[0]
            .checkpoint
            .or(native.tables[1].checkpoint)
            .ok_or(HumanGovernanceError::Store)?;
        let mut diagnostic =
            diagnostics::compile(config, self.runtime_snapshot.as_ref(), &native, host);
        let current_page = if jobs_only {
            native
                .objects
                .as_ref()
                .map(|snapshot| {
                    page(
                        snapshot,
                        HumanSurface::System,
                        after,
                        usize::from(limit),
                        true,
                    )
                })
                .transpose()?
        } else {
            native.objects.as_ref().and_then(|snapshot| {
                page(
                    snapshot,
                    HumanSurface::System,
                    after,
                    usize::from(limit),
                    false,
                )
                .ok()
            })
        };
        if current_page.is_none()
            && let Some(check) = diagnostic
                .checks
                .iter_mut()
                .find(|check| check.name == "objects_rows")
        {
            check.state = HumanDiagnosticState::Unavailable;
        }
        let mut result = current_page.unwrap_or_else(|| HumanPage {
            frontier: observed_frontier,
            status: HumanSnapshotStatus::Ready,
            degraded_reasons: Vec::new(),
            items: Vec::new(),
            next_cursor: None,
            diagnostics: None,
        });
        if expected_frontier.is_some_and(|frontier| frontier != result.frontier) {
            return Ok(Err(result.frontier));
        }
        // Failed terminal jobs remain visible history, not a permanent global health verdict.
        result.status = HumanSnapshotStatus::Ready;
        result.degraded_reasons.clear();
        result.diagnostics = Some(diagnostic);
        Ok(Ok(result))
    }

    pub async fn detail(
        &self,
        surface: HumanSurface,
        object_ref: &str,
        expected_frontier: u64,
        expected_revision_ref: Option<&str>,
    ) -> Result<Result<HumanPage, (u64, Option<String>)>, HumanGovernanceError> {
        if !valid_ref(object_ref) || expected_revision_ref.is_some_and(|value| !valid_ref(value)) {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let source_ref = object_ref
            .strip_prefix("object:evidence:source_observation:")
            .or_else(|| object_ref.strip_prefix("object:evidence:source_receipt:"))
            .unwrap_or(object_ref);
        if surface == HumanSurface::Explorer
            && (source_ref
                .parse::<evertrace_domain::ids::SourceObservationId>()
                .is_ok()
                || source_ref
                    .parse::<evertrace_domain::ids::SourceReceiptId>()
                    .is_ok())
        {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        // An unrelated journal append must not invalidate an exact revision read.
        // Resolve against current access rules, but never claim a future frontier.
        if snapshot.frontier < expected_frontier {
            return Ok(Err((snapshot.frontier, None)));
        }
        let mut matching = surface_rows(&snapshot, surface)?
            .into_iter()
            .filter(|row| {
                row.row_id == object_ref
                    || row.object_id.as_deref() == Some(object_ref)
                    || row.current_revision_id.as_deref() == Some(object_ref)
            })
            .collect::<Vec<_>>();
        if matching.iter().any(|row| {
            matches!(
                row.object_kind.as_deref(),
                Some("source_receipt" | "source_observation")
            )
        }) {
            return Err(HumanGovernanceError::InvalidInput);
        }
        // Stable row locators are exact. A logical fact reference must not be
        // made ambiguous by derived projections carrying the same revision.
        if matching.iter().any(|row| row.row_id == object_ref) {
            matching.retain(|row| row.row_id == object_ref);
        } else if matching.iter().any(|row| {
            row.row_class == Some(ObjectRowClass::Object)
                && row.object_id.as_deref() == Some(object_ref)
        }) {
            matching.retain(|row| {
                row.row_class == Some(ObjectRowClass::Object)
                    && row.object_id.as_deref() == Some(object_ref)
            });
        }
        if let Some(expected) = expected_revision_ref {
            if matching
                .iter()
                .any(|row| row.current_revision_id.as_deref() == Some(expected))
            {
                matching.retain(|row| row.current_revision_id.as_deref() == Some(expected));
            } else if let Some(current) = matching
                .iter()
                .max_by_key(|row| row.source_event_seq)
                .and_then(|row| row.current_revision_id.clone())
            {
                return Ok(Err((snapshot.frontier, Some(current))));
            }
        }
        if matching.len() > 1 {
            if expected_revision_ref.is_none()
                && matching.iter().any(|row| {
                    row.object_kind != matching[0].object_kind
                        || row.object_id != matching[0].object_id
                })
            {
                return Err(HumanGovernanceError::InvalidInput);
            }
            if expected_revision_ref.is_none()
                && surface == HumanSurface::Explorer
                && let Some((current, _)) = super::actions::select_object_row(&snapshot, object_ref)
                    .map_err(|_| HumanGovernanceError::InvalidInput)?
            {
                matching.retain(|row| row.row_id == current.row_id);
            }
            matching.retain(|row| {
                row.row_id == object_ref
                    || (expected_revision_ref.is_none()
                        && row.object_id.as_deref() == Some(object_ref))
                    || expected_revision_ref.is_some_and(|expected| {
                        row.current_revision_id.as_deref() == Some(expected)
                    })
            });
        }
        if matching.len() > 1 {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let semantic_view = matching
            .iter()
            .any(|row| row.object_kind.as_deref() == Some("revision_proposal_revision"))
            .then(|| SemanticCurrentView::from_snapshot(&snapshot))
            .transpose()
            .map_err(|_| HumanGovernanceError::Store)?;
        let usage_view = matching
            .iter()
            .any(|row| row.object_kind.as_deref() == Some("procedure_negative_review"))
            .then(|| ProcedureUsageCurrentView::from_snapshot(&snapshot))
            .transpose()
            .map_err(|_| HumanGovernanceError::Store)?;
        let mut items = matching
            .into_iter()
            .map(|row| {
                summary(
                    &snapshot,
                    row,
                    semantic_view.as_ref(),
                    usage_view.as_ref(),
                    self.runtime_snapshot.as_ref(),
                    surface,
                    true,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Summaries own their selected data; these full temporary views have
        // no consumers in the subsequent asynchronous detail enrichment.
        drop(semantic_view);
        drop(usage_view);
        if surface == HumanSurface::Explorer {
            self.restrict_import_evidence(&snapshot, &mut items).await?;
        }
        self.semantic_details(&snapshot, &mut items).await?;
        self.inventory_detail(&snapshot, &mut items).await?;
        if let Some(item) = items
            .first_mut()
            .filter(|item| item.object_kind == COMPETING_GROUP_KIND)
        {
            let revision = item
                .revision_ref
                .as_deref()
                .ok_or(HumanGovernanceError::Store)?
                .parse()
                .map_err(|_| HumanGovernanceError::Store)?;
            item.competing_detail =
                Box::pin(self.web_competing_choices(snapshot.frontier, revision)).await?;
        }
        if let Some((index, backup_job_id, validation_result)) =
            items.iter().enumerate().find_map(|(index, item)| {
                let HumanSystemDetail::Job { detail } = item.system_detail.as_ref()? else {
                    return None;
                };
                if detail.state != HumanJobState::Succeeded
                    || detail.terminal_reason != Some(HumanJobTerminalReason::Completed)
                {
                    return None;
                }
                match detail.job_kind.as_str() {
                    QUIESCED_BACKUP_CREATE_JOB_KIND => Some((
                        index,
                        detail.job_id,
                        HumanBackupValidationResult::VerifiedBeforePublish,
                    )),
                    QUIESCED_BACKUP_VERIFY_JOB_KIND => Some((
                        index,
                        JobId::from_str(&detail.target_revision).ok()?,
                        HumanBackupValidationResult::VerifyJobPassed,
                    )),
                    _ => None,
                }
            })
        {
            let runtime = self
                .runtime_snapshot
                .as_ref()
                .ok_or(HumanGovernanceError::Store)?;
            let data_dir = runtime
                .data_dir()
                .map_err(|_| HumanGovernanceError::Store)?
                .to_owned();
            let summary = tokio::task::spawn_blocking(move || {
                evertrace_store::backup::read_backup_summary(&data_dir, backup_job_id)
            })
            .await
            .map_err(|_| HumanGovernanceError::Store)?
            .map_err(|_| HumanGovernanceError::Store)?;
            let HumanSystemDetail::Job { detail } = items[index]
                .system_detail
                .as_mut()
                .ok_or(HumanGovernanceError::Store)?
            else {
                return Err(HumanGovernanceError::Store);
            };
            detail.backup_summary = Some(human_backup_summary(summary, validation_result));
        }
        for item in &mut items {
            if let Some(HumanSystemDetail::Job { detail }) = item.system_detail.as_mut()
                && detail.job_kind == evertrace_store::optimize::GC_ALGORITHM_REVISION
                && let Some(runtime) = &self.runtime_snapshot
            {
                let data_dir = runtime
                    .data_dir()
                    .map_err(|_| HumanGovernanceError::Store)?;
                let path = data_dir
                    .join("maintenance")
                    .join(format!("gc-{}.json", detail.job_id));
                if path.try_exists().map_err(|_| HumanGovernanceError::Store)? {
                    detail.gc_report = Some(
                        evertrace_store::optimize::read_gc_report(data_dir, detail.job_id)
                            .map_err(|_| HumanGovernanceError::Store)?,
                    );
                }
            }
        }
        let (status, degraded_reasons) = snapshot_status(&snapshot)?;
        Ok(Ok(HumanPage {
            diagnostics: None,
            frontier: snapshot.frontier,
            status,
            degraded_reasons,
            items,
            next_cursor: None,
        }))
    }

    pub async fn related(
        &self,
        request: HumanRelatedRequest<'_>,
    ) -> Result<Result<HumanPage, (u64, Option<String>)>, HumanGovernanceError> {
        if !valid_ref(request.source_stable_key)
            || !valid_ref(request.expected_source_revision_ref)
            || request.limit == 0
            || request.limit > MAX_PAGE
            || request.after.is_some_and(|value| !valid_ref(value))
        {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        // Start an exact-source read at the current frontier. Once pagination has
        // started, keep its frontier fixed so a cursor cannot mix snapshots.
        if snapshot.frontier < request.expected_frontier
            || (request.after.is_some() && snapshot.frontier != request.expected_frontier)
        {
            return Ok(Err((snapshot.frontier, None)));
        }
        let source = snapshot
            .data_rows()
            .find(|row| row.row_id == request.source_stable_key)
            .ok_or(HumanGovernanceError::InvalidInput)?;
        let deadline = std::time::Instant::now() + presentation::READ_DEADLINE;
        let index = export::presentation_index(&snapshot, deadline)
            .map_err(|_| HumanGovernanceError::Store)?;
        self.readable_indexed_row(&snapshot, source, &index, deadline)
            .await
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let semantic_view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let refs = match request.relation {
            HumanRelationKind::ProposalEvidence => {
                let proposal_id = source
                    .object_id
                    .as_deref()
                    .and_then(|value| value.parse::<RevisionProposalId>().ok())
                    .ok_or(HumanGovernanceError::InvalidInput)?;
                let current = semantic_view
                    .proposals
                    .get(&proposal_id)
                    .ok_or(HumanGovernanceError::InvalidInput)?;
                if source.object_kind.as_deref() != Some("revision_proposal_revision")
                    || source.current_revision_id.as_deref()
                        != Some(current.proposal_revision_id.to_string().as_str())
                    || request.expected_source_revision_ref
                        != current.proposal_revision_id.to_string()
                {
                    return Ok(Err((
                        snapshot.frontier,
                        Some(current.proposal_revision_id.to_string()),
                    )));
                }
                current
                    .evidence_refs
                    .iter()
                    .chain(&current.source_cohort_refs)
                    .cloned()
                    .collect::<BTreeSet<_>>()
            }
            HumanRelationKind::SupportDependencies => {
                if support_validation(source)?.is_none() {
                    return Err(HumanGovernanceError::InvalidInput);
                }
                let Some((validation, contract)) = current_support_source(&snapshot, source)?
                else {
                    let current = current_support_revision(&snapshot, source)?;
                    return Ok(Err((
                        snapshot.frontier,
                        current.map(|value| value.to_string()),
                    )));
                };
                if request.expected_source_revision_ref
                    != validation.validation_revision_id.to_string()
                {
                    return Ok(Err((
                        snapshot.frontier,
                        Some(validation.validation_revision_id.to_string()),
                    )));
                }
                support_dependency_refs(&validation, &contract)
            }
        };
        let (selected, next_cursor) =
            related_rows(&snapshot, refs, request.after, usize::from(request.limit))?;
        let usage_view = selected
            .iter()
            .any(|row| row.object_kind.as_deref() == Some("procedure_negative_review"))
            .then(|| ProcedureUsageCurrentView::from_snapshot(&snapshot))
            .transpose()
            .map_err(|_| HumanGovernanceError::Store)?;
        let (status, degraded_reasons) = snapshot_status(&snapshot)?;
        Ok(Ok(HumanPage {
            diagnostics: None,
            frontier: snapshot.frontier,
            status,
            degraded_reasons,
            items: selected
                .into_iter()
                .map(|row| {
                    summary(
                        &snapshot,
                        row,
                        Some(&semantic_view),
                        usage_view.as_ref(),
                        None,
                        HumanSurface::Explorer,
                        false,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?,
            next_cursor,
        }))
    }

    pub fn decide_proposal<'a>(
        &'a self,
        request_id: RequestId,
        expected_frontier: u64,
        proposal_id: RevisionProposalId,
        expected_revision_id: RevisionId,
        expected_fingerprint: &'a str,
        decision: HumanProposalDecision,
    ) -> impl std::future::Future<Output = Result<HumanActionOutcome, HumanGovernanceError>> + Send + 'a
    {
        let acceptance = self.acceptance();
        // Keep the surface adapter pointer-sized instead of nesting the large transaction future.
        Box::pin(async move {
            acceptance
                .decide_proposal(
                    request_id,
                    expected_frontier,
                    proposal_id,
                    expected_revision_id,
                    expected_fingerprint,
                    decision,
                )
                .await
        })
    }

    pub async fn submit_support_replacement(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        expected_validation_revision_id: RevisionId,
        edited_payload: ProposalPayload,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != expected_frontier {
            let current_revision_ref =
                match select_support_replacement(&snapshot, expected_validation_revision_id) {
                    Ok(SupportReplacementLookup::Conflict {
                        current_revision_id,
                    }) => Some(current_revision_id.to_string()),
                    Ok(
                        SupportReplacementLookup::Available(_)
                        | SupportReplacementLookup::Unavailable { .. },
                    ) => Some(expected_validation_revision_id.to_string()),
                    Err(_) => None,
                };
            return Ok(HumanActionOutcome::Conflict {
                current_revision_ref,
            });
        }
        let selection = match select_support_replacement(&snapshot, expected_validation_revision_id)
            .map_err(|error| match error {
                crate::semantic::SemanticServiceError::InvalidInput => {
                    HumanGovernanceError::InvalidInput
                }
                _ => HumanGovernanceError::Store,
            })? {
            SupportReplacementLookup::Available(selection) => selection,
            SupportReplacementLookup::Conflict {
                current_revision_id,
            } => {
                return Ok(HumanActionOutcome::Conflict {
                    current_revision_ref: Some(current_revision_id.to_string()),
                });
            }
            SupportReplacementLookup::Unavailable { reason } => {
                return Ok(HumanActionOutcome::Unavailable { reason });
            }
        };
        let view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        if let Some(draft) = edited_payload.atom_support_replacement() {
            draft
                .validate_unprivileged()
                .map_err(|_| HumanGovernanceError::InvalidInput)?;
            let base = view
                .atom_revisions
                .get(&selection.base_revision_id)
                .ok_or(HumanGovernanceError::Store)?;
            if draft.supports_revision_refs != base.supports_revision_refs
                && !self
                    .new_atom_supports_accessible(
                        &snapshot,
                        &view,
                        expected_validation_revision_id,
                        base,
                        &draft.supports_revision_refs,
                    )
                    .await?
            {
                return Ok(HumanActionOutcome::Unavailable {
                    reason: "replacement_support_unavailable",
                });
            }
        }
        if let (Some(base), Some(next)) = (
            selection.initial_payload.procedure_support_replacement(),
            edited_payload.procedure_support_replacement(),
        ) && base.support_revision_refs != next.support_revision_refs
            && !self
                .new_procedure_supports_accessible(
                    &snapshot,
                    &view,
                    expected_validation_revision_id,
                    selection.base_revision_id,
                    &next.support_revision_refs,
                )
                .await?
        {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "replacement_support_unavailable",
            });
        }
        let edited_for_retry = edited_payload.clone();
        match compose_support_replacement(
            &view,
            command_context(request_id, self.effective_config_hash)?,
            &selection,
            edited_payload,
        )
        .map_err(|_| HumanGovernanceError::InvalidInput)?
        {
            ProposalResolution::NoDelta => {
                let validation_ref = expected_validation_revision_id.to_string();
                let mut matches = view.proposals.values().filter(|proposal| {
                    proposal.target_kind == selection.target_kind
                        && proposal.target_id == Some(selection.target_id)
                        && proposal.base_revision_id == Some(selection.base_revision_id)
                        && proposal.operation == ProposalOperation::Replace
                        && proposal.payload == edited_for_retry
                        && proposal.evidence_refs.len() == 1
                        && proposal.evidence_refs[0] == validation_ref
                        && proposal.source_cohort_refs == proposal.evidence_refs
                        && proposal.eligibility == ProposalEligibility::ManualRequired
                        && proposal.created_by == ProposalCreatedBy::User
                });
                let proposal = matches.next().ok_or(HumanGovernanceError::Store)?;
                if matches.next().is_some() {
                    return Err(HumanGovernanceError::Store);
                }
                Ok(HumanActionOutcome::NoDelta {
                    current_revision_ref: proposal.proposal_revision_id.to_string(),
                })
            }
            ProposalResolution::Revision { value, command } => {
                let revision = value.proposal_revision_id.to_string();
                let mut audit_ordinals =
                    command
                        .events()
                        .iter()
                        .enumerate()
                        .filter_map(|(ordinal, event)| {
                            matches!(
                                &event.payload,
                                JournalPayload::RevisionProposalRecorded(proposal)
                                    if proposal.proposal_id == value.proposal_id
                                        && proposal.proposal_revision_id
                                            == value.proposal_revision_id
                            )
                            .then_some(ordinal)
                        });
                let audit_ordinal = audit_ordinals.next().ok_or(HumanGovernanceError::Store)?;
                if audit_ordinals.next().is_some() {
                    return Err(HumanGovernanceError::Store);
                }
                let outcome = match self
                    .writer
                    .commit_if_frontier(command, now_us()?, snapshot.frontier)
                    .await
                {
                    Ok(outcome) => outcome,
                    Err(crate::WriterActorError::StaleFrontier) => {
                        let latest = self
                            .writer
                            .project()
                            .await
                            .map_err(|_| HumanGovernanceError::Store)?;
                        let current_revision_ref = match select_support_replacement(
                            &latest,
                            expected_validation_revision_id,
                        ) {
                            Ok(SupportReplacementLookup::Conflict {
                                current_revision_id,
                            }) => Some(current_revision_id.to_string()),
                            Ok(
                                SupportReplacementLookup::Available(_)
                                | SupportReplacementLookup::Unavailable { .. },
                            ) => Some(expected_validation_revision_id.to_string()),
                            Err(_) => None,
                        };
                        return Ok(HumanActionOutcome::Conflict {
                            current_revision_ref,
                        });
                    }
                    Err(_) => return Err(HumanGovernanceError::Store),
                };
                let audit_event_ref = outcome
                    .event_ids
                    .get(audit_ordinal)
                    .cloned()
                    .ok_or(HumanGovernanceError::Store)?;
                Ok(HumanActionOutcome::Applied {
                    current_revision_ref: revision,
                    audit_event_ref,
                })
            }
        }
    }

    pub async fn submit_web_support_replacement(
        &self,
        request_id: RequestId,
        frontier: u64,
        validation: RevisionId,
        refs: Vec<RevisionId>,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let committed =
            || self.web_support_replacement_outcome(request_id, frontier, validation, &refs);
        if let Some(outcome) = committed().await? {
            return Ok(outcome);
        }
        let conflict_or_receipt = || async {
            Ok(committed().await?.unwrap_or(HumanActionOutcome::Conflict {
                current_revision_ref: None,
            }))
        };
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let unavailable = HumanActionOutcome::Unavailable {
            reason: "support_replacement_unavailable",
        };
        if snapshot.frontier != frontier {
            return conflict_or_receipt().await;
        }
        let selection = match select_support_replacement(&snapshot, validation) {
            Ok(SupportReplacementLookup::Available(selection)) => selection,
            Ok(SupportReplacementLookup::Conflict { .. }) => return conflict_or_receipt().await,
            Ok(_) | Err(crate::semantic::SemanticServiceError::InvalidInput) => {
                return Ok(unavailable);
            }
            Err(_) => return Err(HumanGovernanceError::Store),
        };
        let view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let mut payload = selection.initial_payload.clone();
        match &mut payload {
            ProposalPayload::Atom(value) => {
                let AtomProposalPayload::Replace { draft } = value.as_mut() else {
                    return Err(HumanGovernanceError::Store);
                };
                let base = view
                    .atom_revisions
                    .get(&selection.base_revision_id)
                    .ok_or(HumanGovernanceError::Store)?;
                if refs == draft.supports_revision_refs
                    || !self
                        .new_atom_supports_accessible(&snapshot, &view, validation, base, &refs)
                        .await?
                {
                    return Ok(unavailable);
                }
                draft.supports_revision_refs.clone_from(&refs);
            }
            ProposalPayload::Procedure(value) => {
                let ProcedureProposalPayload::Replace { draft } = value.as_mut() else {
                    return Err(HumanGovernanceError::Store);
                };
                if refs == draft.support_revision_refs
                    || !self
                        .new_procedure_supports_accessible(
                            &snapshot,
                            &view,
                            validation,
                            selection.base_revision_id,
                            &refs,
                        )
                        .await?
                {
                    return Ok(unavailable);
                }
                draft.support_revision_refs.clone_from(&refs);
            }
            _ => return Err(HumanGovernanceError::Store),
        }
        let resolution = compose_support_replacement(
            &view,
            command_context(request_id, self.effective_config_hash)?,
            &selection,
            payload,
        )
        .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let ProposalResolution::Revision { value, command } = resolution else {
            let mut candidates = view.proposals.values().filter(|proposal| {
                proposal.base_revision_id == Some(selection.base_revision_id)
                    && support_replacement_matches(proposal, validation, &refs)
            });
            if let Some(current) = candidates.next()
                && candidates.next().is_none()
                && self.proposal_accessible(&snapshot, current).await?
            {
                return Ok(HumanActionOutcome::NoDelta {
                    current_revision_ref: current.proposal_revision_id.to_string(),
                });
            }
            return Ok(unavailable);
        };
        let [event] = command.events() else {
            return Err(HumanGovernanceError::Store);
        };
        let mut event = event.clone();
        event.causation_id = Some(support_replacement_cause(frontier));
        let command = JournalCommand::new(command.command_id(), vec![event])
            .map_err(|_| HumanGovernanceError::Store)?;
        match self
            .writer
            .commit_if_frontier(command, now_us()?, frontier)
            .await
        {
            Ok(outcome) => {
                let [audit] = outcome.event_ids.as_slice() else {
                    return Err(HumanGovernanceError::Store);
                };
                Ok(HumanActionOutcome::Applied {
                    current_revision_ref: value.proposal_revision_id.to_string(),
                    audit_event_ref: audit.clone(),
                })
            }
            Err(
                crate::WriterActorError::StaleFrontier
                | crate::WriterActorError::IdempotencyConflict,
            ) => conflict_or_receipt().await,
            Err(_) => Err(HumanGovernanceError::Store),
        }
    }

    pub async fn reviewed_web_support_replacement_outcome(
        &self,
        request_id: RequestId,
        frontier: u64,
        validation: RevisionId,
        refs: &[RevisionId],
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        Ok(self
            .web_support_replacement_outcome(request_id, frontier, validation, refs)
            .await?
            .unwrap_or(HumanActionOutcome::Unknown))
    }

    async fn web_support_replacement_outcome(
        &self,
        request_id: RequestId,
        frontier: u64,
        validation: RevisionId,
        refs: &[RevisionId],
    ) -> Result<Option<HumanActionOutcome>, HumanGovernanceError> {
        let command = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let Some(receipt) = self
            .writer
            .committed_command(command)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(None);
        };
        if let ([JournalPayload::RevisionProposalRecorded(proposal)], [audit]) =
            (receipt.payloads.as_slice(), receipt.event_ids.as_slice())
            && receipt.first_causation_id.as_deref()
                == Some(support_replacement_cause(frontier).as_str())
            && proposal.parent_proposal_revision_id.is_none()
            && proposal.status == ProposalStatus::Pending
            && support_replacement_matches(proposal, validation, refs)
        {
            let snapshot = self
                .writer
                .project_objects()
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            if self.proposal_accessible(&snapshot, proposal).await? {
                return Ok(Some(HumanActionOutcome::Applied {
                    current_revision_ref: proposal.proposal_revision_id.to_string(),
                    audit_event_ref: audit.clone(),
                }));
            }
        }
        Ok(Some(HumanActionOutcome::Unknown))
    }

    pub async fn reviewed_web_procedure_suspend_outcome(
        &self,
        request: RequestId,
        frontier: u64,
        revision: RevisionId,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        Ok(self
            .web_procedure_suspend_outcome(request, frontier, revision)
            .await?
            .unwrap_or(HumanActionOutcome::Unknown))
    }

    async fn web_procedure_suspend_outcome(
        &self,
        request: RequestId,
        frontier: u64,
        revision: RevisionId,
    ) -> Result<Option<HumanActionOutcome>, HumanGovernanceError> {
        let id = CommandId::from_uuid(request.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let Some(committed) = self
            .writer
            .committed_command(id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(None);
        };
        let ([JournalPayload::ProcedureStateRecorded(state)], [audit]) = (
            committed.payloads.as_slice(),
            committed.event_ids.as_slice(),
        ) else {
            return Ok(Some(HumanActionOutcome::Unknown));
        };
        if state.procedure_revision_id != revision
            || !state.is_manual_suspension()
            || committed.first_causation_id.as_deref()
                != Some(&web_procedure_suspend_cause(frontier))
        {
            return Ok(Some(HumanActionOutcome::Unknown));
        }
        let (current, _) = self
            .writer
            .read_handle()
            .state()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if !self
            .work_action_record_readable(
                current,
                "procedure_revision",
                &revision.to_string(),
                std::time::Instant::now() + presentation::READ_DEADLINE,
            )
            .await?
        {
            return Ok(Some(HumanActionOutcome::Unknown));
        }
        Ok(Some(HumanActionOutcome::Applied {
            current_revision_ref: state.state_event_id.to_string(),
            audit_event_ref: audit.clone(),
        }))
    }

    pub async fn submit_web_procedure_suspend(
        &self,
        request: RequestId,
        frontier: u64,
        revision: RevisionId,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let committed = || self.web_procedure_suspend_outcome(request, frontier, revision);
        if let Some(outcome) = committed().await? {
            return Ok(outcome);
        }
        let conflict_or_receipt = || async {
            Ok(committed().await?.unwrap_or(HumanActionOutcome::Conflict {
                current_revision_ref: None,
            }))
        };
        let unavailable = HumanActionOutcome::Unavailable {
            reason: "procedure_suspend_unavailable",
        };
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != frontier {
            return conflict_or_receipt().await;
        }
        let reference = revision.to_string();
        let Some((row, current)) = super::actions::select_object_row(&snapshot, &reference)
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(unavailable);
        };
        if !current || row.object_kind.as_deref() != Some("procedure_revision") {
            return Ok(unavailable);
        }
        if !self
            .work_action_record_readable(
                frontier,
                "procedure_revision",
                &reference,
                std::time::Instant::now() + presentation::READ_DEADLINE,
            )
            .await?
        {
            // Another request may commit after the snapshot but before the exact read.
            let (observed, _) = self
                .writer
                .read_handle()
                .state()
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            if observed != frontier {
                return conflict_or_receipt().await;
            }
            return Ok(unavailable);
        }
        let (state, _) =
            super::actions::select_object_row(&snapshot, &format!("procedure_state:{revision}"))
                .map_err(|_| HumanGovernanceError::Store)?
                .ok_or(HumanGovernanceError::Store)?;
        let JournalPayload::ProcedureStateRecorded(prior) = serde_json::from_str(
            state
                .payload_json
                .as_deref()
                .ok_or(HumanGovernanceError::Store)?,
        )
        .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Err(HumanGovernanceError::Store);
        };
        if prior.is_manual_suspension() {
            return Ok(HumanActionOutcome::NoDelta {
                current_revision_ref: prior.state_event_id.to_string(),
            });
        }
        if !prior.can_suspend_manually() {
            return Ok(unavailable);
        }
        let now = now_us()?;
        let state_event_id = RevisionId::new_v7();
        let payload = JournalPayload::ProcedureStateRecorded(Box::new(ProcedureStateEvent {
            state_event_id,
            procedure_revision_id: revision,
            from_state: Some(prior.to_state),
            to_state: ProcedurePublicationState::Suspended,
            reason: ProcedureStateReason::Manual,
            resume_state: None,
            evidence_refs: vec![prior.state_event_id.to_string()],
            created_at_us: now,
        }));
        let mut event = JournalEventDraft::runtime(
            now,
            self.effective_config_hash,
            WEB_PROCEDURE_SUSPEND_REVISION,
            payload,
        );
        event.source_kind = SourceKind::Manual;
        event.causation_id = Some(web_procedure_suspend_cause(frontier));
        let id = CommandId::from_uuid(request.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let command =
            JournalCommand::new(id, vec![event]).map_err(|_| HumanGovernanceError::Store)?;
        let applied = match self.writer.commit_if_frontier(command, now, frontier).await {
            Ok(result) => result,
            Err(
                crate::WriterActorError::StaleFrontier
                | crate::WriterActorError::IdempotencyConflict,
            ) => return conflict_or_receipt().await,
            Err(_) => return Err(HumanGovernanceError::Store),
        };
        let [audit] = applied.event_ids.as_slice() else {
            return Err(HumanGovernanceError::Store);
        };
        Ok(HumanActionOutcome::Applied {
            current_revision_ref: state_event_id.to_string(),
            audit_event_ref: audit.clone(),
        })
    }

    pub async fn web_support_actions(
        &self,
        frontier: u64,
        validation: RevisionId,
    ) -> Result<(bool, bool), HumanGovernanceError> {
        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != frontier {
            return Ok((false, false));
        }
        let selection = match select_support_replacement(&snapshot, validation) {
            Ok(SupportReplacementLookup::Available(selection)) => selection,
            Ok(_) | Err(crate::semantic::SemanticServiceError::InvalidInput) => {
                return Ok((false, false));
            }
            Err(_) => return Err(HumanGovernanceError::Store),
        };
        let atom = selection.target_kind == ProposalTargetKind::Atom;
        if !atom
            && !crate::semantic::procedure_support_repair_ready(
                &snapshot,
                validation,
                selection.base_revision_id,
                None,
            )
            .map_err(|_| HumanGovernanceError::Store)?
        {
            return Ok((false, false));
        }
        let kind = if atom {
            "atom_revision"
        } else {
            "procedure_revision"
        };
        let readable = self
            .support_revisions_readable(
                &snapshot,
                validation,
                (kind, selection.base_revision_id),
                &[],
            )
            .await?;
        Ok((readable, atom && readable))
    }

    pub(crate) async fn web_support_proposal_current_at(
        &self,
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        proposal: &RevisionProposal,
    ) -> Result<bool, HumanGovernanceError> {
        if let Some((validation, draft)) = proposal.atom_support_replacement() {
            match crate::semantic::select_support_atom_acceptance(snapshot, proposal) {
                Ok(_) => (),
                Err(crate::semantic::SemanticServiceError::Store(_)) => {
                    return Err(HumanGovernanceError::Store);
                }
                Err(_) => return Ok(false),
            }
            let Some(base) = proposal
                .base_revision_id
                .and_then(|id| view.atom_revisions.get(&id))
            else {
                return Ok(false);
            };
            return Ok(draft.supports_revision_refs != base.supports_revision_refs
                && self
                    .new_atom_supports_accessible(
                        snapshot,
                        view,
                        validation,
                        base,
                        &draft.supports_revision_refs,
                    )
                    .await?
                && self.proposal_accessible(snapshot, proposal).await?);
        }
        if let Some((validation, draft)) = proposal.procedure_support_replacement() {
            let Some(base) = proposal.base_revision_id else {
                return Ok(false);
            };
            return Ok(self
                .new_procedure_supports_accessible(
                    snapshot,
                    view,
                    validation,
                    base,
                    &draft.support_revision_refs,
                )
                .await?
                && self.proposal_accessible(snapshot, proposal).await?);
        }
        let Some(validation) = proposal.support_deprecation_validation() else {
            return Ok(false);
        };
        match select_support_deprecate(snapshot, validation) {
            Ok(SupportDeprecateLookup::Available(selection))
                if proposal.target_id == Some(ProposalTargetId::Atom(selection.atom_id))
                    && proposal.base_revision_id == Some(selection.base_revision_id) =>
            {
                // The validation dependency includes its contract and exact base Atom.
                self.proposal_accessible(snapshot, proposal).await
            }
            Ok(_) | Err(crate::semantic::SemanticServiceError::InvalidInput) => Ok(false),
            Err(_) => Err(HumanGovernanceError::Store),
        }
    }

    pub async fn reviewed_web_support_deprecation_outcome(
        &self,
        request_id: RequestId,
        frontier: u64,
        validation: RevisionId,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        Ok(self
            .support_deprecation_outcome(request_id, Some(frontier), validation, None)
            .await?
            .unwrap_or(HumanActionOutcome::Unknown))
    }

    async fn support_deprecation_outcome(
        &self,
        request_id: RequestId,
        web_frontier: Option<u64>,
        validation: RevisionId,
        reason: Option<&str>,
    ) -> Result<Option<HumanActionOutcome>, HumanGovernanceError> {
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(None);
        };
        let marker = web_frontier.map(support_deprecation_cause);
        let matched = match (
            committed.payloads.as_slice(),
            committed.event_ids.as_slice(),
        ) {
            ([JournalPayload::RevisionProposalRecorded(proposal)], [audit])
                if committed.first_causation_id == marker
                    && proposal.parent_proposal_revision_id.is_none()
                    && proposal.status == ProposalStatus::Pending
                    && support_deprecation_matches(proposal, &validation.to_string(), reason) =>
            {
                Some((proposal, audit))
            }
            _ => None,
        };
        let Some((proposal, audit)) = matched else {
            return if web_frontier.is_some() {
                Ok(Some(HumanActionOutcome::Unknown))
            } else {
                Err(HumanGovernanceError::Store)
            };
        };
        if web_frontier.is_some() {
            let snapshot = self
                .writer
                .project_objects()
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            let base = proposal
                .base_revision_id
                .ok_or(HumanGovernanceError::Store)?;
            if !self
                .support_revisions_readable(&snapshot, validation, ("atom_revision", base), &[])
                .await?
                || !self.proposal_accessible(&snapshot, proposal).await?
            {
                return Ok(Some(HumanActionOutcome::Unknown));
            }
        }
        Ok(Some(HumanActionOutcome::Applied {
            current_revision_ref: proposal.proposal_revision_id.to_string(),
            audit_event_ref: audit.clone(),
        }))
    }

    pub(crate) async fn new_atom_supports_accessible(
        &self,
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        validation: RevisionId,
        base: &evertrace_domain::semantic::Atom,
        refs: &[RevisionId],
    ) -> Result<bool, HumanGovernanceError> {
        if crate::semantic::validate_new_atom_supports(view, base, refs).is_err() {
            return Ok(false);
        }
        let deletions = ObjectDeletionCurrentView::from_snapshot(snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        if refs.iter().any(|id| {
            view.atom_revisions.get(id).is_some_and(|atom| {
                deletions.events.contains_key(&ObjectDeletionTarget::Atom {
                    atom_id: atom.atom_id,
                })
            })
        }) {
            return Ok(false);
        }
        self.support_revisions_readable(
            snapshot,
            validation,
            ("atom_revision", base.revision_id),
            refs,
        )
        .await
    }

    pub(crate) async fn new_procedure_supports_accessible(
        &self,
        snapshot: &ProjectionSnapshot,
        view: &SemanticCurrentView,
        validation: RevisionId,
        base: RevisionId,
        refs: &[RevisionId],
    ) -> Result<bool, HumanGovernanceError> {
        if !crate::semantic::procedure_support_repair_ready(snapshot, validation, base, Some(refs))
            .map_err(|_| HumanGovernanceError::Store)?
            || !evertrace_domain::semantic::Atom::support_closure_available(None, refs, |id| {
                view.atom_revisions.get(&id).filter(|atom| {
                    atom.lifecycle_status == evertrace_domain::semantic::AtomLifecycleStatus::Active
                        && view.atoms.get(&atom.atom_id) == Some(*atom)
                })
            })
        {
            return Ok(false);
        }
        self.support_revisions_readable(snapshot, validation, ("procedure_revision", base), refs)
            .await
    }

    async fn support_revisions_readable(
        &self,
        snapshot: &ProjectionSnapshot,
        validation: RevisionId,
        (base_kind, base): (&str, RevisionId),
        refs: &[RevisionId],
    ) -> Result<bool, HumanGovernanceError> {
        let deadline = std::time::Instant::now() + presentation::READ_DEADLINE;
        let index = export::presentation_index(snapshot, deadline)
            .map_err(|_| HumanGovernanceError::Store)?;
        let roots = [
            (validation, "global_support_validation", false),
            (base, base_kind, false),
        ];
        let candidates = refs.iter().map(|id| (*id, "atom_revision", true));
        for (revision, kind, support) in roots.into_iter().chain(candidates) {
            let reference = revision.to_string();
            let Some((row, _)) = super::actions::select_object_row(snapshot, &reference)
                .map_err(|_| HumanGovernanceError::Store)?
            else {
                return Ok(false);
            };
            if row.object_kind.as_deref() != Some(kind)
                || row.current_revision_id.as_deref() != Some(reference.as_str())
                || support
                    && row
                        .support_state
                        .as_deref()
                        .is_some_and(|state| state != "valid")
            {
                return Ok(false);
            }
            match self
                .readable_indexed_row(snapshot, row, &index, deadline)
                .await
            {
                Ok(()) => (),
                Err(export::Failure::Denied) => return Ok(false),
                Err(_) => return Err(HumanGovernanceError::Store),
            }
        }
        Ok(true)
    }

    pub async fn submit_web_support_deprecate(
        &self,
        request_id: RequestId,
        frontier: u64,
        validation: RevisionId,
        reason: String,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        self.submit_support_deprecation(request_id, frontier, validation, reason, true)
            .await
    }

    pub async fn submit_support_deprecate(
        &self,
        request_id: RequestId,
        frontier: u64,
        validation: RevisionId,
        reason: String,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        self.submit_support_deprecation(request_id, frontier, validation, reason, false)
            .await
    }

    async fn submit_support_deprecation(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        expected_validation_revision_id: RevisionId,
        reason: String,
        web: bool,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let committed = || {
            self.support_deprecation_outcome(
                request_id,
                web.then_some(expected_frontier),
                expected_validation_revision_id,
                Some(&reason),
            )
        };
        if let Some(outcome) = committed().await? {
            return Ok(outcome);
        }
        let web_conflict = || async {
            Ok(committed().await?.unwrap_or(HumanActionOutcome::Conflict {
                current_revision_ref: None,
            }))
        };

        let snapshot = self
            .writer
            .project_objects()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != expected_frontier {
            if web {
                return web_conflict().await;
            }
            let current_revision_ref =
                match select_support_deprecate(&snapshot, expected_validation_revision_id) {
                    Ok(SupportDeprecateLookup::Conflict {
                        current_revision_id,
                    }) => Some(current_revision_id.to_string()),
                    Ok(
                        SupportDeprecateLookup::Available(_)
                        | SupportDeprecateLookup::Unavailable { .. },
                    ) => Some(expected_validation_revision_id.to_string()),
                    Err(_) => None,
                };
            return Ok(HumanActionOutcome::Conflict {
                current_revision_ref,
            });
        }
        let selection = match select_support_deprecate(&snapshot, expected_validation_revision_id) {
            Ok(SupportDeprecateLookup::Available(selection)) => selection,
            Ok(SupportDeprecateLookup::Conflict {
                current_revision_id,
            }) => {
                return Ok(HumanActionOutcome::Conflict {
                    current_revision_ref: (!web).then(|| current_revision_id.to_string()),
                });
            }
            Ok(SupportDeprecateLookup::Unavailable { reason }) if !web => {
                return Ok(HumanActionOutcome::Unavailable { reason });
            }
            Ok(SupportDeprecateLookup::Unavailable { .. })
            | Err(crate::semantic::SemanticServiceError::InvalidInput)
                if web =>
            {
                return Ok(HumanActionOutcome::Unavailable {
                    reason: "support_deprecation_unavailable",
                });
            }
            Err(crate::semantic::SemanticServiceError::InvalidInput) => {
                return Err(HumanGovernanceError::InvalidInput);
            }
            _ => return Err(HumanGovernanceError::Store),
        };
        if web
            && !self
                .support_revisions_readable(
                    &snapshot,
                    expected_validation_revision_id,
                    ("atom_revision", selection.base_revision_id),
                    &[],
                )
                .await?
        {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "support_deprecation_unavailable",
            });
        }
        let view = SemanticCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        match compose_support_deprecate(
            &view,
            command_context(request_id, self.effective_config_hash)?,
            &selection,
            reason.clone(),
        )
        .map_err(|_| HumanGovernanceError::InvalidInput)?
        {
            ProposalResolution::NoDelta => {
                let validation_ref = expected_validation_revision_id.to_string();
                let mut matches = view.proposals.values().filter(|proposal| {
                    proposal.target_kind == ProposalTargetKind::Atom
                        && proposal.target_id == Some(ProposalTargetId::Atom(selection.atom_id))
                        && proposal.base_revision_id == Some(selection.base_revision_id)
                        && support_deprecation_matches(proposal, &validation_ref, Some(&reason))
                });
                let proposal = matches.next().ok_or(HumanGovernanceError::Store)?;
                if matches.next().is_some() {
                    return Err(HumanGovernanceError::Store);
                }
                Ok(HumanActionOutcome::NoDelta {
                    current_revision_ref: proposal.proposal_revision_id.to_string(),
                })
            }
            ProposalResolution::Revision { value, command } => {
                let mut audit_ordinals =
                    command
                        .events()
                        .iter()
                        .enumerate()
                        .filter_map(|(ordinal, event)| {
                            matches!(
                            &event.payload,
                            JournalPayload::RevisionProposalRecorded(proposal)
                                if proposal.proposal_id == value.proposal_id
                                    && proposal.proposal_revision_id == value.proposal_revision_id
                        )
                        .then_some(ordinal)
                        });
                let audit_ordinal = audit_ordinals.next().ok_or(HumanGovernanceError::Store)?;
                if audit_ordinals.next().is_some() {
                    return Err(HumanGovernanceError::Store);
                }
                let command = if web {
                    let [event] = command.events() else {
                        return Err(HumanGovernanceError::Store);
                    };
                    let mut event = event.clone();
                    event.causation_id = Some(support_deprecation_cause(expected_frontier));
                    JournalCommand::new(command.command_id(), vec![event])
                        .map_err(|_| HumanGovernanceError::Store)?
                } else {
                    command
                };
                let outcome = match self
                    .writer
                    .commit_if_frontier(command, now_us()?, snapshot.frontier)
                    .await
                {
                    Ok(outcome) => outcome,
                    Err(
                        crate::WriterActorError::StaleFrontier
                        | crate::WriterActorError::IdempotencyConflict,
                    ) if web => return web_conflict().await,
                    Err(crate::WriterActorError::StaleFrontier) => {
                        let latest = self
                            .writer
                            .project()
                            .await
                            .map_err(|_| HumanGovernanceError::Store)?;
                        let current_revision_ref = match select_support_deprecate(
                            &latest,
                            expected_validation_revision_id,
                        ) {
                            Ok(SupportDeprecateLookup::Conflict {
                                current_revision_id,
                            }) => Some(current_revision_id.to_string()),
                            Ok(
                                SupportDeprecateLookup::Available(_)
                                | SupportDeprecateLookup::Unavailable { .. },
                            ) => Some(expected_validation_revision_id.to_string()),
                            Err(_) => None,
                        };
                        return Ok(HumanActionOutcome::Conflict {
                            current_revision_ref,
                        });
                    }
                    Err(_) => return Err(HumanGovernanceError::Store),
                };
                Ok(HumanActionOutcome::Applied {
                    current_revision_ref: value.proposal_revision_id.to_string(),
                    audit_event_ref: outcome
                        .event_ids
                        .get(audit_ordinal)
                        .cloned()
                        .ok_or(HumanGovernanceError::Store)?,
                })
            }
        }
    }

    pub async fn resolve_competing_selected(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        expected_group_revision_id: RevisionId,
        chosen_attempt_id: AttemptId,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        self.resolve_competing_inner(request_id, expected_frontier, expected_group_revision_id, chosen_attempt_id, None)
            .await
    }

    pub async fn submit_web_competing(
        &self,
        request_id: RequestId,
        frontier: u64,
        revision: RevisionId,
        attempt: AttemptId,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let cause = web_competing_cause(frontier, revision, attempt);
        self.resolve_competing_inner(request_id, frontier, revision, attempt, Some(&cause))
            .await
    }

    pub async fn reviewed_web_competing_outcome(
        &self,
        request_id: RequestId,
        frontier: u64,
        revision: RevisionId,
        attempt: AttemptId,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let cause = web_competing_cause(frontier, revision, attempt);
        let deadline = std::time::Instant::now() + presentation::READ_DEADLINE;
        Ok(self
            .competing_selection_receipt(command_id, frontier, revision, attempt, Some(&cause), deadline)
            .await?
            .unwrap_or(HumanActionOutcome::Unknown))
    }

    async fn resolve_competing_inner(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        expected_group_revision_id: RevisionId,
        chosen_attempt_id: AttemptId,
        cause: Option<&str>,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let deadline = std::time::Instant::now() + presentation::READ_DEADLINE;
        let receipt = || {
            self.competing_selection_receipt(
                command_id,
                expected_frontier,
                expected_group_revision_id,
                chosen_attempt_id,
                cause,
                deadline,
            )
        };
        if let Some(outcome) = receipt().await? {
            return Ok(outcome);
        }
        let outcome = self
            .apply_competing_selection(
                request_id,
                expected_frontier,
                expected_group_revision_id,
                chosen_attempt_id,
                cause,
                deadline,
            )
            .await?;
        if matches!(
            outcome,
            HumanActionOutcome::Conflict { .. } | HumanActionOutcome::Unavailable { .. }
        ) && let Some(committed) = receipt().await?
        {
            return Ok(committed);
        }
        Ok(outcome)
    }

    async fn competing_selection_receipt(
        &self,
        command_id: CommandId,
        expected_frontier: u64,
        expected_group_revision_id: RevisionId,
        chosen_attempt_id: AttemptId,
        cause: Option<&str>,
        deadline: std::time::Instant,
    ) -> Result<Option<HumanActionOutcome>, HumanGovernanceError> {
        let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(None);
        };
        if committed.first_causation_id.as_deref() != cause {
            return Ok(Some(HumanActionOutcome::Unknown));
        }
        let (frontier, _) = self
            .writer
            .read_handle()
            .state()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let source = expected_group_revision_id.to_string();
        let hidden = || {
            if cause.is_some() {
                HumanActionOutcome::Unknown
            } else if expected_frontier != frontier {
                HumanActionOutcome::Conflict {
                    current_revision_ref: None,
                }
            } else {
                COMPETING_ACTION_UNAVAILABLE
            }
        };
        if !self
            .work_action_record_readable(frontier, COMPETING_GROUP_KIND, &source, deadline)
            .await?
        {
            return Ok(Some(hidden()));
        }
        let ([JournalPayload::CompetingAttemptGroupRecorded(group)], [audit_event_ref]) =
            (committed.payloads.as_slice(), committed.event_ids.as_slice())
        else {
            return Err(HumanGovernanceError::Store);
        };
        if group.predecessor_revision_id != Some(expected_group_revision_id)
            || group.resolution_status != CompetingResolutionStatus::Selected
            || group.selected_attempt_id != Some(chosen_attempt_id)
        {
            return Err(HumanGovernanceError::Store);
        }
        let revision = group.revision_id.to_string();
        if !self
            .work_action_record_readable(frontier, COMPETING_GROUP_KIND, &revision, deadline)
            .await?
        {
            return Ok(Some(hidden()));
        }
        Ok(Some(HumanActionOutcome::Applied {
            current_revision_ref: revision,
            audit_event_ref: audit_event_ref.clone(),
        }))
    }

    async fn apply_competing_selection(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        expected_group_revision_id: RevisionId,
        chosen_attempt_id: AttemptId,
        cause: Option<&str>,
        deadline: std::time::Instant,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let current = self
            .writer
            .competing_selection_current(expected_group_revision_id, expected_frontier)
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let frontier = current.frontier;
        let source = expected_group_revision_id.to_string();
        let stale = expected_frontier != frontier;
        if !self
            .work_action_record_readable(frontier, COMPETING_GROUP_KIND, &source, deadline)
            .await?
        {
            return Ok(if stale {
                HumanActionOutcome::Conflict {
                    current_revision_ref: None,
                }
            } else {
                COMPETING_ACTION_UNAVAILABLE
            });
        }
        let group = current.group.ok_or(HumanGovernanceError::Store)?;
        if stale || group.revision_id != expected_group_revision_id {
            return self
                .competing_action_conflict(frontier, Some(group.revision_id.to_string()), deadline)
                .await;
        }
        if !matches!(
            group.resolution_status,
            CompetingResolutionStatus::Open | CompetingResolutionStatus::Unresolved
        ) {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "competing_group_not_open",
            });
        }
        if current.candidates.is_empty() {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "competing_group_has_no_objective_candidate",
            });
        }
        let Some((_, objective_refs)) = current
            .candidates
            .into_iter()
            .find(|(id, _)| *id == chosen_attempt_id)
        else {
            return if cause.is_some() {
                Ok(COMPETING_ACTION_UNAVAILABLE)
            } else {
                Err(HumanGovernanceError::InvalidInput)
            };
        };
        let (group, command) = resolve_competing_selected(
            work_command_context(request_id, self.effective_config_hash)?,
            &group,
            chosen_attempt_id,
            &objective_refs,
            frontier,
        )
        .map_err(|_| HumanGovernanceError::Store)?;
        let mut archive = crate::search::read_context::RelationArchiveBudget::default();
        if !self
            .competing_evidence_readable(
                frontier,
                &group.resolution_evidence_refs,
                &objective_refs,
                &mut archive,
                deadline,
            )
            .await?
        {
            return Ok(COMPETING_ACTION_UNAVAILABLE);
        }
        let [event] = command.events() else {
            return Err(HumanGovernanceError::Store);
        };
        let command = if let Some(cause) = cause {
            let mut event = event.clone();
            event.causation_id = Some(cause.to_owned());
            JournalCommand::new(command.command_id(), vec![event])
                .map_err(|_| HumanGovernanceError::Store)?
        } else {
            command
        };
        let outcome = match self
            .writer
            .commit_if_frontier(command, now_us()?, frontier)
            .await
        {
            Ok(outcome) => outcome,
            Err(crate::WriterActorError::IdempotencyConflict) => {
                // A concurrent copy may have compiled a different successor ID for this request.
                return Ok(HumanActionOutcome::Conflict {
                    current_revision_ref: None,
                });
            }
            Err(crate::WriterActorError::StaleFrontier) => {
                let latest = self
                    .writer
                    .competing_selection_current(expected_group_revision_id, expected_frontier)
                    .await
                    .map_err(|_| HumanGovernanceError::Store)?;
                if !self
                    .work_action_record_readable(
                        latest.frontier,
                        COMPETING_GROUP_KIND,
                        &source,
                        deadline,
                    )
                    .await?
                {
                    return Ok(HumanActionOutcome::Conflict {
                        current_revision_ref: None,
                    });
                }
                let revision = latest.group.map(|group| group.revision_id.to_string());
                return self
                    .competing_action_conflict(latest.frontier, revision, deadline)
                    .await;
            }
            Err(_) => return Err(HumanGovernanceError::Store),
        };
        let audit_event_ref = outcome
            .event_ids
            .first()
            .cloned()
            .ok_or(HumanGovernanceError::Store)?;
        Ok(HumanActionOutcome::Applied {
            current_revision_ref: group.revision_id.to_string(),
            audit_event_ref,
        })
    }

    pub async fn web_competing_choices(
        &self,
        frontier: u64,
        revision: RevisionId,
    ) -> Result<Option<HumanCompetingDetail>, HumanGovernanceError> {
        let deadline = std::time::Instant::now() + presentation::READ_DEADLINE;
        let reference = revision.to_string();
        if !self
            .work_action_record_readable(frontier, COMPETING_GROUP_KIND, &reference, deadline)
            .await?
        {
            return Ok(None);
        }
        let current = self
            .writer
            .competing_selection_current(revision, frontier)
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let Some(group) = current.group.filter(|_| !current.candidates.is_empty()) else {
            return Ok(None);
        };
        let mut archive = crate::search::read_context::RelationArchiveBudget::default();
        if !self
            .competing_evidence_readable(
                frontier,
                &group.resolution_evidence_refs,
                &[],
                &mut archive,
                deadline,
            )
            .await?
        {
            return Ok(None);
        }
        let mut eligible_attempt_ids = Vec::new();
        for (id, refs) in current.candidates {
            if self
                .competing_evidence_readable(frontier, &refs, &refs, &mut archive, deadline)
                .await?
            {
                eligible_attempt_ids.push(id);
            }
        }
        if eligible_attempt_ids.is_empty()
            || !self
                .work_action_record_readable(frontier, COMPETING_GROUP_KIND, &reference, deadline)
                .await?
        {
            return Ok(None);
        }
        Ok(Some(HumanCompetingDetail {
            expected_group_revision_id: revision,
            eligible_attempt_ids,
        }))
    }

    async fn competing_evidence_readable(
        &self,
        frontier: u64,
        references: &[String],
        objective_refs: &[String],
        archive: &mut crate::search::read_context::RelationArchiveBudget,
        deadline: std::time::Instant,
    ) -> Result<bool, HumanGovernanceError> {
        for reference in references {
            // Inherited explanations can also be UUIDs. Only derived proof refs name exact Results here.
            let exact_result = reference.parse::<RevisionId>().is_ok()
                && objective_refs.binary_search(reference).is_ok();
            let kind = if reference.parse::<IntegrationEventId>().is_ok() {
                "integration_event"
            } else if reference.parse::<ResultEvidenceId>().is_ok() || exact_result {
                "result_evidence"
            } else {
                continue; // An inherited explanation is not an objective endpoint.
            };
            let archive = (kind == "result_evidence").then_some(&mut *archive);
            if !self
                .action_record_gate(
                    frontier,
                    kind,
                    reference,
                    archive.map(ActionRecordArchive::WorkResult),
                    deadline,
                )
                .await?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn competing_action_conflict(
        &self,
        frontier: u64,
        mut current_revision_ref: Option<String>,
        deadline: std::time::Instant,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        if let Some(revision) = &current_revision_ref
            && !self
                .work_action_record_readable(frontier, COMPETING_GROUP_KIND, revision, deadline)
                .await?
        {
            current_revision_ref = None;
        }
        Ok(HumanActionOutcome::Conflict {
            current_revision_ref,
        })
    }

    pub async fn mark_new_attempt(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        expected_attempt_revision_id: RevisionId,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        self.mark_new_attempt_inner(
            request_id,
            expected_frontier,
            expected_attempt_revision_id,
            None,
        )
        .await
    }

    pub async fn web_mark_new_attempt_available(
        &self,
        frontier: u64,
        revision: RevisionId,
    ) -> Result<bool, HumanGovernanceError> {
        let deadline = std::time::Instant::now() + presentation::READ_DEADLINE;
        let current = self.readable_mark_new_attempt(revision, deadline).await?;
        Ok(current.is_some_and(|current| {
            current.frontier == frontier
                && matches!(
                    select_mark_new_attempt(current, revision),
                    MarkNewAttemptLookup::Available { .. }
                )
        }))
    }

    async fn readable_mark_new_attempt(
        &self,
        revision: RevisionId,
        deadline: std::time::Instant,
    ) -> Result<Option<MarkNewAttemptCurrentView>, HumanGovernanceError> {
        let Some(current) = self
            .writer
            .mark_new_attempt_current(revision)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(None);
        };
        if !self
            .work_action_record_readable(current.frontier, "attempt", &revision.to_string(), deadline)
            .await?
        {
            return Ok(None);
        }
        Ok(Some(current))
    }

    pub async fn submit_web_mark_new_attempt(
        &self,
        request_id: RequestId,
        frontier: u64,
        revision: RevisionId,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let cause = web_mark_new_attempt_cause(frontier, revision);
        self.mark_new_attempt_inner(request_id, frontier, revision, Some(&cause))
            .await
    }

    pub async fn reviewed_web_mark_new_attempt_outcome(
        &self,
        request_id: RequestId,
        frontier: u64,
        revision: RevisionId,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let cause = web_mark_new_attempt_cause(frontier, revision);
        let deadline = std::time::Instant::now() + presentation::READ_DEADLINE;
        Ok(self
            .mark_new_attempt_receipt(command_id, &revision.to_string(), Some(&cause), deadline)
            .await?
            .unwrap_or(HumanActionOutcome::Unknown))
    }

    async fn mark_new_attempt_inner(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        expected_attempt_revision_id: RevisionId,
        cause: Option<&str>,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let deadline = std::time::Instant::now() + presentation::READ_DEADLINE;
        let source = expected_attempt_revision_id.to_string();
        if let Some(receipt) = self
            .mark_new_attempt_receipt(command_id, &source, cause, deadline)
            .await?
        {
            return Ok(receipt);
        }
        let outcome = self
            .apply_mark_new_attempt(
                request_id,
                expected_frontier,
                expected_attempt_revision_id,
                cause,
                deadline,
            )
            .await?;
        if matches!(
            outcome,
            HumanActionOutcome::Conflict { .. } | HumanActionOutcome::Unavailable { .. }
        ) && let Some(receipt) = self
            .mark_new_attempt_receipt(command_id, &source, cause, deadline)
            .await?
        {
            return Ok(receipt);
        }
        Ok(outcome)
    }

    async fn mark_new_attempt_receipt(
        &self,
        command_id: CommandId,
        source: &str,
        cause: Option<&str>,
        deadline: std::time::Instant,
    ) -> Result<Option<HumanActionOutcome>, HumanGovernanceError> {
        let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(None);
        };
        if committed.first_causation_id.as_deref() != cause {
            return Ok(Some(HumanActionOutcome::Unknown));
        }
        // Recheck access to both immutable endpoints at a frontier after the commit.
        let (frontier, _) = self
            .writer
            .read_handle()
            .state()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if !self
            .work_action_record_readable(frontier, "attempt", source, deadline)
            .await?
        {
            return Ok(Some(ATTEMPT_ACTION_UNAVAILABLE));
        }
        let ([JournalPayload::AttemptRecorded(child)], [audit_event_ref]) = (
            committed.payloads.as_slice(),
            committed.event_ids.as_slice(),
        ) else {
            return Err(HumanGovernanceError::Store);
        };
        if child.revision_generation != 1
            || child.predecessor_revision_id.is_some()
            || child.resume_state_assessment
                != Some(evertrace_domain::work::ResumeStateAssessment::Unknown)
            || !matches!(child.resume_event_refs.as_slice(), [reference] if reference == source)
        {
            return Err(HumanGovernanceError::Store);
        }
        let revision = child.revision_id.to_string();
        if !self
            .work_action_record_readable(frontier, "attempt", &revision, deadline)
            .await?
        {
            return Ok(Some(ATTEMPT_ACTION_UNAVAILABLE));
        }
        Ok(Some(HumanActionOutcome::Applied {
            current_revision_ref: revision,
            audit_event_ref: audit_event_ref.clone(),
        }))
    }

    async fn apply_mark_new_attempt(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        expected_attempt_revision_id: RevisionId,
        cause: Option<&str>,
        deadline: std::time::Instant,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let Some(current) = self
            .readable_mark_new_attempt(expected_attempt_revision_id, deadline)
            .await?
        else {
            return Ok(ATTEMPT_ACTION_UNAVAILABLE);
        };
        let frontier = current.frontier;
        if frontier != expected_frontier {
            return self
                .attempt_action_conflict(current, expected_attempt_revision_id, deadline)
                .await;
        }
        let resolution = mark_new_attempt(
            work_command_context(request_id, self.effective_config_hash)?,
            current,
            expected_attempt_revision_id,
            cause,
        )
        .map_err(|error| match error {
            crate::work::WorkIdentityError::InvalidInput
            | crate::work::WorkIdentityError::Conflict
            | crate::work::WorkIdentityError::ScopeUnresolved => HumanGovernanceError::InvalidInput,
            crate::work::WorkIdentityError::Store(_) => HumanGovernanceError::Store,
        })?;
        let (child, command) = match resolution {
            MarkNewAttemptResolution::Revision { child, command } => (child, command),
            MarkNewAttemptResolution::Conflict {
                current_revision_id,
            }
            | MarkNewAttemptResolution::NoDelta {
                current_revision_id,
            } => {
                let revision = current_revision_id.to_string();
                if !self
                    .work_action_record_readable(frontier, "attempt", &revision, deadline)
                    .await?
                {
                    return Ok(ATTEMPT_ACTION_UNAVAILABLE);
                }
                return Ok(
                    if matches!(resolution, MarkNewAttemptResolution::Conflict { .. }) {
                        HumanActionOutcome::Conflict {
                            current_revision_ref: Some(revision),
                        }
                    } else {
                        HumanActionOutcome::NoDelta {
                            current_revision_ref: revision,
                        }
                    },
                );
            }
            MarkNewAttemptResolution::Unavailable { reason } => {
                return Ok(HumanActionOutcome::Unavailable { reason });
            }
        };
        let mut audit_ordinals =
            command
                .events()
                .iter()
                .enumerate()
                .filter_map(|(ordinal, event)| {
                    matches!(
                        &event.payload,
                        JournalPayload::AttemptRecorded(value)
                            if value.attempt_id == child.attempt_id
                                && value.revision_id == child.revision_id
                    )
                    .then_some(ordinal)
                });
        let audit_ordinal = audit_ordinals.next().ok_or(HumanGovernanceError::Store)?;
        if audit_ordinals.next().is_some() {
            return Err(HumanGovernanceError::Store);
        }
        let outcome = match self
            .writer
            .commit_if_frontier(command, now_us()?, frontier)
            .await
        {
            Ok(outcome) => outcome,
            Err(crate::WriterActorError::IdempotencyConflict) => {
                // The other caller may have compiled its child with a different revision ID.
                return Ok(HumanActionOutcome::Conflict {
                    current_revision_ref: None,
                });
            }
            Err(crate::WriterActorError::StaleFrontier) => {
                let Some(latest) = self
                    .readable_mark_new_attempt(expected_attempt_revision_id, deadline)
                    .await?
                else {
                    return Ok(ATTEMPT_ACTION_UNAVAILABLE);
                };
                return self
                    .attempt_action_conflict(latest, expected_attempt_revision_id, deadline)
                    .await;
            }
            Err(_) => return Err(HumanGovernanceError::Store),
        };
        Ok(HumanActionOutcome::Applied {
            current_revision_ref: child.revision_id.to_string(),
            audit_event_ref: outcome
                .event_ids
                .get(audit_ordinal)
                .cloned()
                .ok_or(HumanGovernanceError::Store)?,
        })
    }

    pub(crate) async fn core_automatic_sources_readable(
        &self,
        frontier: u64,
        proposal: RevisionId,
        (atom, authority, validation, user_source): (
            RevisionId,
            RevisionId,
            RevisionId,
            SourceObservationId,
        ),
        cas_dir: &std::path::Path,
        deadline: std::time::Instant,
    ) -> Result<Option<u16>, HumanGovernanceError> {
        let mut budget = crate::search::read_context::RelationArchiveBudget::default();
        // Verify each protected observation once across the exact authorized dependency closures.
        let mut verified = BTreeSet::new();
        for (kind, revision) in [
            ("revision_proposal_revision", proposal),
            ("revision_proposal_revision", authority),
            ("global_support_validation", validation),
            ("atom_revision", atom),
        ] {
            let archive = ActionRecordArchive::CoreSources {
                cas_dir,
                budget: &mut budget,
                verified: &mut verified,
            };
            if !self
                .action_record_gate(
                    frontier,
                    kind,
                    &revision.to_string(),
                    Some(archive),
                    deadline,
                )
                .await?
            {
                return Ok(None);
            }
        }
        if !verified.contains(&user_source.to_string()) {
            return Ok(None);
        }
        u16::try_from(verified.len())
            .map(Some)
            .map_err(|_| HumanGovernanceError::Store)
    }

    async fn work_action_record_readable(
        &self,
        frontier: u64,
        kind: &str,
        reference: &str,
        deadline: std::time::Instant,
    ) -> Result<bool, HumanGovernanceError> {
        self.action_record_gate(frontier, kind, reference, None, deadline)
            .await
    }

    async fn action_record_gate(
        &self,
        frontier: u64,
        kind: &str,
        reference: &str,
        archive: Option<ActionRecordArchive<'_>>,
        deadline: std::time::Instant,
    ) -> Result<bool, HumanGovernanceError> {
        use evertrace_domain::query::{
            ExactReadQuery, ExactRecordQuery, ExactRecordRef, MetadataReadOutcome,
        };
        let query = ExactReadQuery::Record(ExactRecordQuery {
            reference: ExactRecordRef {
                stable_key: reference.to_owned(),
                // A bare revision UUID needs an explicit immutable selector; typed evidence IDs bind current.
                revision_ref: reference
                    .parse::<RevisionId>()
                    .ok()
                    .map(|_| reference.to_owned()),
            },
            field: None,
            range: None,
            expected_data_identity: None,
            expected_selection: None,
        });
        let read = async {
            let (cancelled, _cancel_on_drop) =
                evertrace_store::StoreReadHandle::cancellation_scope();
            let outcome = self
                .writer
                .read_stored_fields_context(
                    Box::new(query),
                    cancelled,
                    deadline,
                    self.effective_config_hash,
                )
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            let MetadataReadOutcome::Page(context) = outcome else {
                return Ok(false);
            };
            if context.state.frontier != frontier
                || context.selected.as_ref().is_none_or(|row| {
                    row.object_kind.as_deref() != Some(kind)
                        || (row.current_revision_id.as_deref() != Some(reference)
                            && row.object_id.as_deref() != Some(reference))
                })
            {
                return Ok(false);
            }
            let report = self.session_report.clone().unwrap_or_default();
            let authorized = || async {
                match super::object_read::fields_access(&self.writer, &context, &report, deadline)
                    .await
                {
                    Ok(()) => Ok(true),
                    Err(evertrace_domain::error::ErrorCode::Untrusted) => Ok(false),
                    Err(_) => Err(HumanGovernanceError::Store),
                }
            };
            if !authorized().await? {
                return Ok(false);
            }
            if let Some(archive) = archive {
                use crate::search::read_context::{
                    check_relation_archive, reparse_selected_result,
                };
                let intact = match archive {
                    ActionRecordArchive::WorkResult(budget) => {
                        let Some(runtime) = self.runtime_snapshot.as_ref() else {
                            return Ok(false);
                        };
                        reparse_selected_result(
                            &self.writer,
                            &context,
                            &runtime.cas_dir,
                            budget,
                            deadline,
                        )
                        .await
                    }
                    ActionRecordArchive::CoreSources {
                        cas_dir,
                        budget,
                        verified,
                    } => {
                        let mut index = BTreeMap::<_, Vec<_>>::new();
                        let mut sources = BTreeSet::new();
                        for row in &context.rows {
                            index.entry(row.row_id.as_str()).or_default().push(row);
                            if row.object_kind.as_deref() == Some("source_observation") {
                                let Some(id) = row.object_id.as_ref() else {
                                    return Err(HumanGovernanceError::Store);
                                };
                                if id.parse::<SourceObservationId>().is_err() {
                                    return Err(HumanGovernanceError::Store);
                                }
                                if !verified.contains(id) {
                                    sources.insert(id.clone());
                                }
                            }
                        }
                        if sources.len() + verified.len()
                            > usize::from(evertrace_domain::query::METADATA_READ_LIMIT)
                        {
                            return Ok(false);
                        }
                        let intact = sources.is_empty()
                            || check_relation_archive(
                                &sources,
                                &self.writer,
                                cas_dir,
                                &index,
                                budget,
                                deadline,
                            )
                            .await;
                        if intact {
                            verified.extend(sources);
                        }
                        intact
                    }
                };
                if !intact || !authorized().await? {
                    return Ok(false);
                }
            }
            let state = self
                .writer
                .read_handle()
                .state()
                .await
                .map_err(|_| HumanGovernanceError::Store)?;
            Ok(state == (frontier, context.state.data_identity))
        };
        tokio::time::timeout_at(deadline.into(), read)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
    }

    async fn attempt_action_conflict(
        &self,
        current: MarkNewAttemptCurrentView,
        expected: RevisionId,
        deadline: std::time::Instant,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let frontier = current.frontier;
        let revision = match select_mark_new_attempt(current, expected) {
            MarkNewAttemptLookup::Conflict { current_revision_id }
            | MarkNewAttemptLookup::NoDelta { current_revision_id } => current_revision_id,
            MarkNewAttemptLookup::Available { source } => source.revision_id,
            MarkNewAttemptLookup::Unavailable { .. } => expected,
        }
        .to_string();
        if !self
            .work_action_record_readable(frontier, "attempt", &revision, deadline)
            .await?
        {
            return Ok(ATTEMPT_ACTION_UNAVAILABLE);
        }
        Ok(HumanActionOutcome::Conflict {
            current_revision_ref: Some(revision),
        })
    }

    pub async fn forget_object(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        target: ObjectDeletionTarget,
        expected_revision_ids: Vec<RevisionId>,
        expected_deletion_generation: u64,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        if let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        {
            let matches = committed
                .payloads
                .iter()
                .enumerate()
                .filter_map(|(ordinal, payload)| match payload {
                    JournalPayload::ObjectDeletionLedgerRecorded(event)
                        if event.phase == evertrace_domain::purge::ObjectDeletionPhase::Pending
                            && event.target == target
                            && event.exact_revision_ids == expected_revision_ids
                            && event.deletion_generation == expected_deletion_generation =>
                    {
                        Some((ordinal, event))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            let [(ordinal, event)] = matches.as_slice() else {
                return Err(HumanGovernanceError::Store);
            };
            return Ok(HumanActionOutcome::Applied {
                current_revision_ref: deletion_revision_ref(event),
                audit_event_ref: committed
                    .event_ids
                    .get(*ordinal)
                    .cloned()
                    .ok_or(HumanGovernanceError::Store)?,
            });
        }
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != expected_frontier {
            return Ok(HumanActionOutcome::Conflict {
                current_revision_ref: current_object_deletion_revision(&snapshot, target),
            });
        }
        let preview = match select_object_forget(&snapshot, target)
            .map_err(|_| HumanGovernanceError::Store)?
        {
            ObjectForgetLookup::Available(preview) => preview,
            ObjectForgetLookup::NoDelta(event) => {
                return Ok(HumanActionOutcome::NoDelta {
                    current_revision_ref: deletion_revision_ref(&event),
                });
            }
            ObjectForgetLookup::Unavailable => {
                return Ok(HumanActionOutcome::Unavailable {
                    reason: "object_forget_unavailable",
                });
            }
        };
        if preview.exact_revision_ids != expected_revision_ids
            || preview.deletion_generation != expected_deletion_generation
        {
            return Ok(HumanActionOutcome::Conflict {
                current_revision_ref: Some(preview.current_revision_id.to_string()),
            });
        }
        let occurred_at_us = now_us()?;
        let command = pending_object_forget_command(
            request_id,
            &preview,
            &expected_revision_ids,
            expected_deletion_generation,
            occurred_at_us,
            snapshot.frontier,
            self.effective_config_hash,
        )
        .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let ordinals = command
            .events()
            .iter()
            .enumerate()
            .filter_map(|(ordinal, event)| {
                matches!(
                    &event.payload,
                    JournalPayload::ObjectDeletionLedgerRecorded(value)
                        if value.target == target
                            && value.phase
                                == evertrace_domain::purge::ObjectDeletionPhase::Pending
                )
                .then_some(ordinal)
            })
            .collect::<Vec<_>>();
        let [audit_ordinal] = ordinals.as_slice() else {
            return Err(HumanGovernanceError::Store);
        };
        let outcome = match self
            .writer
            .commit_if_frontier(command, occurred_at_us, snapshot.frontier)
            .await
        {
            Ok(outcome) => outcome,
            Err(crate::WriterActorError::StaleFrontier) => {
                let latest = self
                    .writer
                    .project()
                    .await
                    .map_err(|_| HumanGovernanceError::Store)?;
                return Ok(HumanActionOutcome::Conflict {
                    current_revision_ref: current_object_deletion_revision(&latest, target),
                });
            }
            Err(_) => return Err(HumanGovernanceError::Store),
        };
        let audit_event_ref = outcome
            .event_ids
            .get(*audit_ordinal)
            .cloned()
            .ok_or(HumanGovernanceError::Store)?;
        Ok(HumanActionOutcome::Applied {
            current_revision_ref: format!("deletion-generation-{expected_deletion_generation}"),
            audit_event_ref,
        })
    }

    pub async fn repository_access(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        request: HumanRepositoryAccess,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        use evertrace_store::projections::{
            INVENTORY_JOB_KIND, inventory_job_context_ref, inventory_job_worktree,
            inventory_repository_target,
        };
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let job_id = JobId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let target = inventory_repository_target(
            request.repository_id,
            request.expected_repository_revision,
        );
        let enable = request.action == HumanRepositoryAccessAction::Enable;
        let context_ref = request
            .inventory_ref
            .map_or_else(|| "root".into(), |id| id.to_string());
        if request.expected_repository_revision == 0
            || (request.action == HumanRepositoryAccessAction::Disable)
                != request.worktree_id.is_none()
            || request.action == HumanRepositoryAccessAction::Disable
                && request.inventory_ref.is_some()
        {
            return Err(HumanGovernanceError::InvalidInput);
        }
        if let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        {
            let matched = committed
                .payloads
                .iter()
                .enumerate()
                .find_map(|(ordinal, payload)| match payload {
                    JournalPayload::RepositoryInstanceRecorded(repository)
                        if request.action == HumanRepositoryAccessAction::Disable
                            && repository.repository_id == request.repository_id
                            && repository.user_disabled
                            && repository.predecessor_revision
                                == Some(request.expected_repository_revision) =>
                    {
                        Some((
                            ordinal,
                            format!(
                                "{}@{}",
                                repository.repository_id, repository.repository_revision
                            ),
                        ))
                    }
                    JournalPayload::JobState(job)
                        if request.action != HumanRepositoryAccessAction::Disable
                            && job.job_id == job_id
                            && job.target_revision == target
                            && job.kind == INVENTORY_JOB_KIND
                            && inventory_job_worktree(job) == request.worktree_id
                            && inventory_job_context_ref(job) == Some(context_ref.as_str())
                            && job.idempotency_key.starts_with(if enable {
                                "capability_inventory:enable:"
                            } else {
                                "capability_inventory:scan:"
                            }) =>
                    {
                        Some((ordinal, job.job_id.to_string()))
                    }
                    _ => None,
                })
                .ok_or(HumanGovernanceError::Store)?;
            return Ok(HumanActionOutcome::Applied {
                current_revision_ref: matched.1,
                audit_event_ref: committed
                    .event_ids
                    .get(matched.0)
                    .cloned()
                    .ok_or(HumanGovernanceError::Store)?,
            });
        }
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let repositories =
            evertrace_store::repository::RepositoryCurrentView::from_snapshot(&snapshot)
                .map_err(|_| HumanGovernanceError::Store)?;
        let Some(repository) = repositories.repositories.get(&request.repository_id) else {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "repository_missing",
            });
        };
        if snapshot.frontier != expected_frontier
            || repository.repository_revision != request.expected_repository_revision
        {
            return Ok(HumanActionOutcome::Conflict {
                current_revision_ref: Some(format!(
                    "{}@{}",
                    repository.repository_id, repository.repository_revision
                )),
            });
        }
        if evertrace_store::ScopePurgeCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?
            .events
            .contains_key(&request.repository_id)
        {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "repository_purged",
            });
        }
        let jobs = RuntimeSchedulerView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let active = jobs
            .jobs
            .iter()
            .filter(|job| {
                job.kind == INVENTORY_JOB_KIND
                    && matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                    && job
                        .target_revision
                        .starts_with(&format!("{}@", request.repository_id))
            })
            .collect::<Vec<_>>();
        let now = now_us()?;
        let mut payloads = Vec::new();
        let revision_ref;
        if request.action == HumanRepositoryAccessAction::Disable {
            if repository.user_disabled && active.is_empty() {
                return Ok(HumanActionOutcome::NoDelta {
                    current_revision_ref: format!(
                        "{}@{}",
                        repository.repository_id, repository.repository_revision
                    ),
                });
            }
            let mut next = repository.clone();
            next.repository_revision = next
                .repository_revision
                .checked_add(1)
                .ok_or(HumanGovernanceError::Store)?;
            next.predecessor_revision = Some(repository.repository_revision);
            next.recorded_at_us = now;
            next.user_disabled = true;
            revision_ref = format!("{}@{}", next.repository_id, next.repository_revision);
            payloads.push(JournalPayload::RepositoryInstanceRecorded(Box::new(next)));
            // The Repository revision fences every older target, including
            // jobs beyond this bounded immediate cancellation batch.
            for job in active.into_iter().take(crate::maintenance::PER_LANE_LIMIT) {
                let mut cancelled = job.clone();
                cancelled.state = JobStatus::Failed;
                cancelled.lease_until_us = None;
                cancelled.terminal = Some(Box::new(evertrace_store::JobTerminalAudit {
                    outcome: evertrace_store::JobTerminalOutcome::Failed,
                    reason: JobTerminalReason::Revoked,
                    result_ref: None,
                }));
                payloads.push(JournalPayload::JobState(cancelled));
            }
        } else {
            let worktree_id = request
                .worktree_id
                .ok_or(HumanGovernanceError::InvalidInput)?;
            let Some(worktree) = repositories.worktrees.get(&worktree_id).filter(|worktree| {
                worktree.repository_instance_id == repository.repository_id
                    && !worktree.lifecycle.is_terminal()
                    && worktree.current_path.is_some()
            }) else {
                return Ok(HumanActionOutcome::Unavailable {
                    reason: "worktree_missing",
                });
            };
            if let Some(reference) = request.inventory_ref {
                let exists = snapshot.data_rows().filter(|row| row.object_kind.as_deref() == Some("capability_inventory")).any(|row| {
                    let fact = row.payload_json.as_deref().and_then(|json| serde_json::from_str::<JournalPayload>(json).ok());
                    matches!(fact, Some(JournalPayload::CapabilityInventoryRecorded(fact))
                        if fact.job_id == reference && fact.context.repository_id == repository.repository_id
                            && fact.context.worktree_id == worktree.worktree_instance_id)
                });
                if !exists {
                    return Err(HumanGovernanceError::InvalidInput);
                }
            }
            if !enable && !crate::repository::repository_read_gate(repository, false) {
                return Ok(HumanActionOutcome::Unavailable {
                    reason: "repository_disabled_or_revoked",
                });
            }
            let prefix = if enable {
                "capability_inventory:enable:"
            } else {
                "capability_inventory:scan:"
            };
            if let Some(job) = active.iter().find(|job| {
                job.target_revision == target
                    && job.idempotency_key.starts_with(prefix)
                    && inventory_job_worktree(job) == Some(worktree_id)
                    && inventory_job_context_ref(job) == Some(context_ref.as_str())
            }) {
                return Ok(HumanActionOutcome::NoDelta {
                    current_revision_ref: job.job_id.to_string(),
                });
            }
            revision_ref = job_id.to_string();
            payloads.push(JournalPayload::JobState(DurableJob {
                job_id,
                idempotency_key: format!("{prefix}{job_id}|{worktree_id}|{context_ref}"),
                target_revision: target,
                target_watermark: expected_frontier,
                target_generation: u64::from(repository.repository_revision),
                kind: INVENTORY_JOB_KIND.into(),
                algorithm_revision: INVENTORY_JOB_KIND.into(),
                model_id: None,
                priority: 0,
                state: JobStatus::Queued,
                attempt: 1,
                backoff_until_us: None,
                config_hash: self.effective_config_hash,
                budget: crate::jobs::inventory_budget(),
                terminal: None,
                lease_until_us: None,
            }));
        }
        let events = payloads
            .into_iter()
            .map(|payload| {
                let mut event = evertrace_store::JournalEventDraft::runtime(
                    now,
                    self.effective_config_hash,
                    INVENTORY_JOB_KIND,
                    payload,
                );
                event.source_kind = evertrace_store::SourceKind::Manual;
                event
            })
            .collect();
        let command = JournalCommand::new(command_id, events)
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let outcome = match self
            .writer
            .commit_if_frontier(command, now, snapshot.frontier)
            .await
        {
            Ok(outcome) => outcome,
            Err(crate::WriterActorError::StaleFrontier) => {
                return Ok(HumanActionOutcome::Conflict {
                    current_revision_ref: None,
                });
            }
            Err(_) => return Err(HumanGovernanceError::Store),
        };
        Ok(HumanActionOutcome::Applied {
            current_revision_ref: revision_ref,
            audit_event_ref: outcome
                .event_ids
                .first()
                .cloned()
                .ok_or(HumanGovernanceError::Store)?,
        })
    }

    pub async fn purge_repository(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        repository_id: RepositoryId,
        repository_confirmation: &str,
        expected_repository_revision: u32,
        expected_deletion_generation: u64,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        if repository_confirmation.parse::<RepositoryId>().ok() != Some(repository_id) {
            return Err(HumanGovernanceError::InvalidInput);
        }
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        if let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        {
            let matches = committed
                .payloads
                .iter()
                .enumerate()
                .filter_map(|(ordinal, payload)| match payload {
                    JournalPayload::ScopePurgeProgressRecorded(progress)
                        if progress.stage == evertrace_domain::purge::ScopePurgeStage::Pending
                            && progress.target.repository_id() == repository_id
                            && progress.target.repository_revision()
                                == expected_repository_revision
                            && progress.confirmation_frontier == expected_frontier
                            && progress.deletion_generation == expected_deletion_generation =>
                    {
                        Some((ordinal, progress))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            let [(ordinal, progress)] = matches.as_slice() else {
                return Err(HumanGovernanceError::Store);
            };
            return Ok(HumanActionOutcome::Applied {
                current_revision_ref: scope_purge_revision_ref(progress),
                audit_event_ref: committed
                    .event_ids
                    .get(*ordinal)
                    .cloned()
                    .ok_or(HumanGovernanceError::Store)?,
            });
        }
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != expected_frontier {
            return Ok(HumanActionOutcome::Conflict {
                current_revision_ref: current_repository_purge_revision(&snapshot, repository_id),
            });
        }
        let preview =
            match select_repository_purge(&snapshot, repository_id, expected_repository_revision)
                .map_err(|_| HumanGovernanceError::Store)?
            {
                RepositoryPurgeLookup::Available(preview) => preview,
                RepositoryPurgeLookup::NoDelta(progress) => {
                    return Ok(HumanActionOutcome::NoDelta {
                        current_revision_ref: scope_purge_revision_ref(&progress),
                    });
                }
                RepositoryPurgeLookup::Unavailable => {
                    return Ok(HumanActionOutcome::Unavailable {
                        reason: "repository_purge_unavailable",
                    });
                }
            };
        if preview.deletion_generation != expected_deletion_generation
            || preview.target.repository_revision() != expected_repository_revision
        {
            return Ok(HumanActionOutcome::Conflict {
                current_revision_ref: Some(expected_repository_revision.to_string()),
            });
        }
        if !preview.permits_pending() {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "repository_purge_cross_scope_dependency_blocked",
            });
        }
        let occurred_at_us = now_us()?;
        let command = pending_repository_purge_command(
            request_id,
            &preview,
            expected_deletion_generation,
            occurred_at_us,
            snapshot.frontier,
            self.effective_config_hash,
        )
        .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let ordinals = command
            .events()
            .iter()
            .enumerate()
            .filter_map(|(ordinal, event)| {
                matches!(
                    &event.payload,
                    JournalPayload::ScopePurgeProgressRecorded(value)
                        if value.stage == evertrace_domain::purge::ScopePurgeStage::Pending
                            && value.target.repository_id() == repository_id
                )
                .then_some(ordinal)
            })
            .collect::<Vec<_>>();
        let [audit_ordinal] = ordinals.as_slice() else {
            return Err(HumanGovernanceError::Store);
        };
        let outcome = match self
            .writer
            .commit_if_frontier(command, occurred_at_us, snapshot.frontier)
            .await
        {
            Ok(outcome) => outcome,
            Err(crate::WriterActorError::StaleFrontier) => {
                let latest = self
                    .writer
                    .project()
                    .await
                    .map_err(|_| HumanGovernanceError::Store)?;
                return Ok(HumanActionOutcome::Conflict {
                    current_revision_ref: current_repository_purge_revision(&latest, repository_id),
                });
            }
            Err(_) => return Err(HumanGovernanceError::Store),
        };
        Ok(HumanActionOutcome::Applied {
            current_revision_ref: format!(
                "repository-purge-generation-{expected_deletion_generation}"
            ),
            audit_event_ref: outcome
                .event_ids
                .get(*audit_ordinal)
                .cloned()
                .ok_or(HumanGovernanceError::Store)?,
        })
    }

    pub async fn create_backup(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let job_id = JobId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        self.queue_maintenance_job(
            request_id,
            expected_frontier,
            job_id,
            QUIESCED_BACKUP_CREATE_JOB_KIND,
            job_id.to_string(),
        )
        .await
    }

    pub async fn collect_garbage(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let job_id = JobId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        self.queue_maintenance_job(
            request_id,
            expected_frontier,
            job_id,
            evertrace_store::optimize::GC_ALGORITHM_REVISION,
            job_id.to_string(),
        )
        .await
    }

    pub async fn verify_backup(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        backup_job_id: JobId,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let job_id = JobId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        self.queue_maintenance_job(
            request_id,
            expected_frontier,
            job_id,
            QUIESCED_BACKUP_VERIFY_JOB_KIND,
            backup_job_id.to_string(),
        )
        .await
    }

    async fn queue_maintenance_job(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        job_id: JobId,
        kind: &str,
        target_revision: String,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let gc = kind == evertrace_store::optimize::GC_ALGORITHM_REVISION;
        let algorithm = if gc {
            evertrace_store::optimize::GC_ALGORITHM_REVISION
        } else {
            QUIESCED_BACKUP_ALGORITHM_REVISION
        };
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        if let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        {
            let matches = committed
                .payloads
                .iter()
                .enumerate()
                .filter_map(|(ordinal, payload)| match payload {
                    JournalPayload::JobState(job)
                        if job.job_id == job_id
                            && job.kind == kind
                            && job.target_revision == target_revision
                            && job.target_watermark == expected_frontier =>
                    {
                        Some(ordinal)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            let [ordinal] = matches.as_slice() else {
                return Err(HumanGovernanceError::Store);
            };
            return Ok(HumanActionOutcome::Applied {
                current_revision_ref: job_id.to_string(),
                audit_event_ref: committed
                    .event_ids
                    .get(*ordinal)
                    .cloned()
                    .ok_or(HumanGovernanceError::Store)?,
            });
        }
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != expected_frontier {
            return Ok(HumanActionOutcome::Conflict {
                current_revision_ref: None,
            });
        }
        let occurred_at_us = now_us()?;
        let job = DurableJob {
            job_id,
            idempotency_key: format!("{kind}:{job_id}"),
            target_revision,
            target_watermark: snapshot.frontier,
            target_generation: 1,
            kind: kind.into(),
            algorithm_revision: algorithm.into(),
            model_id: None,
            priority: 100,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: self.effective_config_hash,
            budget: JobBudget {
                max_items: if gc {
                    evertrace_store::optimize::GC_MAX_FILES as u32
                } else {
                    100_000
                },
                max_bytes: gc.then_some(evertrace_store::optimize::GC_MAX_BYTES),
                max_input_tokens: None,
                max_output_tokens: None,
                max_calls: None,
                max_wall_time_ms: if gc { 60_000 } else { 86_400_000 },
            },
            terminal: None,
            lease_until_us: None,
        };
        let command = JournalCommand::new(
            command_id,
            vec![evertrace_store::JournalEventDraft::runtime(
                occurred_at_us,
                self.effective_config_hash,
                algorithm,
                JournalPayload::JobState(job),
            )],
        )
        .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let outcome = match self
            .writer
            .commit_if_frontier(command, occurred_at_us, snapshot.frontier)
            .await
        {
            Ok(outcome) => outcome,
            Err(crate::WriterActorError::StaleFrontier) => {
                return Ok(HumanActionOutcome::Conflict {
                    current_revision_ref: None,
                });
            }
            Err(_) => return Err(HumanGovernanceError::Store),
        };
        Ok(HumanActionOutcome::Applied {
            current_revision_ref: job_id.to_string(),
            audit_event_ref: outcome
                .event_ids
                .first()
                .cloned()
                .ok_or(HumanGovernanceError::Store)?,
        })
    }

    pub async fn web_negative_review_evidence(
        &self,
        id: ProcedureNegativeEvidenceId,
        expected_frontier: u64,
    ) -> Result<Option<HumanNegativeReviewEvidence>, HumanGovernanceError> {
        use crate::procedure::ProcedureNegativeReviewProof as Proof;
        use evertrace_domain::query::{
            ExactRecordQuery, ExactRecordRef, HumanContentState, MetadataReadOutcome,
        };
        let (Some(runtime), Some(report)) = (&self.runtime_snapshot, &self.session_report) else {
            return Ok(None);
        };
        let deadline = tokio::time::Instant::now() + presentation::READ_DEADLINE;
        let readable = async |kind: &str, reference: String| {
            let query = ExactRecordQuery {
                reference: ExactRecordRef {
                    stable_key: reference.clone(),
                    revision_ref: Some(reference.clone()),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            };
            let result = tokio::time::timeout_at(
                deadline,
                crate::EngineService::read_exact_record(
                    self.writer.clone(),
                    Box::new(query),
                    self.effective_config_hash,
                    std::sync::Arc::clone(report),
                    runtime.cas_dir.clone(),
                ),
            )
            .await;
            matches!(result, Ok(Ok(MetadataReadOutcome::Page(page)))
                if page.state.frontier == expected_frontier && page.content_state == HumanContentState::Ready
                    && page.selection.as_ref().is_some_and(|row| row.object_kind == kind && row.revision_ref == reference))
        };
        if !readable("procedure_negative_evidence", id.to_string()).await {
            return Ok(None);
        }
        let Some(facts) = self
            .writer
            .current_negative_review_facts(id, expected_frontier)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(None);
        };
        let selection = crate::procedure::select_negative_review_facts(&facts, id)
            .map_err(|_| HumanGovernanceError::Store)?;
        let fact = facts
            .negatives
            .get(&id)
            .ok_or(HumanGovernanceError::Store)?;
        let mut choices = Vec::new();
        for &decision in &selection.available_decisions {
            let mut refs = match selection
                .proof(decision)
                .ok_or(HumanGovernanceError::Store)?
            {
                Proof::IneffectiveResolved {
                    result_revision_ids,
                }
                | Proof::ReplayDismissed {
                    result_revision_ids,
                }
                | Proof::ReplayUpheld {
                    result_revision_ids,
                } => result_revision_ids,
                Proof::RequestRevision { .. } => fact
                    .evidence_refs
                    .iter()
                    .map(|reference| reference.parse())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| HumanGovernanceError::Store)?,
                Proof::SuccessorSuperseded { .. } => return Err(HumanGovernanceError::Store),
            };
            refs.sort_unstable();
            refs.dedup();
            let mut authorized = true;
            for id in &refs {
                if !readable("result_evidence", id.to_string()).await {
                    authorized = false;
                    break;
                }
            }
            if authorized {
                choices.push((human_negative_decision(decision), refs));
            }
        }
        if !readable(
            "procedure_negative_review",
            selection.review_revision_id.to_string(),
        )
        .await
        {
            return Ok(None);
        }
        Ok(Some(HumanNegativeReviewEvidence {
            review_revision_id: selection.review_revision_id,
            status: selection.review_status,
            choices,
        }))
    }

    pub async fn reviewed_web_negative_outcome(
        &self,
        request: RequestId,
        frontier: u64,
        negative: ProcedureNegativeEvidenceId,
        review: RevisionId,
        decision: HumanNegativeDecision,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        Ok(self
            .web_negative_outcome(request, frontier, negative, review, decision)
            .await?
            .unwrap_or(HumanActionOutcome::Unknown))
    }

    async fn web_negative_outcome(
        &self,
        request: RequestId,
        frontier: u64,
        negative: ProcedureNegativeEvidenceId,
        review: RevisionId,
        decision: HumanNegativeDecision,
    ) -> Result<Option<HumanActionOutcome>, HumanGovernanceError> {
        let id = CommandId::from_uuid(request.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?;
        let Some(committed) = self
            .writer
            .committed_command(id)
            .await
            .map_err(|_| HumanGovernanceError::Store)?
        else {
            return Ok(None);
        };
        if committed.first_causation_id.as_deref()
            != Some(&web_negative_cause(frontier, negative, review, decision))
        {
            return Ok(Some(HumanActionOutcome::Unknown));
        }
        let (kind, reference) = match (decision, committed.payloads.as_slice()) {
            (HumanNegativeDecision::RequestRevision, [JournalPayload::RevisionProposalRecorded(proposal)])
                if proposal.target_kind == ProposalTargetKind::Procedure
                    && proposal.operation == ProposalOperation::Replace
                    && proposal.evidence_refs.contains(&negative.to_string()) =>
            {
                ("revision_proposal_revision", proposal.proposal_revision_id)
            }
            (decision, [JournalPayload::ProcedureNegativeReviewRecorded(event), ..])
                if decision != HumanNegativeDecision::RequestRevision
                    && event.negative_evidence_id == negative
                    && event.predecessor_review_event_id == Some(review) =>
            {
                ("procedure_negative_review", event.review_event_id)
            }
            _ => return Ok(Some(HumanActionOutcome::Unknown)),
        };
        let audit = committed.event_ids.first().ok_or(HumanGovernanceError::Store)?;
        let (current, _) = self
            .writer
            .read_handle()
            .state()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        let reference = reference.to_string();
        if !self
            .work_action_record_readable(
                current,
                kind,
                &reference,
                std::time::Instant::now() + presentation::READ_DEADLINE,
            )
            .await?
        {
            return Ok(Some(HumanActionOutcome::Unknown));
        }
        Ok(Some(HumanActionOutcome::Applied {
            current_revision_ref: reference,
            audit_event_ref: audit.clone(),
        }))
    }

    pub async fn submit_web_negative(
        &self,
        request: RequestId,
        frontier: u64,
        negative: ProcedureNegativeEvidenceId,
        review: RevisionId,
        decision: HumanNegativeDecision,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        if let Some(outcome) = self
            .web_negative_outcome(request, frontier, negative, review, decision)
            .await?
        {
            return Ok(outcome);
        }
        let outcome = self
            .review_negative_inner(request, frontier, negative, review, decision, true)
            .await?;
        if matches!(outcome, HumanActionOutcome::Conflict { .. })
            && let Some(committed) = self
                .web_negative_outcome(request, frontier, negative, review, decision)
                .await?
        {
            return Ok(committed);
        }
        Ok(outcome)
    }

    pub async fn review_negative(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        negative_evidence_id: ProcedureNegativeEvidenceId,
        expected_review_revision_id: RevisionId,
        decision: HumanNegativeDecision,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        self.review_negative_inner(
            request_id,
            expected_frontier,
            negative_evidence_id,
            expected_review_revision_id,
            decision,
            false,
        )
        .await
    }

    async fn review_negative_inner(
        &self,
        request_id: RequestId,
        expected_frontier: u64,
        negative_evidence_id: ProcedureNegativeEvidenceId,
        expected_review_revision_id: RevisionId,
        decision: HumanNegativeDecision,
        web: bool,
    ) -> Result<HumanActionOutcome, HumanGovernanceError> {
        let snapshot = self
            .writer
            .project()
            .await
            .map_err(|_| HumanGovernanceError::Store)?;
        if snapshot.frontier != expected_frontier {
            return Ok(HumanActionOutcome::Conflict {
                current_revision_ref: (!web)
                    .then(|| current_negative_review_revision(&snapshot, negative_evidence_id))
                    .flatten(),
            });
        }
        let current_revision = current_negative_review_revision(&snapshot, negative_evidence_id);
        if current_revision.as_deref() != Some(&expected_review_revision_id.to_string()) {
            return Ok(HumanActionOutcome::Conflict {
                current_revision_ref: (!web).then_some(current_revision).flatten(),
            });
        }
        let view = ProcedureUsageCurrentView::from_snapshot(&snapshot)
            .map_err(|_| HumanGovernanceError::Store)?;
        let selection = view
            .select_negative_review(negative_evidence_id)
            .map_err(|_| HumanGovernanceError::Store)?;
        let proof_decision = match decision {
            HumanNegativeDecision::ResolveAsIneffective => {
                ProcedureNegativeReviewDecision::ResolveAsIneffective
            }
            HumanNegativeDecision::DismissAttribution => {
                ProcedureNegativeReviewDecision::DismissAttribution
            }
            HumanNegativeDecision::ConfirmHarm => ProcedureNegativeReviewDecision::ConfirmHarm,
            HumanNegativeDecision::RequestRevision => {
                ProcedureNegativeReviewDecision::RequestRevision
            }
        };
        let Some(proof) = selection.proof(proof_decision) else {
            return Ok(HumanActionOutcome::Unavailable {
                reason: "negative_review_proof_unavailable",
            });
        };
        if web {
            let mut permitted = self
                .web_negative_review_evidence(negative_evidence_id, expected_frontier)
                .await?
                .is_some_and(|review| {
                    review.review_revision_id == expected_review_revision_id
                        && review.choices.iter().any(|(choice, _)| *choice == decision)
                });
            if permitted
                && let crate::procedure::ProcedureNegativeReviewProof::RequestRevision {
                    procedure_revision_id,
                } = &proof
            {
                permitted = self
                    .work_action_record_readable(
                        expected_frontier,
                        "procedure_revision",
                        &procedure_revision_id.to_string(),
                        std::time::Instant::now() + presentation::READ_DEADLINE,
                    )
                    .await?;
            }
            if !permitted {
                let (current, _) = self.writer.read_handle().state().await
                    .map_err(|_| HumanGovernanceError::Store)?;
                return Ok(if current != expected_frontier {
                    HumanActionOutcome::Conflict { current_revision_ref: None }
                } else {
                    HumanActionOutcome::Unavailable { reason: "negative_review_source_unavailable" }
                });
            }
        }
        if decision == HumanNegativeDecision::RequestRevision {
            let semantic_view = SemanticCurrentView::from_snapshot(&snapshot)
                .map_err(|_| HumanGovernanceError::Store)?;
            return match request_procedure_revision(
                &view,
                &semantic_view,
                command_context(request_id, self.effective_config_hash)?,
                negative_evidence_id,
                proof,
            )
            .map_err(|_| HumanGovernanceError::Store)?
            {
                ProcedureRevisionRequestResolution::NoDelta { proposal } => {
                    let reference = proposal.proposal_revision_id.to_string();
                    if web
                        && !self
                            .work_action_record_readable(
                                expected_frontier,
                                "revision_proposal_revision",
                                &reference,
                                std::time::Instant::now() + presentation::READ_DEADLINE,
                            )
                            .await?
                    {
                        return Ok(HumanActionOutcome::Unavailable {
                            reason: "negative_revision_source_unavailable",
                        });
                    }
                    Ok(HumanActionOutcome::NoDelta {
                        current_revision_ref: reference,
                    })
                }
                ProcedureRevisionRequestResolution::Command { proposal, command } => {
                    let proposal_ordinals = command
                        .events()
                        .iter()
                        .enumerate()
                        .filter_map(|(ordinal, event)| {
                            matches!(
                                &event.payload,
                                JournalPayload::RevisionProposalRecorded(value)
                                    if value.proposal_id == proposal.proposal_id
                                        && value.proposal_revision_id
                                            == proposal.proposal_revision_id
                            )
                            .then_some(ordinal)
                        })
                        .collect::<Vec<_>>();
                    let [proposal_ordinal] = proposal_ordinals.as_slice() else {
                        return Err(HumanGovernanceError::Store);
                    };
                    let command = if web {
                        let [event] = command.events() else {
                            return Err(HumanGovernanceError::Store);
                        };
                        let mut event = event.clone();
                        event.causation_id = Some(web_negative_cause(
                            expected_frontier,
                            negative_evidence_id,
                            expected_review_revision_id,
                            decision,
                        ));
                        JournalCommand::new(command.command_id(), vec![event])
                            .map_err(|_| HumanGovernanceError::Store)?
                    } else {
                        command
                    };
                    let outcome = match self
                        .writer
                        .commit_if_frontier(command, now_us()?, snapshot.frontier)
                        .await
                    {
                        Ok(outcome) => outcome,
                        Err(
                            crate::WriterActorError::StaleFrontier
                            | crate::WriterActorError::IdempotencyConflict,
                        ) if web => {
                            // A concurrent retry can compile a different draft before the original commits.
                            return Ok(HumanActionOutcome::Conflict {
                                current_revision_ref: None,
                            });
                        }
                        Err(crate::WriterActorError::StaleFrontier) => {
                            let latest = self
                                .writer
                                .project()
                                .await
                                .map_err(|_| HumanGovernanceError::Store)?;
                            return Ok(HumanActionOutcome::Conflict {
                                current_revision_ref: current_negative_review_revision(
                                    &latest,
                                    negative_evidence_id,
                                ),
                            });
                        }
                        Err(_) => return Err(HumanGovernanceError::Store),
                    };
                    let audit_event_ref = outcome
                        .event_ids
                        .get(*proposal_ordinal)
                        .cloned()
                        .ok_or(HumanGovernanceError::Store)?;
                    Ok(HumanActionOutcome::Applied {
                        current_revision_ref: proposal.proposal_revision_id.to_string(),
                        audit_event_ref,
                    })
                }
            };
        }
        use evertrace_store::projections::{
            PROCEDURE_GLOBAL_OVERLAP_REVIEW_REVISION, ProcedureRestorationTrigger,
        };
        let context = command_context(request_id, self.effective_config_hash)?;
        let mut command =
            review_procedure_negative(&view, context.clone(), negative_evidence_id, proof)
                .map_err(|_| HumanGovernanceError::Store)?;
        if command.events()[0].algorithm_revision == PROCEDURE_GLOBAL_OVERLAP_REVIEW_REVISION {
            let trigger = ProcedureRestorationTrigger::Review {
                negative: negative_evidence_id,
                at: context.occurred_at_us,
            };
            match self
                .writer
                .procedure_restoration(trigger, snapshot.frontier)
                .await
            {
                Ok(Some((payload, Some(revision)))) => {
                    let mut events = command.events().to_vec();
                    events[0].algorithm_revision = revision.into();
                    events.push(evertrace_store::JournalEventDraft::runtime(
                        context.occurred_at_us,
                        context.effective_config_hash,
                        revision,
                        payload,
                    ));
                    command = evertrace_store::JournalCommand::new(context.command_id, events)
                        .map_err(|_| HumanGovernanceError::Store)?;
                }
                Ok(None) => {}
                Err(crate::WriterActorError::StaleFrontier) if web => {
                    return Ok(HumanActionOutcome::Conflict { current_revision_ref: None });
                }
                Err(crate::WriterActorError::StaleFrontier) => {
                    let latest = self
                        .writer
                        .project()
                        .await
                        .map_err(|_| HumanGovernanceError::Store)?;
                    return Ok(HumanActionOutcome::Conflict {
                        current_revision_ref: current_negative_review_revision(
                            &latest,
                            negative_evidence_id,
                        ),
                    });
                }
                _ => return Err(HumanGovernanceError::Store),
            }
        }
        // The review is the primary event; an optional publication change shares its command.
        let [first, ..] = command.events() else {
            return Err(HumanGovernanceError::Store);
        };
        let JournalPayload::ProcedureNegativeReviewRecorded(review) = &first.payload else {
            return Err(HumanGovernanceError::Store);
        };
        let revision = review.review_event_id.to_string();
        if web {
            let mut events = command.events().to_vec();
            events[0].causation_id = Some(web_negative_cause(
                expected_frontier,
                negative_evidence_id,
                expected_review_revision_id,
                decision,
            ));
            command = JournalCommand::new(command.command_id(), events)
                .map_err(|_| HumanGovernanceError::Store)?;
        }
        let outcome = match self
            .writer
            .commit_if_frontier(command, now_us()?, snapshot.frontier)
            .await
        {
            Ok(outcome) => outcome,
            Err(crate::WriterActorError::StaleFrontier | crate::WriterActorError::IdempotencyConflict)
                if web =>
            {
                return Ok(HumanActionOutcome::Conflict { current_revision_ref: None });
            }
            Err(crate::WriterActorError::StaleFrontier) => {
                let latest = self
                    .writer
                    .project()
                    .await
                    .map_err(|_| HumanGovernanceError::Store)?;
                return Ok(HumanActionOutcome::Conflict {
                    current_revision_ref: current_negative_review_revision(
                        &latest,
                        negative_evidence_id,
                    ),
                });
            }
            Err(_) => return Err(HumanGovernanceError::Store),
        };
        let audit = outcome.event_ids.first().cloned().ok_or(HumanGovernanceError::Store)?;
        Ok(HumanActionOutcome::Applied {
            current_revision_ref: revision,
            audit_event_ref: audit,
        })
    }
}

fn page(
    snapshot: &ProjectionSnapshot,
    surface: HumanSurface,
    after: Option<&str>,
    limit: usize,
    jobs_only: bool,
) -> Result<HumanPage, HumanGovernanceError> {
    page_selected(snapshot, surface, after, limit, jobs_only, None)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HumanExplorerListSelection {
    Memories,
    Capture,
}

fn inbox_page(
    context: evertrace_store::projections::InboxCurrentContext,
) -> Result<HumanPage, HumanGovernanceError> {
    let (status, degraded_reasons) = failed_job_status(context.has_failed_job);
    let mut items = Vec::with_capacity(context.items.len());
    for row in &context.items {
        let mut item = summary_fields(row, HumanSurface::Inbox);
        if matches!(
            row.object_kind.as_deref(),
            Some("revision_proposal_revision" | "procedure_negative_review")
        ) {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(HumanGovernanceError::Store)?,
            )
            .map_err(|_| HumanGovernanceError::Store)?;
            match payload {
                JournalPayload::RevisionProposalRecorded(proposal) => {
                    item.category = HumanItemCategory::Proposal;
                    item.proposal = Some(proposal_summary(&proposal));
                }
                JournalPayload::ProcedureNegativeReviewRecorded(review) => {
                    let facts = context
                        .negative_reviews
                        .get(&review.negative_evidence_id)
                        .ok_or(HumanGovernanceError::Store)?;
                    let selection = crate::procedure::select_negative_review_facts(
                        facts,
                        review.negative_evidence_id,
                    )
                    .map_err(|_| HumanGovernanceError::Store)?;
                    if selection.review_revision_id != review.review_event_id {
                        return Err(HumanGovernanceError::Store);
                    }
                    item.negative_review = Some(negative_review_summary(
                        review.negative_evidence_id,
                        selection,
                    ));
                }
                _ => return Err(HumanGovernanceError::Store),
            }
        }
        items.push(item);
    }
    Ok(HumanPage {
        diagnostics: None,
        frontier: context.frontier,
        status,
        degraded_reasons,
        items,
        next_cursor: context.next_cursor,
    })
}

fn memories_page(
    context: evertrace_store::MemoriesCurrentContext,
) -> Result<HumanPage, HumanGovernanceError> {
    let (status, degraded_reasons) = failed_job_status(context.has_failed_job);
    let items = context
        .items
        .iter()
        .map(|row| {
            let mut result = summary_fields(row, HumanSurface::Explorer);
            if row.object_kind.as_deref() == Some("revision_proposal_revision") {
                let revision = row
                    .current_revision_id
                    .as_deref()
                    .ok_or(HumanGovernanceError::Store)?
                    .parse::<RevisionId>()
                    .map_err(|_| HumanGovernanceError::Store)?;
                if context.current_proposal_revisions.contains(&revision) {
                    let payload: JournalPayload = serde_json::from_str(
                        row.payload_json
                            .as_deref()
                            .ok_or(HumanGovernanceError::Store)?,
                    )
                    .map_err(|_| HumanGovernanceError::Store)?;
                    let JournalPayload::RevisionProposalRecorded(value) = payload else {
                        return Err(HumanGovernanceError::Store);
                    };
                    result.category = HumanItemCategory::Proposal;
                    result.proposal = Some(proposal_summary(&value));
                }
            }
            Ok(result)
        })
        .collect::<Result<Vec<_>, HumanGovernanceError>>()?;
    Ok(HumanPage {
        diagnostics: None,
        frontier: context.frontier,
        status,
        degraded_reasons,
        items,
        next_cursor: context.next_cursor,
    })
}

/// Summarize an already validated complete snapshot. This performs no read;
/// ordinary Inbox requests use the writer's bounded context instead.
pub fn summarize_inbox_snapshot(
    snapshot: &ProjectionSnapshot,
    after: Option<&str>,
    limit: u16,
) -> Result<HumanPage, HumanGovernanceError> {
    if limit == 0 || limit > MAX_PAGE || after.is_some_and(|value| !valid_ref(value)) {
        return Err(HumanGovernanceError::InvalidInput);
    }
    page_selected(
        snapshot,
        HumanSurface::Inbox,
        after,
        usize::from(limit),
        false,
        None,
    )
}

fn page_selected(
    snapshot: &ProjectionSnapshot,
    surface: HumanSurface,
    after: Option<&str>,
    limit: usize,
    jobs_only: bool,
    selection: Option<HumanExplorerListSelection>,
) -> Result<HumanPage, HumanGovernanceError> {
    let (status, degraded_reasons) = snapshot_status(snapshot)?;
    let mut rows = surface_rows(snapshot, surface)?;
    rows.retain(|row| match selection {
        None => true,
        Some(HumanExplorerListSelection::Memories) => matches!(
            row.object_kind.as_deref(),
            Some(
                "semantic_digest"
                    | "atom_revision"
                    | "procedure_revision"
                    | "core_membership"
                    | "revision_proposal_revision"
            )
        ),
        Some(HumanExplorerListSelection::Capture) => {
            row.object_kind.as_deref() == Some("source_observation")
        }
    });
    if jobs_only {
        let mut jobs = Vec::new();
        for row in rows {
            if !row.row_id.starts_with("runtime:job:") {
                continue;
            }
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(HumanGovernanceError::Store)?,
            )
            .map_err(|_| HumanGovernanceError::Store)?;
            match payload {
                JournalPayload::JobState(job)
                    if row.row_id == format!("runtime:job:{}", job.job_id) =>
                {
                    jobs.push(row)
                }
                _ => return Err(HumanGovernanceError::Store),
            }
        }
        rows = jobs;
    }
    rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
    let mut selected = rows
        .into_iter()
        .filter(|row| after.is_none_or(|cursor| row.row_id.as_str() > cursor))
        .take(limit + 1)
        .collect::<Vec<_>>();
    let next_cursor = (selected.len() > limit).then(|| selected[limit - 1].row_id.clone());
    selected.truncate(limit);
    // Only materialize the contexts consumed by this page's summaries. These
    // views otherwise decode unrelated source history even for Capture/Jobs.
    let semantic_view = selected
        .iter()
        .any(|row| row.object_kind.as_deref() == Some("revision_proposal_revision"))
        .then(|| SemanticCurrentView::from_snapshot(snapshot))
        .transpose()
        .map_err(|_| HumanGovernanceError::Store)?;
    let usage_view = selected
        .iter()
        .any(|row| row.object_kind.as_deref() == Some("procedure_negative_review"))
        .then(|| ProcedureUsageCurrentView::from_snapshot(snapshot))
        .transpose()
        .map_err(|_| HumanGovernanceError::Store)?;
    Ok(HumanPage {
        diagnostics: None,
        frontier: snapshot.frontier,
        status,
        degraded_reasons,
        items: selected
            .into_iter()
            .map(|row| {
                summary(
                    snapshot,
                    row,
                    semantic_view.as_ref(),
                    usage_view.as_ref(),
                    None,
                    surface,
                    false,
                )
            })
            .collect::<Result<Vec<_>, _>>()?,
        next_cursor,
    })
}

fn snapshot_status(
    snapshot: &ProjectionSnapshot,
) -> Result<(HumanSnapshotStatus, Vec<HumanDegradedReason>), HumanGovernanceError> {
    let degraded = RuntimeSchedulerView::from_snapshot(snapshot)
        .map_err(|_| HumanGovernanceError::Store)?
        .jobs
        .iter()
        .any(|job| job.state == JobStatus::Failed);
    Ok(failed_job_status(degraded))
}

fn failed_job_status(degraded: bool) -> (HumanSnapshotStatus, Vec<HumanDegradedReason>) {
    if degraded {
        (
            HumanSnapshotStatus::Degraded,
            vec![HumanDegradedReason::CurrentJobFailed],
        )
    } else {
        (HumanSnapshotStatus::Ready, Vec::new())
    }
}

fn surface_rows(
    snapshot: &ProjectionSnapshot,
    surface: HumanSurface,
) -> Result<Vec<&ObjectRow>, HumanGovernanceError> {
    if surface == HumanSurface::Inbox {
        let actionable = actionable_inbox_rows(snapshot)?;
        return Ok(snapshot
            .data_rows()
            .filter(|row| actionable.contains(&row.row_id))
            .collect());
    }
    Ok(snapshot
        .data_rows()
        .filter(|row| surface_matches(surface, row))
        .collect())
}

fn surface_matches(surface: HumanSurface, row: &ObjectRow) -> bool {
    if row.row_kind != ObjectRowKind::Data {
        return false;
    }
    let kind = row.object_kind.as_deref().unwrap_or_default();
    match surface {
        HumanSurface::Inbox => false,
        HumanSurface::Explorer => row.row_class != Some(ObjectRowClass::Runtime),
        HumanSurface::System => {
            row.row_class == Some(ObjectRowClass::Runtime)
                || matches!(
                    kind,
                    "session_import_current"
                        | "semantic_derivation_run"
                        | "repository"
                        | "capability_inventory"
                )
        }
    }
}

fn actionable_inbox_rows(
    snapshot: &ProjectionSnapshot,
) -> Result<BTreeSet<String>, HumanGovernanceError> {
    let proposals = SemanticCurrentView::from_snapshot(snapshot)
        .map_err(|_| HumanGovernanceError::Store)?
        .proposals;
    let mut selected = BTreeMap::<String, (u64, String, bool)>::new();
    let mut direct = BTreeSet::new();
    let mut local_negatives = Vec::new();
    let mut resumed_source_ids = BTreeSet::new();
    for row in snapshot.data_rows() {
        let Some(kind) = row.object_kind.as_deref() else {
            continue;
        };
        if !matches!(
            kind,
            "revision_proposal_revision"
                | "global_support_validation"
                | "procedure_negative_evidence"
                | "procedure_negative_review"
                | "procedure_state_event"
                | "work_episode"
                | "work_binding"
                | "competing_attempt_group"
                | "attempt"
                | "execution_lane"
                | "capture_receipt"
                | "worktree_transition"
                | "recovery_capture_request_revision"
        ) {
            continue;
        }
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(HumanGovernanceError::Store)?,
        )
        .map_err(|_| HumanGovernanceError::Store)?;
        payload
            .validate()
            .map_err(|_| HumanGovernanceError::Store)?;
        let actionable = evertrace_store::projections::inbox_payload_actionable(&payload);
        match payload {
            JournalPayload::RevisionProposalRecorded(value) => {
                let current = proposals.get(&value.proposal_id);
                if current.is_some_and(|proposal| {
                    proposal.proposal_revision_id == value.proposal_revision_id && actionable
                }) {
                    direct.insert(row.row_id.clone());
                }
            }
            JournalPayload::GlobalSupportValidationRecorded(value) => select_current(
                &mut selected,
                format!("support:{}", value.support_contract_ref),
                row.source_event_seq,
                row,
                actionable,
            )?,
            JournalPayload::ProcedureNegativeEvidenceRecorded(value) => {
                if value.local_context.is_some() {
                    local_negatives.push(value.negative_evidence_id);
                }
            }
            JournalPayload::ProcedureNegativeReviewRecorded(value) => select_current(
                &mut selected,
                format!("negative:{}", value.negative_evidence_id),
                u64::from(value.review_generation),
                row,
                actionable,
            )?,
            JournalPayload::ProcedureStateRecorded(value) => select_current(
                &mut selected,
                format!("publication:{}", value.procedure_revision_id),
                row.source_event_seq,
                row,
                actionable,
            )?,
            JournalPayload::WorkEpisodeRecorded(value) => select_current(
                &mut selected,
                format!("episode:{}", value.episode_id),
                value.revision_generation,
                row,
                boundary_candidate_actionable(value.boundary_status),
            )?,
            JournalPayload::WorkBindingRecorded(value) => select_current(
                &mut selected,
                format!("binding:{}", value.operation_id),
                value.revision_generation,
                row,
                actionable,
            )?,
            JournalPayload::CompetingAttemptGroupRecorded(value) => select_current(
                &mut selected,
                format!("competing:{}", value.competing_group_id),
                value.revision_generation,
                row,
                actionable,
            )?,
            JournalPayload::AttemptRecorded(value) => {
                if value.revision_generation == 1
                    && value.predecessor_revision_id.is_none()
                    && let Some(source_id) = value.resumes_from_attempt_id
                {
                    resumed_source_ids.insert(source_id);
                }
                select_current(
                    &mut selected,
                    format!("attempt:{}", value.attempt_id),
                    value.revision_generation,
                    row,
                    actionable,
                )?;
            }
            JournalPayload::ExecutionLaneRecorded(value) => select_current(
                &mut selected,
                format!("lane:{}", value.execution_lane_id),
                u64::from(value.lane_revision),
                row,
                actionable,
            )?,
            JournalPayload::CaptureReceiptRecorded(value) if kind == "capture_receipt" => {
                select_current(
                    &mut selected,
                    format!("receipt:{}", value.execution_lane_id),
                    row.source_event_seq,
                    row,
                    actionable,
                )?;
            }
            JournalPayload::WorktreeTransitionRecorded(value) => select_current(
                &mut selected,
                format!("worktree-transition:{}", value.worktree_transition_id),
                u64::from(value.transition_revision),
                row,
                actionable,
            )?,
            JournalPayload::RecoveryCaptureRequestRecorded(value) => select_current(
                &mut selected,
                format!("recovery:{}", value.recovery_capture_request_id),
                row.source_event_seq,
                row,
                actionable,
            )?,
            _ => return Err(HumanGovernanceError::Store),
        }
    }
    for id in local_negatives {
        selected.remove(&format!("negative:{id}"));
    }
    for source_id in resumed_source_ids {
        if let Some((_, _, actionable)) = selected.get_mut(&format!("attempt:{source_id}")) {
            *actionable = false;
        }
    }
    direct.extend(
        selected
            .into_values()
            .filter_map(|(_, row_id, actionable)| actionable.then_some(row_id)),
    );
    Ok(direct)
}

fn select_current(
    selected: &mut BTreeMap<String, (u64, String, bool)>,
    key: String,
    rank: u64,
    row: &ObjectRow,
    actionable: bool,
) -> Result<(), HumanGovernanceError> {
    if !evertrace_store::projections::inbox_current_replaces(
        selected
            .get(&key)
            .map(|(rank, row, _)| (*rank, row.as_str())),
        rank,
        &row.row_id,
    )
    .map_err(|_| HumanGovernanceError::Store)?
    {
        return Ok(());
    }
    selected.insert(key, (rank, row.row_id.clone(), actionable));
    Ok(())
}

fn boundary_candidate_actionable(status: BoundaryStatus) -> bool {
    evertrace_store::projections::inbox_boundary_actionable(status)
}

fn support_validation(
    row: &ObjectRow,
) -> Result<Option<GlobalSupportValidationEvent>, HumanGovernanceError> {
    if row.object_kind.as_deref() != Some("global_support_validation") {
        return Ok(None);
    }
    let payload: JournalPayload = serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(HumanGovernanceError::Store)?,
    )
    .map_err(|_| HumanGovernanceError::Store)?;
    payload
        .validate()
        .map_err(|_| HumanGovernanceError::Store)?;
    let JournalPayload::GlobalSupportValidationRecorded(value) = payload else {
        return Err(HumanGovernanceError::Store);
    };
    if !support_object_row_matches(
        row,
        "global_support_validation",
        &value.support_contract_ref.to_string(),
        &value.validation_revision_id.to_string(),
        support_state_name(value.state),
    ) {
        return Err(HumanGovernanceError::Store);
    }
    Ok(Some(*value))
}

fn current_support_revision(
    snapshot: &ProjectionSnapshot,
    source: &ObjectRow,
) -> Result<Option<RevisionId>, HumanGovernanceError> {
    let Some(source) = support_validation(source)? else {
        return Ok(None);
    };
    let mut current = None::<(u64, String, RevisionId)>;
    for row in snapshot.data_rows() {
        let Some(candidate) = support_validation(row)? else {
            continue;
        };
        if candidate.support_contract_ref != source.support_contract_ref {
            continue;
        }
        match &current {
            Some((seq, current_row, _)) if *seq == row.source_event_seq => {
                if current_row != &row.row_id {
                    return Err(HumanGovernanceError::Store);
                }
            }
            Some((seq, _, _)) if *seq > row.source_event_seq => {}
            _ => {
                current = Some((
                    row.source_event_seq,
                    row.row_id.clone(),
                    candidate.validation_revision_id,
                ));
            }
        }
    }
    Ok(current.map(|(_, _, revision)| revision))
}

fn web_negative_cause(
    frontier: u64,
    negative: ProcedureNegativeEvidenceId,
    review: RevisionId,
    decision: HumanNegativeDecision,
) -> String {
    let action = match decision {
        HumanNegativeDecision::ResolveAsIneffective => "web-negative-ineffective",
        HumanNegativeDecision::DismissAttribution => "web-negative-dismiss-attribution",
        HumanNegativeDecision::ConfirmHarm => "web-negative-confirm-harm",
        HumanNegativeDecision::RequestRevision => "web-negative-revision",
    };
    format!("{action}:{frontier}:{negative}:{review}")
}

fn web_mark_new_attempt_cause(frontier: u64, revision: RevisionId) -> String {
    format!("web-mark-new-attempt:{frontier}:{revision}")
}

fn web_competing_cause(frontier: u64, revision: RevisionId, attempt: AttemptId) -> String {
    format!("web-competing-selection:{frontier}:{revision}:{attempt}")
}

fn web_procedure_suspend_cause(frontier: u64) -> String {
    format!("{WEB_PROCEDURE_SUSPEND_REVISION}:{frontier}")
}

fn support_replacement_cause(frontier: u64) -> String {
    format!("web-support-replace:{frontier}")
}

fn support_replacement_matches(
    proposal: &RevisionProposal,
    validation: RevisionId,
    refs: &[RevisionId],
) -> bool {
    proposal
        .atom_support_replacement()
        .is_some_and(|(revision, draft)| {
            revision == validation && draft.supports_revision_refs == refs
        })
        || proposal
            .procedure_support_replacement()
            .is_some_and(|(revision, draft)| {
                revision == validation && draft.support_revision_refs == refs
            })
}

fn support_deprecation_cause(frontier: u64) -> String {
    format!("web-support-deprecate:{frontier}")
}

fn support_deprecation_matches(
    proposal: &RevisionProposal,
    validation: &str,
    reason: Option<&str>,
) -> bool {
    proposal.operation == ProposalOperation::Deprecate
        && matches!(&proposal.payload, ProposalPayload::Atom(payload)
            if matches!(payload.as_ref(), AtomProposalPayload::Deprecate { reason: value } if reason.is_none_or(|reason| value == reason)))
        && proposal.evidence_refs == [validation]
        && proposal.source_cohort_refs == proposal.evidence_refs
        && proposal.eligibility == ProposalEligibility::ManualRequired
        && proposal.created_by == ProposalCreatedBy::User
}

fn current_support_source(
    snapshot: &ProjectionSnapshot,
    source: &ObjectRow,
) -> Result<
    Option<(GlobalSupportValidationEvent, GlobalSuccessorSupportContract)>,
    HumanGovernanceError,
> {
    let Some(validation) = support_validation(source)? else {
        return Ok(None);
    };
    if current_support_revision(snapshot, source)? != Some(validation.validation_revision_id) {
        return Ok(None);
    }
    let mut contracts = snapshot.data_rows().filter_map(|row| {
        (row.object_kind.as_deref() == Some("global_support_contract"))
            .then_some(row)
            .filter(|row| {
                row.current_revision_id.as_deref()
                    == Some(validation.support_contract_ref.to_string().as_str())
            })
    });
    let row = contracts.next().ok_or(HumanGovernanceError::Store)?;
    if contracts.next().is_some() {
        return Err(HumanGovernanceError::Store);
    }
    let payload: JournalPayload = serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(HumanGovernanceError::Store)?,
    )
    .map_err(|_| HumanGovernanceError::Store)?;
    payload
        .validate()
        .map_err(|_| HumanGovernanceError::Store)?;
    let JournalPayload::GlobalSupportContractRecorded(contract) = payload else {
        return Err(HumanGovernanceError::Store);
    };
    if !support_object_row_matches(
        row,
        "global_support_contract",
        &contract.support_contract_revision_id.to_string(),
        &contract.support_contract_revision_id.to_string(),
        "immutable",
    ) || contract.support_contract_revision_id != validation.support_contract_ref
        || contract.successor_revision_or_membership_ref != validation.successor_ref
    {
        return Err(HumanGovernanceError::Store);
    }
    Ok(Some((validation, *contract)))
}

fn support_object_row_matches(
    row: &ObjectRow,
    kind: &str,
    object_id: &str,
    revision_id: &str,
    lifecycle: &str,
) -> bool {
    row.row_kind == ObjectRowKind::Data
        && row.row_class == Some(ObjectRowClass::Object)
        && row.object_family == Some(ObjectFamily::Atom)
        && row.object_kind.as_deref() == Some(kind)
        && row.row_id == format!("object:atom:{kind}:{revision_id}")
        && row.object_id.as_deref() == Some(object_id)
        && row.current_revision_id.as_deref() == Some(revision_id)
        && row.lifecycle.as_deref() == Some(lifecycle)
        && row.epistemic.is_none()
        && row.authority.is_none()
        && row.publication_state.is_none()
        && row.support_state.is_none()
        && row.project_id.is_none()
        && row.repository_id.is_none()
        && row.worktree_id.is_none()
        && row.task_id.is_none()
        && row.workstream_id.is_none()
        && row.session_id.is_none()
        && row.source_event_seq > 0
}

fn support_state_name(state: GlobalSupportState) -> &'static str {
    match state {
        GlobalSupportState::Valid => "valid",
        GlobalSupportState::RevalidationPending => "revalidation_pending",
        GlobalSupportState::Insufficient => "insufficient",
        GlobalSupportState::Invalidated => "invalidated",
    }
}

fn related_rows<'a>(
    snapshot: &'a ProjectionSnapshot,
    refs: BTreeSet<String>,
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<&'a ObjectRow>, Option<String>), HumanGovernanceError> {
    let mut index = BTreeMap::<String, Option<&ObjectRow>>::new();
    for row in snapshot
        .data_rows()
        .filter(|row| surface_matches(HumanSurface::Explorer, row))
    {
        let keys = [
            Some(row.row_id.as_str()),
            row.object_id.as_deref(),
            row.current_revision_id.as_deref(),
        ];
        for key in keys.into_iter().flatten().collect::<BTreeSet<_>>() {
            index
                .entry(key.to_owned())
                .and_modify(|current| {
                    if current.is_some_and(|existing| existing.row_id != row.row_id) {
                        *current = None;
                    }
                })
                .or_insert(Some(row));
        }
    }
    let mut resolved = BTreeMap::<String, &ObjectRow>::new();
    for reference in refs {
        if let Some(Some(row)) = index.get(&reference) {
            resolved.insert(row.row_id.clone(), row);
        }
    }
    related_page(resolved, after, limit)
}

fn related_page<'a>(
    resolved: BTreeMap<String, &'a ObjectRow>,
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<&'a ObjectRow>, Option<String>), HumanGovernanceError> {
    if after.is_some_and(|key| !resolved.contains_key(key)) {
        return Err(HumanGovernanceError::InvalidInput);
    }
    let mut selected = resolved
        .into_values()
        .filter(|row| after.is_none_or(|cursor| row.row_id.as_str() > cursor))
        .take(limit + 1)
        .collect::<Vec<_>>();
    let next_cursor =
        (selected.len() > limit).then(|| selected[limit.saturating_sub(1)].row_id.clone());
    selected.truncate(limit);
    Ok((selected, next_cursor))
}

fn support_dependency_refs(
    validation: &GlobalSupportValidationEvent,
    contract: &GlobalSuccessorSupportContract,
) -> BTreeSet<String> {
    contract
        .support_revision_refs
        .iter()
        .chain(&contract.authorization_revision_refs)
        .chain(&validation.surviving_support_refs)
        .chain(&validation.invalid_or_missing_refs)
        .map(ToString::to_string)
        .chain(validation.trigger_refs.iter().cloned())
        .collect()
}

fn proposal_review(
    snapshot: &ProjectionSnapshot,
    view: &SemanticCurrentView,
    admission: &ObjectDeletionCandidateAdmissionView,
    proposal: &RevisionProposal,
) -> Result<HumanProposalReview, HumanGovernanceError> {
    let (plain, merge) = proposal_acceptance_eligibility(view, proposal);
    let (clear, reauthorization) = if proposal.status.is_open() {
        let base = proposal
            .base_revision_id
            .and_then(|id| view.atom_revisions.get(&id));
        let admission = admission
            .classify_proposal(proposal, base)
            .map_err(|_| HumanGovernanceError::Store)?;
        (
            matches!(
                admission,
                evertrace_store::ObjectDeletionCandidateAdmission::Clear
            ),
            admission
                .representative_historical_deletion()
                .and_then(ObjectReauthorizationRef::from_deletion),
        )
    } else {
        (false, None)
    };
    Ok(HumanProposalReview {
        proposal: Box::new(proposal.clone()),
        plain_accept_eligible: plain
            && clear
            && !core_membership_already_active(snapshot, proposal)?,
        merge_and_accept_eligible: merge && clear,
        reauthorization,
        capability_coverage: None,
    })
}

fn summary(
    snapshot: &ProjectionSnapshot,
    row: &ObjectRow,
    semantic_view: Option<&SemanticCurrentView>,
    usage_view: Option<&ProcedureUsageCurrentView>,
    runtime_snapshot: Option<&RuntimeSnapshot>,
    surface: HumanSurface,
    include_detail: bool,
) -> Result<HumanSummary, HumanGovernanceError> {
    let deletion_admission = include_detail
        .then(|| ObjectDeletionCandidateAdmissionView::from_snapshot(snapshot))
        .transpose()
        .map_err(|_| HumanGovernanceError::Store)?;
    if row.object_kind.as_deref() == Some("revision_proposal_revision") && semantic_view.is_none() {
        return Err(HumanGovernanceError::Store);
    }
    let proposal = (row.object_kind.as_deref() == Some("revision_proposal_revision"))
        .then_some(())
        .and_then(|()| row.object_id.as_deref()?.parse().ok())
        .and_then(|id| semantic_view?.proposals.get(&id))
        .filter(|value| {
            row.object_id
                .as_deref()
                .is_some_and(|id| id == value.proposal_id.to_string())
                && row
                    .current_revision_id
                    .as_deref()
                    .is_some_and(|id| id == value.proposal_revision_id.to_string())
        })
        .map(proposal_summary);
    let proposal_review = if include_detail {
        proposal
            .as_ref()
            .and_then(|summary| semantic_view?.proposals.get(&summary.proposal_id))
            .map(|value| {
                proposal_review(
                    snapshot,
                    semantic_view.ok_or(HumanGovernanceError::Store)?,
                    deletion_admission.as_ref().ok_or(HumanGovernanceError::Store)?,
                    value,
                )
            })
            .transpose()?
    } else {
        None
    };
    let support_detail = if include_detail {
        current_support_source(snapshot, row)?
            .map(|(validation, contract)| {
                let replacement =
                    select_support_replacement(snapshot, validation.validation_revision_id)
                        .map_err(|_| HumanGovernanceError::Store)?;
                let deprecate_available = matches!(
                    replacement.deprecate_lookup(),
                    SupportDeprecateLookup::Available(_)
                );
                let initial_replacement_payload = match replacement {
                    SupportReplacementLookup::Available(selection) => {
                        Some(Box::new(selection.initial_payload))
                    }
                    SupportReplacementLookup::Conflict { .. }
                    | SupportReplacementLookup::Unavailable { .. } => None,
                };
                Ok(HumanSupportDetail {
                    support_contract_revision_id: contract.support_contract_revision_id,
                    successor_ref: validation.successor_ref,
                    validation_revision_id: validation.validation_revision_id,
                    state: validation.state,
                    dependency_generation: validation.dependency_generation,
                    provenance_degraded: validation.provenance_degraded,
                    threshold: contract.support_threshold_snapshot,
                    support_revision_refs: contract.support_revision_refs,
                    authorization_revision_refs: contract.authorization_revision_refs,
                    surviving_support_refs: validation.surviving_support_refs,
                    invalid_or_missing_refs: validation.invalid_or_missing_refs,
                    trigger_refs: validation.trigger_refs,
                    initial_replacement_payload,
                    deprecate_available,
                })
            })
            .transpose()?
    } else {
        None
    };
    let forget_preview = if include_detail && surface == HumanSurface::Explorer {
        forget_target(row)?
            .map(|target| {
                let lookup = select_object_forget(snapshot, target)
                    .map_err(|_| HumanGovernanceError::Store)?;
                let ObjectForgetLookup::Available(preview) = lookup else {
                    return Ok(None);
                };
                if row.current_revision_id.as_deref()
                    != Some(preview.current_revision_id.to_string().as_str())
                {
                    return Ok(None);
                }
                Ok(Some(Box::new(HumanForgetPreview {
                    target: preview.target,
                    current_revision_id: preview.current_revision_id,
                    exact_revision_ids: preview.exact_revision_ids,
                    deletion_generation: preview.deletion_generation,
                    shared_source_count: preview.shared_source_count,
                    suppressed_source_count: preview.suppressed_source_count,
                    suppression_ref_count: preview.suppression_ref_count,
                    downstream_support_revalidation_count: u32::try_from(
                        preview.downstream_support_impacts.len(),
                    )
                    .map_err(|_| HumanGovernanceError::Store)?,
                    dependent_procedure_review_hold_count: u32::try_from(
                        preview.dependent_procedure_impacts.len(),
                    )
                    .map_err(|_| HumanGovernanceError::Store)?,
                })))
            })
            .transpose()?
            .flatten()
    } else {
        None
    };
    let repository_purge_preview = if include_detail
        && surface == HumanSurface::Explorer
        && row.object_kind.as_deref() == Some("repository")
    {
        let repository_id = row
            .object_id
            .as_deref()
            .ok_or(HumanGovernanceError::Store)?
            .parse::<RepositoryId>()
            .map_err(|_| HumanGovernanceError::Store)?;
        let repository_revision = row
            .current_revision_id
            .as_deref()
            .ok_or(HumanGovernanceError::Store)?
            .strip_prefix(&format!("{repository_id}@"))
            .ok_or(HumanGovernanceError::Store)?
            .parse::<u32>()
            .map_err(|_| HumanGovernanceError::Store)?;
        match select_repository_purge(snapshot, repository_id, repository_revision)
            .map_err(|_| HumanGovernanceError::Store)?
        {
            RepositoryPurgeLookup::Available(preview) => {
                let estimated_reclaimable_bytes = runtime_snapshot.and_then(|runtime| {
                    let cas = CasStore::open(runtime.cas_dir.clone()).ok()?;
                    preview
                        .exclusive_cas_refs
                        .iter()
                        .try_fold(0_u64, |total, reference| {
                            let digest = CasDigest::from_str(reference).ok()?;
                            total.checked_add(cas.encoded_blob_length(&digest).ok()?)
                        })
                });
                Some(Box::new(HumanRepositoryPurgePreview {
                    repository_id,
                    repository_revision,
                    deletion_generation: preview.deletion_generation,
                    planned_exclusive_cas_count: preview
                        .physical_item_count()
                        .map_err(|_| HumanGovernanceError::Store)?,
                    shared_cas_retained_count: preview.shared_cas_count,
                    repository_derived_global_dependency_count: preview
                        .repository_derived_global_dependency_count,
                    affected_session_count: preview.affected_session_count,
                    affected_evidence_receipt_capture_count: preview
                        .affected_evidence_receipt_capture_count,
                    affected_work_count: preview.affected_work_count,
                    affected_atom_count: preview.affected_atom_count,
                    affected_procedure_count: preview.affected_procedure_count,
                    affected_experiment_run_count: preview.affected_experiment_run_count,
                    affected_result_evidence_count: preview.affected_result_evidence_count,
                    affected_artifact_count: preview.affected_artifact_count,
                    affected_recovery_count: preview.affected_recovery_count,
                    affected_recall_derived_count: preview.affected_recall_derived_count,
                    relationship_only_count: preview.relationship_only_count,
                    estimated_reclaimable_bytes,
                    blockers: preview.blockers,
                    downstream_support_revalidation_count: u32::try_from(
                        preview.downstream_support_impacts.len(),
                    )
                    .map_err(|_| HumanGovernanceError::Store)?,
                    dependent_procedure_review_hold_count: u32::try_from(
                        preview.dependent_procedure_impacts.len(),
                    )
                    .map_err(|_| HumanGovernanceError::Store)?,
                }))
            }
            RepositoryPurgeLookup::NoDelta(_) | RepositoryPurgeLookup::Unavailable => None,
        }
    } else {
        None
    };
    let negative_review = if row.object_kind.as_deref() == Some("procedure_negative_review") {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(HumanGovernanceError::Store)?,
        )
        .map_err(|_| HumanGovernanceError::Store)?;
        let JournalPayload::ProcedureNegativeReviewRecorded(review) = payload else {
            return Err(HumanGovernanceError::Store);
        };
        let selection = usage_view
            .ok_or(HumanGovernanceError::Store)?
            .select_negative_review(review.negative_evidence_id)
            .map_err(|_| HumanGovernanceError::Store)?;
        if selection.review_revision_id != review.review_event_id {
            return Err(HumanGovernanceError::Store);
        }
        Some(negative_review_summary(
            review.negative_evidence_id,
            selection,
        ))
    } else {
        None
    };
    let system_detail = if include_detail || row.row_id.starts_with("runtime:job:") {
        system_current_detail(row)?
    } else {
        None
    };
    Ok(HumanSummary {
        reading_preview: None,
        semantic_detail: None,
        proposal_base: None,
        // Typed proposal summaries and metadata-only revisions have distinct
        // wire categories; eligibility remains a separate domain decision.
        category: if proposal.is_some() {
            HumanItemCategory::Proposal
        } else {
            human_item_category(surface, row)
        },
        proposal,
        proposal_review,
        support_detail,
        competing_detail: None,
        forget_preview,
        repository_purge_preview,
        negative_review,
        system_detail,
        ..summary_fields(row, surface)
    })
}

fn negative_review_summary(
    negative_evidence_id: ProcedureNegativeEvidenceId,
    selection: crate::procedure::ProcedureNegativeReviewSelection,
) -> HumanNegativeReviewSummary {
    HumanNegativeReviewSummary {
        negative_evidence_id,
        current_review_revision_id: selection.review_revision_id,
        status: selection.review_status,
        available_decisions: selection
            .available_decisions
            .into_iter()
            .map(human_negative_decision)
            .collect(),
    }
}

fn human_negative_decision(decision: ProcedureNegativeReviewDecision) -> HumanNegativeDecision {
    match decision {
        ProcedureNegativeReviewDecision::ResolveAsIneffective => {
            HumanNegativeDecision::ResolveAsIneffective
        }
        ProcedureNegativeReviewDecision::DismissAttribution => {
            HumanNegativeDecision::DismissAttribution
        }
        ProcedureNegativeReviewDecision::ConfirmHarm => HumanNegativeDecision::ConfirmHarm,
        ProcedureNegativeReviewDecision::RequestRevision => HumanNegativeDecision::RequestRevision,
    }
}

fn proposal_summary(value: &RevisionProposal) -> HumanProposalSummary {
    HumanProposalSummary {
        proposal_id: value.proposal_id,
        current_revision_id: value.proposal_revision_id,
        fingerprint: hex(&value.fingerprint),
        target_kind: value.target_kind,
        target_id: value.target_id,
        operation: value.operation,
        base_revision_id: value.base_revision_id,
        source_cohort_refs: value.source_cohort_refs.clone(),
        eligibility: value.eligibility,
        status: value.status,
    }
}

pub(super) fn summary_fields(row: &ObjectRow, surface: HumanSurface) -> HumanSummary {
    HumanSummary {
        reading_preview: None,
        semantic_detail: None,
        proposal_base: None,
        proposal: None,
        proposal_review: None,
        support_detail: None,
        competing_detail: None,
        forget_preview: None,
        repository_purge_preview: None,
        negative_review: None,
        system_detail: None,
        stable_key: row.row_id.clone(),
        row_class: human_row_class(row),
        family: human_object_family(row),
        category: human_item_category(surface, row),
        object_kind: row
            .object_kind
            .clone()
            .unwrap_or_else(|| "runtime_event".into()),
        object_ref: row.object_id.clone(),
        revision_ref: row.current_revision_id.clone(),
        lifecycle: row.lifecycle.clone(),
        epistemic: row.epistemic.clone(),
        authority: row.authority.clone(),
        publication_state: row.publication_state.clone(),
        support_state: row.support_state.clone(),
        scope_ref: row
            .task_id
            .clone()
            .or_else(|| row.worktree_id.clone())
            .or_else(|| row.repository_id.clone())
            .or_else(|| row.project_id.clone())
            .or_else(|| row.session_id.clone()),
        native_event_time_us: None,
        source_event_seq: row.source_event_seq,
    }
}

fn forget_target(row: &ObjectRow) -> Result<Option<ObjectDeletionTarget>, HumanGovernanceError> {
    if row.row_class != Some(ObjectRowClass::Object) {
        return Ok(None);
    }
    let Some(object_ref) = row.object_id.as_deref() else {
        return Ok(None);
    };
    match row.object_kind.as_deref() {
        Some("atom_revision") => object_ref
            .parse::<AtomId>()
            .map(|atom_id| Some(ObjectDeletionTarget::Atom { atom_id }))
            .map_err(|_| HumanGovernanceError::Store),
        Some("procedure_revision") => object_ref
            .parse::<ProcedureId>()
            .map(|procedure_id| Some(ObjectDeletionTarget::Procedure { procedure_id }))
            .map_err(|_| HumanGovernanceError::Store),
        Some("core_membership") => object_ref
            .parse::<CoreMembershipId>()
            .map(|core_membership_id| {
                Some(ObjectDeletionTarget::CoreMembership { core_membership_id })
            })
            .map_err(|_| HumanGovernanceError::Store),
        _ => Ok(None),
    }
}

fn system_current_detail(
    row: &ObjectRow,
) -> Result<Option<HumanSystemDetail>, HumanGovernanceError> {
    if let Some(source) = evertrace_store::session_import::restore_current(row)
        .map_err(|_| HumanGovernanceError::Store)?
    {
        return Ok(Some(HumanSystemDetail::SessionImport {
            session_id: source.session_id.clone(),
            source_instance_id: source.source_instance(),
            body_state: format!("{:?}", source.body_state),
            access: source
                .access_decision
                .map_or_else(|| "None".to_owned(), |value| format!("{value:?}")),
            workspace: format!("{:?}", source.metadata.workspace_resolution_kind),
            repository_read_restrictions: source.metadata.repository_read_restrictions,
        }));
    }
    let kind = match row.object_kind.as_deref() {
        Some(kind) => kind,
        None if row.row_class == Some(ObjectRowClass::Runtime) => "runtime_event",
        None => return Ok(None),
    };
    if !matches!(
        kind,
        "runtime_event" | "repository" | "capability_inventory"
    ) {
        return Ok(None);
    }
    let payload: JournalPayload = serde_json::from_str(
        row.payload_json
            .as_deref()
            .ok_or(HumanGovernanceError::Store)?,
    )
    .map_err(|_| HumanGovernanceError::Store)?;
    match (kind, payload) {
        ("repository", JournalPayload::RepositoryInstanceRecorded(value)) => {
            Ok(Some(HumanSystemDetail::Repository {
                repository_id: value.repository_id,
                repository_revision: value.repository_revision,
                user_disabled: value.user_disabled,
                trust_revoked: value
                    .capability_state
                    .as_ref()
                    .is_some_and(|state| state.trust_revoked),
                revalidated_inventory_ref: value
                    .capability_state
                    .as_ref()
                    .and_then(|state| state.revalidated_inventory_ref),
                worktree_id: None,
            }))
        }
        ("capability_inventory", JournalPayload::CapabilityInventoryRecorded(value)) => {
            Ok(Some(HumanSystemDetail::CapabilityInventory {
                job_id: value.job_id,
                repository_id: value.context.repository_id,
                repository_revision: value.repository_revision,
                worktree_id: value.context.worktree_id,
                cwd: value.context.cwd,
                state: "recorded".into(),
                source_count: None,
                signature_count: None,
                unobserved_source_count: None,
                unknown_contract_count: None,
                asset_names: Vec::new(),
            }))
        }
        ("runtime_event", JournalPayload::JobState(value)) => {
            if row.row_id != format!("runtime:job:{}", value.job_id)
                || row.object_id.is_some()
                || row.current_revision_id.is_some()
            {
                return Err(HumanGovernanceError::Store);
            }
            Ok(Some(HumanSystemDetail::Job {
                detail: Box::new(HumanJobDetail {
                    native_history_cleanup_availability: (value.algorithm_revision == evertrace_store::purge::OBJECT_DELETION_ALGORITHM_REVISION
                        || value.kind == evertrace_store::REPOSITORY_SCOPE_PURGE_JOB_KIND)
                    .then_some(
                        HumanNativeHistoryCleanupAvailability::ExternalReaderExclusionUnverified,
                    ),
                    job_id: value.job_id,
                    target_revision: value.target_revision,
                    target_watermark: value.target_watermark,
                    target_generation: value.target_generation,
                    job_kind: value.kind,
                    algorithm_revision: value.algorithm_revision,
                    model_id: value.model_id,
                    priority: value.priority,
                    state: map_job_state(value.state),
                    attempt: value.attempt,
                    backoff_until_us: value.backoff_until_us,
                    lease_until_us: value.lease_until_us,
                    config_hash: value.config_hash,
                    budget: HumanJobBudget {
                        max_items: value.budget.max_items,
                        max_bytes: value.budget.max_bytes,
                        max_input_tokens: value.budget.max_input_tokens,
                        max_output_tokens: value.budget.max_output_tokens,
                        max_calls: value.budget.max_calls,
                        max_wall_time_ms: value.budget.max_wall_time_ms,
                    },
                    terminal_reason: value
                        .terminal
                        .as_deref()
                        .map(|terminal| map_job_terminal_reason(terminal.reason)),
                    terminal_result_ref: value.terminal.and_then(|terminal| terminal.result_ref),
                    backup_summary: None,
                    gc_report: None,
                }),
            }))
        }
        ("runtime_event", JournalPayload::ConfigAudit(value)) => {
            if !matches!(
                row.row_id.as_str(),
                "runtime:config:current" | "runtime:config:attempt"
            ) || row.object_id.is_some()
                || row.current_revision_id.is_some()
            {
                return Err(HumanGovernanceError::Store);
            }
            Ok(Some(HumanSystemDetail::Config {
                config_version: value.config_version,
                effective_config_hash: value.effective_config_hash,
                reload: value.reload,
            }))
        }
        ("runtime_event", _) => Ok(None),
        _ => Err(HumanGovernanceError::Store),
    }
}

fn map_job_state(value: JobStatus) -> HumanJobState {
    match value {
        JobStatus::Queued => HumanJobState::Queued,
        JobStatus::Leased => HumanJobState::Leased,
        JobStatus::Succeeded => HumanJobState::Succeeded,
        JobStatus::Failed => HumanJobState::Failed,
    }
}

fn human_backup_summary(
    summary: StoreBackupSummary,
    validation_result: HumanBackupValidationResult,
) -> HumanBackupSummary {
    let table = |state: evertrace_store::BackupTableState| HumanBackupTableState {
        version: state.version,
        frontier: state.checkpoint,
    };
    HumanBackupSummary {
        frontier: summary.frontier,
        journal: table(summary.table_states.journal),
        objects: table(summary.table_states.objects),
        relations: summary.table_states.relations.map(table),
        search: summary.table_states.search.map(table),
        committed_source_watermark_count: summary.committed_source_watermark_count,
        spool_source_watermark_count: summary.spool_source_watermark_count,
        live_cas_count: summary.live_cas_count,
        spool_cas_count: summary.spool_cas_count,
        spool_file_count: summary.spool_file_count,
        spool_generation_count: summary.spool_generation_count,
        normal_spool_frame_count: summary.normal_spool_frame_count,
        isolated_spool_frame_count: summary.isolated_spool_frame_count,
        emergency_gap_count: summary.emergency_gap_count,
        quarantine_count: summary.quarantine_count,
        runtime_outbox_watermark: summary.runtime_outbox_watermark,
        index_generation: summary.index_generation,
        compiler_watermark: summary.compiler_watermark,
        effective_config_hash: summary.effective_config_hash,
        runtime_generation: summary.runtime_generation,
        hook_current_generation: summary.hook_current_generation,
        hook_retained_generations: summary.hook_retained_generations,
        hook_pin_count: summary.hook_pin_count,
        session_pinned_hook_artifact_count: summary.session_pinned_hook_artifact_count,
        object_deletion_generation: summary.object_deletion_generation,
        repository_purge_generation: summary.repository_purge_generation,
        file_count: summary.file_count,
        total_bytes: summary.total_bytes,
        required_space_bytes: summary.required_space_bytes,
        available_space_bytes_at_preflight: summary.available_space_bytes_at_preflight,
        validation_result,
    }
}

fn map_job_terminal_reason(value: JobTerminalReason) -> HumanJobTerminalReason {
    match value {
        JobTerminalReason::Completed => HumanJobTerminalReason::Completed,
        JobTerminalReason::StaleGeneration => HumanJobTerminalReason::StaleGeneration,
        JobTerminalReason::BudgetExhausted => HumanJobTerminalReason::BudgetExhausted,
        JobTerminalReason::SourceUnavailable => HumanJobTerminalReason::SourceUnavailable,
        JobTerminalReason::Unsupported => HumanJobTerminalReason::Unsupported,
        JobTerminalReason::SourceReplaced => HumanJobTerminalReason::SourceReplaced,
        JobTerminalReason::Revoked => HumanJobTerminalReason::Revoked,
        JobTerminalReason::IntegrityFailure => HumanJobTerminalReason::IntegrityFailure,
    }
}

fn human_row_class(row: &ObjectRow) -> HumanRowClass {
    match row.row_class.expect("data rows have a class") {
        ObjectRowClass::Object => HumanRowClass::Object,
        ObjectRowClass::Runtime => HumanRowClass::Runtime,
        ObjectRowClass::Projection => HumanRowClass::Projection,
    }
}

fn human_object_family(row: &ObjectRow) -> HumanObjectFamily {
    match row.object_family {
        Some(ObjectFamily::Evidence) => HumanObjectFamily::Evidence,
        Some(ObjectFamily::Work) => HumanObjectFamily::Work,
        Some(ObjectFamily::Atom) => HumanObjectFamily::Atom,
        Some(ObjectFamily::Procedure) => HumanObjectFamily::Procedure,
        Some(ObjectFamily::RevisionProposal) => HumanObjectFamily::RevisionProposal,
        None if row.row_class == Some(ObjectRowClass::Runtime) => HumanObjectFamily::Runtime,
        None => HumanObjectFamily::Projection,
    }
}

fn human_item_category(surface: HumanSurface, row: &ObjectRow) -> HumanItemCategory {
    let kind = row.object_kind.as_deref().unwrap_or_default();
    match surface {
        HumanSurface::Inbox => match kind {
            "revision_proposal_revision" => HumanItemCategory::ProposalRevision,
            "global_support_contract" | "global_support_validation" => HumanItemCategory::Support,
            "procedure_negative_evidence" | "procedure_negative_review" => {
                HumanItemCategory::NegativeReview
            }
            "work_episode" => HumanItemCategory::SegmentationCorrection,
            "recovery_capture_request_revision" => HumanItemCategory::RecoveryCorrection,
            "work_binding" => HumanItemCategory::Assignment,
            "competing_attempt_group" => HumanItemCategory::CompetingResolution,
            "attempt" => HumanItemCategory::AttemptResume,
            "execution_lane" => HumanItemCategory::LaneLifecycle,
            "capture_receipt" => HumanItemCategory::CaptureIntegrity,
            "worktree_transition" => HumanItemCategory::WorktreeLineage,
            _ => HumanItemCategory::ReviewHold,
        },
        HumanSurface::Explorer => match kind {
            "repository"
            | "worktree"
            | "worktree_snapshot"
            | "worktree_transition"
            | "integration_event" => HumanItemCategory::Repository,
            "experiment_run" | "result_evidence" | "work_artifact" => HumanItemCategory::Research,
            "recovery_capture_request_revision"
            | "recovery_bundle"
            | "recovery_application_revision" => HumanItemCategory::RecoveryEvidence,
            _ => human_family_category(row),
        },
        HumanSurface::System => match kind {
            "session_import_current" => HumanItemCategory::SessionImport,
            "semantic_derivation_run" => HumanItemCategory::SemanticDerivation,
            _ => human_family_category(row),
        },
    }
}

fn human_family_category(row: &ObjectRow) -> HumanItemCategory {
    match human_object_family(row) {
        HumanObjectFamily::Evidence => HumanItemCategory::Evidence,
        HumanObjectFamily::Work => HumanItemCategory::Work,
        HumanObjectFamily::Atom => HumanItemCategory::Semantic,
        HumanObjectFamily::Procedure => HumanItemCategory::Procedure,
        HumanObjectFamily::RevisionProposal => HumanItemCategory::ProposalRevision,
        HumanObjectFamily::Runtime => HumanItemCategory::Runtime,
        HumanObjectFamily::Projection => HumanItemCategory::Projection,
    }
}

fn current_negative_review_revision(
    snapshot: &ProjectionSnapshot,
    negative_evidence_id: ProcedureNegativeEvidenceId,
) -> Option<String> {
    snapshot
        .data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("procedure_negative_review"))
        .filter_map(|row| serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok())
        .filter_map(|payload| match payload {
            JournalPayload::ProcedureNegativeReviewRecorded(value)
                if value.negative_evidence_id == negative_evidence_id =>
            {
                Some(*value)
            }
            _ => None,
        })
        .max_by_key(|value: &ProcedureNegativeReviewEvent| value.review_generation)
        .map(|value| value.review_event_id.to_string())
}

fn work_command_context(
    request_id: RequestId,
    effective_config_hash: [u8; 32],
) -> Result<WorkCommandContext, HumanGovernanceError> {
    Ok(WorkCommandContext {
        command_id: CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| HumanGovernanceError::InvalidInput)?,
        occurred_at_us: now_us()?,
        effective_config_hash,
        algorithm_revision: ALGORITHM_REVISION,
    })
}

fn deletion_revision_ref(event: &evertrace_domain::purge::ObjectDeletionLedgerEvent) -> String {
    format!("deletion-generation-{}", event.deletion_generation)
}

fn path_basename(raw: &str) -> Option<String> {
    let name = std::path::Path::new(raw).file_name()?.to_str()?;
    (!name.is_empty() && name.len() <= 256 && !name.chars().any(char::is_control))
        .then(|| name.to_owned())
}

fn attach_job_outcome(
    target: &mut WebManagementOutcomeResult,
    job: Option<&DurableJob>,
    job_id: JobId,
) {
    target.job_id = Some(job_id);
    let Some(job) = job else {
        return;
    };
    target.job_status = Some(match job.state {
        JobStatus::Queued => HumanJobState::Queued,
        JobStatus::Leased => HumanJobState::Leased,
        JobStatus::Succeeded => HumanJobState::Succeeded,
        JobStatus::Failed => HumanJobState::Failed,
    });
    target.job_terminal_reason = job
        .terminal
        .as_ref()
        .map(|t| map_job_terminal_reason(t.reason));
}

fn current_object_deletion_revision(
    snapshot: &ProjectionSnapshot,
    target: ObjectDeletionTarget,
) -> Option<String> {
    match select_object_forget(snapshot, target).ok()? {
        ObjectForgetLookup::Available(preview) => Some(preview.current_revision_id.to_string()),
        ObjectForgetLookup::NoDelta(event) => Some(deletion_revision_ref(&event)),
        ObjectForgetLookup::Unavailable => None,
    }
}

fn scope_purge_revision_ref(progress: &evertrace_domain::purge::ScopePurgeProgress) -> String {
    format!(
        "repository-purge-generation-{}-{}",
        progress.deletion_generation,
        match progress.stage {
            evertrace_domain::purge::ScopePurgeStage::Pending => "pending",
            evertrace_domain::purge::ScopePurgeStage::ProjectionClosed => "projection-closed",
            evertrace_domain::purge::ScopePurgeStage::PhysicalDeleting => "physical-deleting",
            evertrace_domain::purge::ScopePurgeStage::Purged => "purged",
        }
    )
}

fn current_repository_purge_revision(
    snapshot: &ProjectionSnapshot,
    repository_id: RepositoryId,
) -> Option<String> {
    let current = evertrace_store::ScopePurgeCurrentView::from_snapshot(snapshot).ok()?;
    current
        .events
        .get(&repository_id)
        .map(scope_purge_revision_ref)
}

fn valid_ref(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_REF && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_selection_filters_before_keyset_pagination() {
        let mut rows = (0..70)
            .map(|number| {
                let mut row = object_row(&format!("a-surface-{number:03}"), 1);
                row.object_kind = Some("evidence_surface".into());
                row
            })
            .collect::<Vec<_>>();
        for (id, kind) in [
            ("z-memory-1", "semantic_digest"),
            ("z-memory-2", "semantic_digest"),
        ] {
            let mut row = object_row(id, 1);
            row.object_kind = Some(kind.into());
            rows.push(row);
        }
        let snapshot = ProjectionSnapshot { frontier: 1, rows };
        let first = page_selected(
            &snapshot,
            HumanSurface::Explorer,
            None,
            1,
            false,
            Some(HumanExplorerListSelection::Memories),
        )
        .unwrap();
        assert_eq!(first.items[0].stable_key, "z-memory-1");
        assert_eq!(first.next_cursor.as_deref(), Some("z-memory-1"));
        let next = page_selected(
            &snapshot,
            HumanSurface::Explorer,
            first.next_cursor.as_deref(),
            1,
            false,
            Some(HumanExplorerListSelection::Memories),
        )
        .unwrap();
        assert_eq!(next.items[0].stable_key, "z-memory-2");
        assert!(next.next_cursor.is_none());
        let capture = page_selected(
            &snapshot,
            HumanSurface::Explorer,
            None,
            64,
            false,
            Some(HumanExplorerListSelection::Capture),
        )
        .unwrap();
        assert!(capture.items.is_empty());
        assert!(capture.next_cursor.is_none());
        assert_eq!(
            page(&snapshot, HumanSurface::Explorer, None, 64, false)
                .unwrap()
                .items
                .len(),
            64
        );
    }

    #[test]
    fn jobs_selection_rejects_corrupt_job_payload() {
        let mut row = object_row("runtime:job:corrupt", 1);
        row.row_class = Some(ObjectRowClass::Runtime);
        row.object_family = None;
        row.object_kind = Some("job_state".into());
        for payload in [None, Some("not-json".into()), Some("{}".into())] {
            row.payload_json = payload;
            let snapshot = ProjectionSnapshot {
                frontier: 1,
                rows: vec![row.clone()],
            };
            assert!(page(&snapshot, HumanSurface::System, None, 64, true).is_err());
        }
    }

    #[test]
    fn support_related_uses_exact_unique_current_rows() {
        let contract_revision = RevisionId::new_v7();
        let validation_revision = RevisionId::new_v7();
        let support_revision = RevisionId::new_v7();
        let missing_support_revision = RevisionId::new_v7();
        let authorization_revision = RevisionId::new_v7();
        let successor = RevisionId::new_v7().to_string();
        let mut support_revision_refs = vec![support_revision, missing_support_revision];
        support_revision_refs.sort();
        let contract = GlobalSuccessorSupportContract {
            support_contract_revision_id: contract_revision,
            successor_revision_or_membership_ref: successor.clone(),
            support_revision_refs,
            authorization_revision_refs: vec![authorization_revision],
            evidence_cohort_hash: [1; 32],
            support_threshold_snapshot: SupportThresholdSnapshot {
                minimum_surviving_support: 1,
                require_authorization: false,
            },
            promotion_proposal_revision_id: RevisionId::new_v7(),
            promotion_validator_revision: 1,
            applicability_contract_hash: [2; 32],
            created_at_us: 1,
        };
        let pending = GlobalSupportValidationEvent {
            validation_revision_id: RevisionId::new_v7(),
            support_contract_ref: contract_revision,
            successor_ref: successor.clone(),
            dependency_generation: 1,
            state: GlobalSupportState::RevalidationPending,
            provenance_degraded: false,
            surviving_support_refs: Vec::new(),
            invalid_or_missing_refs: Vec::new(),
            trigger_refs: vec!["trigger:pending".into()],
            validator_revision: 1,
            created_at_us: 2,
        };
        let validation = GlobalSupportValidationEvent {
            validation_revision_id: validation_revision,
            support_contract_ref: contract_revision,
            successor_ref: successor,
            dependency_generation: 1,
            state: GlobalSupportState::Valid,
            provenance_degraded: true,
            surviving_support_refs: vec![support_revision],
            invalid_or_missing_refs: vec![missing_support_revision],
            trigger_refs: vec!["missing:related".into()],
            validator_revision: 1,
            created_at_us: 3,
        };
        let mut contract_row = object_row(
            &format!("object:atom:global_support_contract:{contract_revision}"),
            1,
        );
        contract_row.object_family = Some(ObjectFamily::Atom);
        contract_row.object_kind = Some("global_support_contract".into());
        contract_row.object_id = Some(contract_revision.to_string());
        contract_row.current_revision_id = Some(contract_revision.to_string());
        contract_row.lifecycle = Some("immutable".into());
        contract_row.payload_json = Some(
            serde_json::to_string(&JournalPayload::GlobalSupportContractRecorded(Box::new(
                contract.clone(),
            )))
            .unwrap()
            .into(),
        );
        let mut pending_row = object_row(
            &format!(
                "object:atom:global_support_validation:{}",
                pending.validation_revision_id
            ),
            2,
        );
        pending_row.object_family = Some(ObjectFamily::Atom);
        pending_row.object_kind = Some("global_support_validation".into());
        pending_row.object_id = Some(contract_revision.to_string());
        pending_row.current_revision_id = Some(pending.validation_revision_id.to_string());
        pending_row.lifecycle = Some("revalidation_pending".into());
        pending_row.payload_json = Some(
            serde_json::to_string(&JournalPayload::GlobalSupportValidationRecorded(Box::new(
                pending,
            )))
            .unwrap()
            .into(),
        );
        let mut validation_row = object_row(
            &format!("object:atom:global_support_validation:{validation_revision}"),
            3,
        );
        validation_row.object_family = Some(ObjectFamily::Atom);
        validation_row.object_kind = Some("global_support_validation".into());
        validation_row.object_id = Some(contract_revision.to_string());
        validation_row.current_revision_id = Some(validation_revision.to_string());
        validation_row.lifecycle = Some("valid".into());
        validation_row.payload_json = Some(
            serde_json::to_string(&JournalPayload::GlobalSupportValidationRecorded(Box::new(
                validation.clone(),
            )))
            .unwrap()
            .into(),
        );
        let mut support_row = object_row("support", 1);
        support_row.object_family = Some(ObjectFamily::Atom);
        support_row.object_kind = Some("atom_revision".into());
        support_row.object_id = Some("atom:related".into());
        support_row.current_revision_id = Some(support_revision.to_string());
        let mut missing_support_row = object_row("missing-support", 1);
        missing_support_row.object_family = Some(ObjectFamily::Atom);
        missing_support_row.object_kind = Some("atom_revision".into());
        missing_support_row.object_id = Some("atom:missing-related".into());
        missing_support_row.current_revision_id = Some(missing_support_revision.to_string());
        let mut authorization_row = object_row("authorization", 1);
        authorization_row.object_family = Some(ObjectFamily::RevisionProposal);
        authorization_row.object_kind = Some("revision_proposal_revision".into());
        authorization_row.object_id = Some("proposal:related".into());
        authorization_row.current_revision_id = Some(authorization_revision.to_string());
        let mut ambiguous_one = object_row("ambiguous-one", 1);
        ambiguous_one.object_family = Some(ObjectFamily::Atom);
        ambiguous_one.object_kind = Some("atom_revision".into());
        ambiguous_one.object_id = Some("ambiguous:related".into());
        let mut ambiguous_two = object_row("ambiguous-two", 1);
        ambiguous_two.object_family = Some(ObjectFamily::Atom);
        ambiguous_two.object_kind = Some("atom_revision".into());
        ambiguous_two.object_id = Some("ambiguous:related".into());
        let snapshot = ProjectionSnapshot {
            frontier: 3,
            rows: vec![
                contract_row,
                pending_row.clone(),
                validation_row.clone(),
                support_row,
                missing_support_row,
                authorization_row,
                ambiguous_one,
                ambiguous_two,
            ],
        };

        let mut refs = support_dependency_refs(&validation, &contract);
        assert_eq!(
            current_support_source(&snapshot, &validation_row).unwrap(),
            Some((validation.clone(), contract.clone()))
        );
        assert!(
            current_support_source(&snapshot, &pending_row)
                .unwrap()
                .is_none()
        );
        let mut malformed_validation = validation_row.clone();
        malformed_validation.lifecycle = Some("revalidation_pending".into());
        assert!(support_validation(&malformed_validation).is_err());
        let mut malformed_contract = snapshot.clone();
        malformed_contract.rows[0].object_family = Some(ObjectFamily::Work);
        assert!(current_support_source(&malformed_contract, &validation_row).is_err());
        let inbox_snapshot = ProjectionSnapshot {
            frontier: 3,
            rows: snapshot.rows[..3].to_vec(),
        };
        assert!(actionable_inbox_rows(&inbox_snapshot).unwrap().is_empty());
        refs.insert("ambiguous:related".into());
        let (rows, next) = related_rows(&snapshot, refs, None, 64).unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| row.row_id.as_str())
                .collect::<Vec<_>>(),
            vec!["authorization", "missing-support", "support"]
        );
        assert!(next.is_none());
    }

    #[test]
    fn only_current_candidate_episode_is_actionable() {
        let candidate = object_row("episode-r1", 1);
        let confirmed = object_row("episode-r2", 2);
        let mut selected = BTreeMap::new();
        select_current(
            &mut selected,
            "episode:one".into(),
            1,
            &candidate,
            boundary_candidate_actionable(BoundaryStatus::Candidate),
        )
        .unwrap();
        select_current(
            &mut selected,
            "episode:one".into(),
            2,
            &confirmed,
            boundary_candidate_actionable(BoundaryStatus::Confirmed),
        )
        .unwrap();
        assert_eq!(
            selected.get("episode:one"),
            Some(&(2, "episode-r2".into(), false))
        );
        assert!(
            select_current(
                &mut selected,
                "episode:one".into(),
                2,
                &object_row("conflicting-r2", 3),
                true
            )
            .is_err()
        );

        let mut current_candidate = BTreeMap::new();
        select_current(
            &mut current_candidate,
            "episode:two".into(),
            1,
            &candidate,
            boundary_candidate_actionable(BoundaryStatus::Candidate),
        )
        .unwrap();
        assert_eq!(
            current_candidate.get("episode:two"),
            Some(&(1, "episode-r1".into(), true))
        );
    }

    fn object_row(row_id: &str, source_event_seq: u64) -> ObjectRow {
        ObjectRow {
            row_id: row_id.into(),
            row_kind: ObjectRowKind::Data,
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::Work),
            object_kind: Some("work_episode".into()),
            object_id: Some("episode:one".into()),
            current_revision_id: None,
            lifecycle: None,
            epistemic: None,
            authority: None,
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: None,
            worktree_id: None,
            task_id: None,
            workstream_id: None,
            session_id: None,
            payload_json: None,
            source_event_seq,
            projection_generation: 1,
        }
    }
}
