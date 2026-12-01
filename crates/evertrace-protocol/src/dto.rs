use evertrace_domain::{
    ids::{AtomId, AttemptId, JobId, ProcedureNegativeEvidenceId, RepositoryId, WorktreeId},
    procedure::{ProcedureDraft, ProcedureNegativeReviewStatus},
    purge::{ObjectDeletionTarget, ObjectReauthorizationRef},
    semantic::{
        AtomDraft, AtomProposalPayload, CoreMembershipProposalPayload, GlobalSupportState,
        ProcedureProposalPayload, ProposalEligibility, ProposalOperation, ProposalPayload,
        ProposalStatus, ProposalTargetId, ProposalTargetKind, SupportThresholdSnapshot,
    },
};
pub use evertrace_domain::{
    ids::{RequestId, RevisionProposalId},
    query::{ExactReadQuery, MetadataReadOutcome},
    revision::RevisionId,
    semantic::{
        HumanAtomCorrection, HumanAtomCreation, HumanCreationScope, RevisionProposal, WebAcceptanceIntent,
        WebAtomEdit, WebProcedureCoverage, WebProcedureEdit, WebProposalEdit,
    },
};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_SIZE: usize = 1_048_576;
pub fn proposal_payload_pretty_document(
    payload: &ProposalPayload,
) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(payload)
}

pub fn parse_proposal_payload_document(
    document: &str,
) -> Result<ProposalPayload, serde_json::Error> {
    serde_json::from_str(document)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    Cli,
    Hook,
    Mcp,
    Web,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionContext {
    pub connection_id: String,
    pub client_kind: ClientKind,
    /// Kernel observations, never supplied by the handshake or serialized.
    pub peer_credentials: Option<PeerCredentials>,
    /// Daemon-verified launcher at handshake, preserved only on this connection.
    pub web_launcher: bool,
    /// Its weak form lets an in-flight observer detect connection termination.
    pub connection_lifetime: std::sync::Arc<()>,
    /// Server-only association from a successfully sent, budgeted response.
    pub mcp_returned: Option<(
        evertrace_domain::ids::RequestId,
        Vec<evertrace_domain::revision::RevisionId>,
    )>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthMode {
    Normal,
    Maintenance,
}

pub const HUMAN_PAGE_LIMIT: u16 = 64;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanSurface {
    Inbox,
    Explorer,
    System,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanRelationKind {
    ProposalEvidence,
    SupportDependencies,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HumanReadRequest {
    State,
    ReadExact {
        query: Box<evertrace_domain::query::ExactReadQuery>,
    },
    ReadRevisionPair {
        query: Box<evertrace_domain::query::RevisionCompareQuery>,
    },
    ReadBatch {
        query: Box<evertrace_domain::query::MetadataBatchQuery>,
    },
    Jobs {
        query: Box<evertrace_domain::query::JobsReadQuery>,
    },
    CompiledProjections {
        query: evertrace_domain::query::CompiledProjectionQuery,
        expected_frontier: Option<u64>,
        after: Option<String>,
        limit: u16,
    },
    Search {
        query: Box<evertrace_domain::query::HumanSearchQuery>,
    },
    BrowseMemories {
        query: evertrace_domain::query::MemoryBrowseQuery,
        expected_frontier: Option<u64>,
        after: Option<String>,
        limit: u16,
    },
    ReviewRecords {
        automatic: bool,
        expected_frontier: Option<u64>,
        after: Option<String>,
        limit: u16,
    },
    List {
        surface: HumanSurface,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        system_selection: Option<HumanSystemListSelection>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        explorer_selection: Option<HumanExplorerListSelection>,
        expected_frontier: Option<u64>,
        after: Option<String>,
        limit: u16,
    },
    Detail {
        surface: HumanSurface,
        object_ref: String,
        expected_frontier: u64,
        expected_revision_ref: Option<String>,
    },
    ProposalReview {
        proposal_id: RevisionProposalId,
        expected_revision_id: RevisionId,
        expected_frontier: u64,
        expected_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        atom_edit: Option<Box<WebAtomEdit>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        procedure_edit: Option<Box<WebProcedureEdit>>,
    },
    WebCreationScope {
        scope: HumanCreationScope,
        expected_frontier: u64,
    },
    WebCreationOutcome {
        request_id: RequestId,
        scope: HumanCreationScope,
    },
    WebCorrectionOutcome {
        request_id: RequestId,
        atom_id: AtomId,
        base_revision_id: RevisionId,
    },
    WebAcceptanceOutcome {
        request_id: RequestId,
        expected_frontier: u64,
        review: ProposalConfirmation,
    },
    WebProposalDispositionOutcome {
        request_id: RequestId,
        expected_frontier: u64,
        review: ProposalConfirmation,
        decision: WebProposalDisposition,
    },
    WebNegativeReviewEvidence {
        negative_evidence_id: ProcedureNegativeEvidenceId,
        expected_frontier: u64,
    },
    WebNegativeRevisionOutcome {
        request_id: RequestId,
        expected_frontier: u64,
        negative_evidence_id: ProcedureNegativeEvidenceId,
        expected_review_revision_id: RevisionId,
    },
    WebNegativeReviewOutcome {
        request_id: RequestId,
        expected_frontier: u64,
        negative_evidence_id: ProcedureNegativeEvidenceId,
        expected_review_revision_id: RevisionId,
        decision: NegativeReviewDecision,
    },
    WebProcedureSuspendOutcome {
        request_id: RequestId,
        expected_frontier: u64,
        expected_revision_id: RevisionId,
    },
    WebMarkNewAttemptAvailability {
        expected_frontier: u64,
        expected_attempt_revision_id: RevisionId,
    },
    WebMarkNewAttemptOutcome {
        request_id: RequestId,
        expected_frontier: u64,
        expected_attempt_revision_id: RevisionId,
    },
    WebCompetingChoices {
        expected_frontier: u64,
        expected_group_revision_id: RevisionId,
    },
    WebCompetingOutcome {
        request_id: RequestId,
        expected_frontier: u64,
        expected_group_revision_id: RevisionId,
        chosen_attempt_id: AttemptId,
    },
    WebSupportActionEligibility {
        expected_validation_revision_id: RevisionId,
        expected_frontier: u64,
    },
    WebSupportReplacementOutcome {
        request_id: RequestId,
        expected_frontier: u64,
        expected_validation_revision_id: RevisionId,
        support_revisions: Vec<RevisionId>,
    },
    WebSupportDeprecationOutcome {
        request_id: RequestId,
        expected_frontier: u64,
        expected_validation_revision_id: RevisionId,
    },
    Diagnostics,
    RepositoryAccessOverview {
        after: Option<evertrace_domain::ids::RepositoryId>,
        limit: u16,
    },
    ForgetPreview {
        target: ObjectDeletionTarget,
    },
    RepositoryPurgePreview {
        repository_id: evertrace_domain::ids::RepositoryId,
        expected_repository_revision: u32,
    },
    ExportDownload {
        export_id: String,
        file_name: Option<String>,
        offset: u64,
        length: u32,
    },
    WebManagementOutcome {
        request_id: RequestId,
        query: WebManagementOutcomeQuery,
    },
    Related {
        relation: HumanRelationKind,
        source_stable_key: String,
        expected_source_revision_ref: String,
        expected_frontier: u64,
        after: Option<String>,
        limit: u16,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanSystemListSelection {
    Jobs,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanExplorerListSelection {
    Memories,
    Capture,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalHumanDecision {
    Accept,
    EditAndAccept,
    Reauthorize,
    MergeAndAccept,
    Defer,
    Reject,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NegativeReviewDecision {
    ResolveAsIneffective,
    DismissAttribution,
    ConfirmHarm,
    RequestRevision,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanUnavailableAction {
    SupportGovernance,
    SegmentationCorrection,
    LaneCorrection,
    ResumeCorrection,
    LineageCorrection,
    ForgetOrPurge,
    ConfigurationWrite,
    BackupRestoreOrGc,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryAccessAction {
    Disable,
    Enable,
    Rescan,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HumanActionRequest {
    WebCreateAtom {
        intent: Box<HumanAtomCreation>,
    },
    WebCorrectAtom {
        intent: Box<HumanAtomCorrection>,
    },
    WebAccept {
        review: ProposalConfirmation,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        atom_edit: Option<Box<WebAtomEdit>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        procedure_edit: Option<Box<WebProcedureEdit>>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        reauthorize: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_core_atom: Option<RevisionId>,
    },
    WebProposalDisposition {
        review: ProposalConfirmation,
        decision: WebProposalDisposition,
    },
    WebSupportReplace {
        expected_validation_revision_id: RevisionId,
        support_revisions: Vec<RevisionId>,
    },
    WebSupportDeprecate {
        expected_validation_revision_id: RevisionId,
        reason: String,
    },
    WebNegativeRevision {
        negative_evidence_id: ProcedureNegativeEvidenceId,
        expected_review_revision_id: RevisionId,
    },
    WebNegativeReview {
        negative_evidence_id: ProcedureNegativeEvidenceId,
        expected_review_revision_id: RevisionId,
        decision: NegativeReviewDecision,
    },
    WebProcedureSuspend {
        expected_revision_id: RevisionId,
    },
    WebMarkNewAttempt {
        expected_attempt_revision_id: RevisionId,
    },
    WebResolveCompeting {
        expected_group_revision_id: RevisionId,
        chosen_attempt_id: AttemptId,
    },
    Proposal {
        proposal_id: RevisionProposalId,
        expected_revision_id: RevisionId,
        expected_fingerprint: String,
        decision: ProposalHumanDecision,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edited_payload: Option<Box<ProposalPayload>>,
    },
    NegativeReview {
        negative_evidence_id: ProcedureNegativeEvidenceId,
        expected_review_revision_id: RevisionId,
        decision: NegativeReviewDecision,
    },
    SupportReplacement {
        expected_validation_revision_id: RevisionId,
        edited_payload: Box<ProposalPayload>,
    },
    SupportDeprecate {
        expected_validation_revision_id: RevisionId,
        reason: String,
    },
    ResolveCompetingSelected {
        expected_group_revision_id: RevisionId,
        chosen_attempt_id: AttemptId,
    },
    MarkNewAttempt {
        expected_attempt_revision_id: RevisionId,
    },
    ForgetObject {
        target: ObjectDeletionTarget,
        expected_revision_ids: Vec<RevisionId>,
        expected_deletion_generation: u64,
    },
    PurgeRepository {
        repository_id: evertrace_domain::ids::RepositoryId,
        repository_confirmation: String,
        expected_repository_revision: u32,
        expected_deletion_generation: u64,
    },
    RepositoryAccess {
        repository_id: evertrace_domain::ids::RepositoryId,
        expected_repository_revision: u32,
        action: RepositoryAccessAction,
        worktree_id: Option<evertrace_domain::ids::WorktreeId>,
        inventory_ref: Option<JobId>,
    },
    CreateBackup,
    CollectGarbage,
    VerifyBackup {
        backup_job_id: JobId,
    },
    Unavailable {
        action: HumanUnavailableAction,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum HumanGovernanceRequest {
    Export {
        selections: Vec<HumanExportSelection>,
    },
    Read {
        request: HumanReadRequest,
    },
    Act {
        expected_frontier: u64,
        action: HumanActionRequest,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanExportSelection {
    pub object_ref: String,
    pub expected_revision_ref: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanExportStatus {
    Published,
    PublicationUncertain,
    Conflict,
    Denied,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanExportResult {
    pub status: HumanExportStatus,
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_id: Option<String>,
    pub frontier: u64,
    pub object_count: u16,
    pub total_bytes: u64,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredHostInfo {
    pub host_id: String,
    pub label: String,
    pub wiring_verified: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletionPreviewStatus {
    Available,
    NoDelta,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryAccessWorktree {
    pub worktree_id: evertrace_domain::ids::WorktreeId,
    pub worktree_revision: u32,
    pub kind: evertrace_domain::repository::WorktreeKind,
    pub label: Option<String>,
    pub has_path: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryInventoryRef {
    pub job_id: JobId,
    pub worktree_id: evertrace_domain::ids::WorktreeId,
    pub repository_revision: u32,
    pub recorded_at_us: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryAccessEntry {
    pub repository_id: evertrace_domain::ids::RepositoryId,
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanExportFileEntry {
    pub file_name: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanExportDownloadResult {
    pub export_id: String,
    pub files: Vec<HumanExportFileEntry>,
    pub file_name: Option<String>,
    pub offset: u64,
    pub total_bytes: u64,
    pub data_base64: String,
    pub has_more: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WebManagementOutcomeQuery {
    SessionImport {
        session_id: String,
        action: String,
    },
    RepositoryAccess {
        repository_id: evertrace_domain::ids::RepositoryId,
        expected_repository_revision: u32,
        action: RepositoryAccessAction,
    },
    ForgetObject {
        target: ObjectDeletionTarget,
        expected_deletion_generation: u64,
    },
    PurgeRepository {
        repository_id: evertrace_domain::ids::RepositoryId,
        expected_repository_revision: u32,
        expected_deletion_generation: u64,
    },
    MaintenanceJob {
        job_kind: String,
    },
    Recovery {
        recovery_bundle_id: evertrace_domain::ids::RecoveryBundleId,
        target_worktree_instance_id: evertrace_domain::ids::WorktreeId,
    },
    ConfigReload,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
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
    pub config_outcome: Option<ConfigReloadOutcome>,
    pub config_source: Option<ConfigReloadSource>,
    pub config_hash: Option<String>,
}

pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = usize::from(*chunk.get(1).unwrap_or(&0));
        let b2 = usize::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) & 63] as char);
        out.push(TABLE[(n >> 12) & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n & 63] as char } else { '=' });
    }
    out
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanSnapshotStatus {
    Ready,
    Degraded,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanDegradedReason {
    CurrentJobFailed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanItemKind {
    Generic,
    RevisionProposal,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanRowClass {
    Object,
    Runtime,
    Projection,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanObjectFamily {
    Evidence,
    Work,
    Atom,
    Procedure,
    RevisionProposal,
    Runtime,
    Projection,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanProposalMetadata {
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanProposalReview {
    pub proposal: Box<RevisionProposal>,
    pub plain_accept_eligible: bool,
    pub merge_and_accept_eligible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauthorization: Option<ObjectReauthorizationRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_coverage: Option<evertrace_domain::inventory::CapabilityCoverageSummary>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_replacement_payload: Option<Box<ProposalPayload>>,
    pub deprecate_available: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanCompetingDetail {
    pub expected_group_revision_id: RevisionId,
    pub eligible_attempt_ids: Vec<AttemptId>,
}

impl HumanCompetingDetail {
    fn validate(&self) -> bool {
        (1..=64).contains(&self.eligible_attempt_ids.len())
            && self.eligible_attempt_ids.windows(2).all(|pair| pair[0] < pair[1])
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanRepositoryPurgePreview {
    pub repository_id: evertrace_domain::ids::RepositoryId,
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
    pub blockers: Vec<evertrace_domain::purge::RepositoryPurgeBlocker>,
    pub downstream_support_revalidation_count: u32,
    pub dependent_procedure_review_hold_count: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSnapshotItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reading_preview: Option<HumanMemoryPreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_detail: Option<HumanSemanticDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_base: Option<HumanSemanticDetail>,
    pub item_kind: HumanItemKind,
    pub proposal: Option<HumanProposalMetadata>,
    pub proposal_review: Option<HumanProposalReview>,
    pub support_detail: Option<HumanSupportDetail>,
    pub competing_detail: Option<HumanCompetingDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forget_preview: Option<Box<HumanForgetPreview>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_purge_preview: Option<Box<HumanRepositoryPurgePreview>>,
    pub negative_review: Option<HumanNegativeReviewMetadata>,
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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanJobState {
    Queued,
    Leased,
    Succeeded,
    Failed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanJobBudget {
    pub max_items: u32,
    pub max_bytes: Option<u64>,
    pub max_input_tokens: Option<u64>,
    pub max_output_tokens: Option<u64>,
    pub max_calls: Option<u32>,
    pub max_wall_time_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanBackupTableState {
    pub version: Option<u64>,
    pub frontier: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanBackupValidationResult {
    VerifiedBeforePublish,
    VerifyJobPassed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanJobDetail {
    /// Current capability only; never an execution audit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_summary: Option<HumanBackupSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gc_summary: Option<HumanGcSummary>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanNativeHistoryCleanupAvailability {
    ExternalReaderExclusionUnverified,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanGcSummary {
    pub examined_files: u32,
    pub marked_candidates: u32,
    pub deleted_count: u32,
    pub deleted_bytes: u64,
    pub unknown_count: u32,
    pub mark_watermark: u64,
    pub sweep_watermark: u64,
    pub checksum: String,
    pub conservative_prune: Vec<HumanConservativePruneResult>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanConservativePruneResult {
    pub table: String,
    pub bytes_removed: Option<u64>,
    pub old_versions: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repository_read_restrictions: Option<Vec<RepositoryId>>,
    },
    Job {
        detail: Box<HumanJobDetail>,
    },
    Config {
        config_version: u32,
        effective_config_hash: [u8; 32],
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reload: Option<ConfigReloadAudit>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigReloadAudit {
    pub previous_config_hash: [u8; 32],
    pub outcome: ConfigReloadOutcome,
    pub source: ConfigReloadSource,
    pub actor: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigReloadOutcome {
    Prepared,
    Applied,
    Rejected,
    RestartRequired,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigReloadSource {
    Startup,
    Watcher,
    Cli,
    Tui,
    Web,
}

impl ConfigReloadAudit {
    fn validate(&self) -> bool {
        !self.actor.is_empty()
            && self.actor.len() <= 128
            && !self.actor.chars().any(char::is_control)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NegativeReviewEvidence {
    pub review_revision_id: RevisionId,
    pub status: ProcedureNegativeReviewStatus,
    pub choices: Vec<NegativeReviewEvidenceChoice>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NegativeReviewEvidenceChoice {
    pub decision: NegativeReviewDecision,
    pub result_revisions: Vec<RevisionId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanNegativeReviewMetadata {
    pub negative_evidence_id: ProcedureNegativeEvidenceId,
    pub current_review_revision_id: RevisionId,
    pub status: ProcedureNegativeReviewStatus,
    pub available_decisions: Vec<NegativeReviewDecision>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanActionStatus {
    Applied,
    NoDelta,
    Conflict,
    Unavailable,
    Unknown,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanActionResult {
    pub status: HumanActionStatus,
    pub current_revision_ref: Option<String>,
    pub audit_event_ref: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HumanGovernanceResponse {
    RecordWindow {
        page: Box<evertrace_domain::query::ExactRecordWindow>,
    },
    SourceWindow {
        page: Box<evertrace_domain::query::ExactSourceWindow>,
    },
    StoredFields {
        page: Box<evertrace_domain::query::ExactStoredFields>,
    },
    RevisionPair {
        page: Box<evertrace_domain::query::RevisionPairFields>,
    },
    MetadataBatch {
        page: Box<evertrace_domain::query::ObjectReadBatch>,
    },
    Jobs {
        page: Box<evertrace_domain::query::ObjectReadJobs>,
    },
    State {
        state: Box<evertrace_domain::query::ObjectReadState>,
    },
    CompiledProjections {
        page: Box<evertrace_domain::query::CompiledProjectionPage>,
    },
    Search {
        page: Box<evertrace_domain::query::HumanSearchPage>,
    },
    ReviewRecords {
        page: Box<evertrace_domain::query::ReviewRecords>,
    },
    MemoryPage {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diagnostics: Option<Box<HumanDiagnostics>>,
        frontier: u64,
        status: HumanSnapshotStatus,
        degraded_reasons: Vec<HumanDegradedReason>,
        items: Vec<HumanSnapshotItem>,
        next_cursor: Option<String>,
        query: evertrace_domain::query::MemoryBrowseQuery,
        total_count: Option<u64>,
        matching_count: Option<u64>,
        scope_available: bool,
        counts_complete: bool,
        unresolved_scope_count: u64,
    },
    Export {
        result: HumanExportResult,
    },
    Snapshot {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diagnostics: Option<Box<HumanDiagnostics>>,
        frontier: u64,
        status: HumanSnapshotStatus,
        degraded_reasons: Vec<HumanDegradedReason>,
        items: Vec<HumanSnapshotItem>,
        next_cursor: Option<String>,
    },
    ProposalCreationScope {
        available: bool,
    },
    MarkNewAttemptAvailability {
        available: bool,
    },
    NegativeReviewEvidence {
        review: Option<Box<NegativeReviewEvidence>>,
    },
    CompetingChoices {
        selection: Option<HumanCompetingDetail>,
    },
    SupportActionEligibility {
        replace: bool,
        deprecate: bool,
    },
    ProposalReview {
        frontier: u64,
        stable_key: Option<String>,
        content_state: HumanContentState,
        restricted_proposal: Option<Box<HumanProposalMetadata>>,
        review: Option<Box<HumanProposalReview>>,
        proposal_base: Option<Box<HumanSemanticDetail>>,
        confirmation_digest: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        web_accept_available: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        web_support_repair: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        web_disposition_available: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        web_edit_available: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        atom_edit_preview: Option<Box<AtomDraft>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        core_anchor: Option<Box<HumanSemanticDetail>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        procedure_edit_preview: Option<Box<WebProcedureEditPreview>>,
    },
    Action {
        result: HumanActionResult,
    },
    Diagnostics {
        frontier: u64,
        diagnostics: Box<HumanDiagnostics>,
        registered_hosts: Vec<RegisteredHostInfo>,
    },
    RepositoryAccessOverview {
        frontier: u64,
        items: Vec<RepositoryAccessEntry>,
        next_cursor: Option<evertrace_domain::ids::RepositoryId>,
    },
    ForgetPreview {
        frontier: u64,
        status: DeletionPreviewStatus,
        preview: Option<Box<HumanForgetPreview>>,
        current_revision_ref: Option<String>,
    },
    RepositoryPurgePreview {
        frontier: u64,
        status: DeletionPreviewStatus,
        preview: Option<Box<HumanRepositoryPurgePreview>>,
        current_revision_ref: Option<String>,
    },
    ExportDownload {
        result: Box<HumanExportDownloadResult>,
    },
    WebManagementOutcome {
        result: Box<WebManagementOutcomeResult>,
    },
    Conflict {
        current_frontier: u64,
        current_revision_ref: Option<String>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebProcedureEditPreview {
    pub draft: ProcedureDraft,
    pub coverage: WebProcedureCoverage,
}

/// Bind the authorized proposal and exact base, including reviews that only allow disposition.
pub fn web_review_confirmation(
    review: &HumanProposalReview,
    base: Option<&HumanSemanticDetail>,
    frontier: u64,
    core_anchor: Option<&HumanSemanticDetail>,
) -> Option<(String, Option<WebAcceptanceIntent>)> {
    if !review.proposal.status.is_open() {
        return None;
    }
    let intent = review_intent(review, base, frontier);
    let digest = intent
        .as_ref()
        .map(|intent| intent.review_digest)
        .or_else(|| WebAcceptanceIntent::core_conflict_digest(&review.proposal, frontier))
        .or_else(|| evertrace_domain::semantic::proposal_review_digest(frontier, review, base))?;
    let intent = intent.filter(|_| core_anchor_matches(review, core_anchor));
    Some((evertrace_domain::evidence::hex(&digest), intent))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalConfirmation {
    pub proposal_id: RevisionProposalId,
    pub expected_revision_id: RevisionId,
    pub expected_digest: String,
}

fn review_intent(
    review: &HumanProposalReview,
    base: Option<&HumanSemanticDetail>,
    frontier: u64,
) -> Option<WebAcceptanceIntent> {
    if let Some(reference) = &review.reauthorization {
        return WebAcceptanceIntent::for_reauthorization(
            &review.proposal,
            frontier,
            reference,
            review.capability_coverage.as_ref(),
        );
    }
    if review.proposal.core_conflict_declaration().is_some() {
        return evertrace_domain::semantic::WebAcceptanceIntent::for_review(
            &review.proposal,
            frontier,
            None,
        );
    }
    let merge = review.proposal.operation == ProposalOperation::Merge;
    if review.plain_accept_eligible == merge || review.merge_and_accept_eligible != merge {
        return None;
    }
    if let Some(revision) = review.proposal.base_revision_id {
        let base = base.filter(|base| base.state == HumanContentState::Ready)?;
        let matches_base = match base.content.as_ref() {
            Some(HumanSemanticContent::Procedure(base)) => {
                base.revision_id == revision
                    && review.proposal.target_id
                        == Some(ProposalTargetId::Procedure(base.procedure_id))
            }
            Some(HumanSemanticContent::Atom(base)) => {
                base.revision_id == revision
                    && review.proposal.target_id == Some(ProposalTargetId::Atom(base.atom_id))
            }
            Some(HumanSemanticContent::CoreMembership(member)) => review
                .proposal
                .core_member_base()
                .is_some_and(|(id, base, atom, scope)| {
                    member.active
                        && member.core_membership_id == id
                        && member.membership_revision_id == base
                        && member.atom_revision_id == atom
                        && &member.scope_identity == scope
                }),
            _ => false,
        };
        if !matches_base {
            return None;
        }
    }
    evertrace_domain::semantic::WebAcceptanceIntent::for_review(
        &review.proposal,
        frontier,
        review.capability_coverage.as_ref(),
    )
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WebProposalDisposition {
    Defer {
        waiting_on: evertrace_domain::semantic::ProposalWaitingOn,
    },
    Reject,
}

impl WebProposalDisposition {
    pub const fn waiting_on(self) -> Option<evertrace_domain::semantic::ProposalWaitingOn> {
        match self {
            Self::Defer { waiting_on } => Some(waiting_on),
            Self::Reject => None,
        }
    }
}

pub fn web_disposition_available(
    review: &HumanProposalReview,
    base: Option<&HumanSemanticDetail>,
) -> bool {
    review.proposal.status.is_open()
        && !matches!(
            &review.proposal.payload,
            ProposalPayload::ReservedTarget { .. }
        )
        && (review.proposal.base_revision_id.is_none()
            || base.is_some_and(|base| base.state == HumanContentState::Ready))
}

fn core_anchor_matches(
    review: &HumanProposalReview,
    core_anchor: Option<&HumanSemanticDetail>,
) -> bool {
    review
        .proposal
        .core_creation()
        .or_else(|| {
            review
                .proposal
                .core_member_base()
                .map(|(_, _, atom, scope)| (atom, scope))
        })
        .is_none_or(|(revision, scope)| {
            core_anchor.is_some_and(|detail| {
                matches!(&detail.content, Some(HumanSemanticContent::Atom(atom))
                    if atom.revision_id == revision && scope.permits_atom(atom))
            })
        })
}

impl HumanGovernanceRequest {
    pub fn is_web_only_action(&self) -> bool {
        matches!(
            self,
            Self::Act {
                action: HumanActionRequest::WebAccept { .. }
                    | HumanActionRequest::WebCreateAtom { .. }
                    | HumanActionRequest::WebCorrectAtom { .. }
                    | HumanActionRequest::WebProposalDisposition { .. }
                    | HumanActionRequest::WebSupportReplace { .. }
                    | HumanActionRequest::WebSupportDeprecate { .. }
                    | HumanActionRequest::WebNegativeRevision { .. }
                    | HumanActionRequest::WebNegativeReview { .. }
                    | HumanActionRequest::WebProcedureSuspend { .. }
                    | HumanActionRequest::WebMarkNewAttempt { .. }
                    | HumanActionRequest::WebResolveCompeting { .. },
                ..
            }
        )
    }

    pub fn is_web_action(&self) -> bool {
        self.is_web_only_action()
            || matches!(
                self,
                Self::Act {
                    action: HumanActionRequest::RepositoryAccess { .. }
                        | HumanActionRequest::ForgetObject { .. }
                        | HumanActionRequest::PurgeRepository { .. }
                        | HumanActionRequest::CreateBackup
                        | HumanActionRequest::VerifyBackup { .. }
                        | HumanActionRequest::CollectGarbage,
                    ..
                }
            )
    }

    pub fn validate(&self) -> bool {
        match self {
            Self::Export { selections } => {
                !selections.is_empty()
                    && selections.len() <= 64
                    && selections.iter().all(|item| {
                        valid_ref(&item.object_ref)
                            && item.expected_revision_ref.as_deref().is_none_or(valid_ref)
                    })
            }
            Self::Read { request } => request.validate(),
            Self::Act {
                action,
                expected_frontier,
            } => (!self.is_web_only_action() || *expected_frontier != 0) && action.validate(),
        }
    }
}

impl HumanReadRequest {
    fn validate(&self) -> bool {
        match self {
            Self::State => true,
            Self::ReadExact { query } => query.validate(),
            Self::ReadRevisionPair { query } => query.validate().is_ok(),
            Self::ReadBatch { query } => query.validate(),
            Self::Jobs { query } => query.validate(),
            Self::CompiledProjections {
                query,
                expected_frontier,
                after,
                limit,
            } => {
                query.validate().is_ok()
                    && (1..=64).contains(limit)
                    && (!matches!(
                        query,
                        evertrace_domain::query::CompiledProjectionQuery::Entries { .. }
                    ) || *limit <= 8 && expected_frontier.is_some())
                    && after
                        .as_ref()
                        .is_none_or(|v| !v.is_empty() && v.len() <= 4096)
            }
            Self::Search { query } => query.validate().is_ok(),
            Self::BrowseMemories {
                query,
                expected_frontier,
                after,
                limit,
            } => {
                query.validate().is_ok()
                    && (1..=HUMAN_PAGE_LIMIT).contains(limit)
                    && after
                        .as_ref()
                        .is_none_or(|value| value.len() <= 2048 && expected_frontier.is_some())
            }
            Self::ReviewRecords {
                automatic,
                expected_frontier,
                after,
                limit,
            } => {
                let (max_page, max_cursor) = if *automatic {
                    (8, 256)
                } else {
                    (HUMAN_PAGE_LIMIT, 512)
                };
                (1..=max_page).contains(limit)
                    && after.as_deref().is_none_or(|value| {
                        valid_ref(value) && value.len() <= max_cursor && expected_frontier.is_some()
                    })
            }
            Self::List {
                surface,
                system_selection,
                explorer_selection,
                after,
                limit,
                ..
            } => {
                (system_selection.is_none() || *surface == HumanSurface::System)
                    && (explorer_selection.is_none() || *surface == HumanSurface::Explorer)
                    && (1..=HUMAN_PAGE_LIMIT).contains(limit)
                    && after.as_deref().is_none_or(valid_ref)
            }
            Self::Detail {
                object_ref,
                expected_revision_ref,
                ..
            } => valid_ref(object_ref) && expected_revision_ref.as_deref().is_none_or(valid_ref),
            Self::WebCreationScope {
                expected_frontier, ..
            }
            | Self::WebNegativeReviewEvidence {
                expected_frontier, ..
            }
            | Self::WebNegativeRevisionOutcome {
                expected_frontier, ..
            }
            | Self::WebSupportActionEligibility {
                expected_frontier, ..
            }
            | Self::WebSupportDeprecationOutcome {
                expected_frontier, ..
            }
            | Self::WebProcedureSuspendOutcome {
                expected_frontier, ..
            }
            | Self::WebMarkNewAttemptAvailability {
                expected_frontier, ..
            }
            | Self::WebMarkNewAttemptOutcome {
                expected_frontier, ..
            }
            | Self::WebCompetingChoices {
                expected_frontier, ..
            }
            | Self::WebCompetingOutcome {
                expected_frontier, ..
            } => *expected_frontier != 0,
            Self::WebNegativeReviewOutcome {
                expected_frontier,
                decision,
                ..
            } => *expected_frontier != 0 && *decision != NegativeReviewDecision::RequestRevision,
            Self::WebSupportReplacementOutcome {
                expected_frontier,
                support_revisions,
                ..
            } => *expected_frontier != 0 && valid_web_support_revisions(support_revisions),
            Self::WebCreationOutcome { .. } | Self::WebCorrectionOutcome { .. } => true,
            Self::WebAcceptanceOutcome {
                review,
                expected_frontier,
                ..
            }
            | Self::WebProposalDispositionOutcome {
                review,
                expected_frontier,
                ..
            } => *expected_frontier != 0 && valid_hex(&review.expected_digest),
            Self::ProposalReview {
                expected_digest,
                atom_edit,
                procedure_edit,
                ..
            } => {
                (atom_edit.is_none() || procedure_edit.is_none())
                    && ((atom_edit.is_none() && procedure_edit.is_none())
                        || expected_digest.is_some())
                    && expected_digest.as_deref().is_none_or(valid_hex)
            }
            Self::Diagnostics => true,
            Self::RepositoryAccessOverview { limit, .. } => (1..=HUMAN_PAGE_LIMIT).contains(limit),
            Self::ForgetPreview { .. } => true,
            Self::RepositoryPurgePreview {
                expected_repository_revision,
                ..
            } => *expected_repository_revision > 0,
            Self::ExportDownload {
                export_id,
                file_name,
                length,
                ..
            } => {
                valid_export_id_ref(export_id)
                    && file_name.as_deref().is_none_or(valid_export_file_ref)
                    && (1..=262_144).contains(length)
            }
            Self::WebManagementOutcome { query, .. } => query.validate(),
            Self::Related {
                source_stable_key,
                expected_source_revision_ref,
                after,
                limit,
                ..
            } => {
                valid_ref(source_stable_key)
                    && valid_ref(expected_source_revision_ref)
                    && (1..=HUMAN_PAGE_LIMIT).contains(limit)
                    && after.as_deref().is_none_or(valid_ref)
            }
        }
    }
}

fn valid_web_support_revisions(refs: &[RevisionId]) -> bool {
    (1..=16).contains(&refs.len()) && refs.windows(2).all(|pair| pair[0] < pair[1])
}

fn valid_support_deprecation_reason(reason: &str) -> bool {
    AtomProposalPayload::Deprecate {
        reason: reason.to_owned(),
    }
    .validate()
    .is_ok()
}

impl HumanActionRequest {
    fn validate(&self) -> bool {
        match self {
            Self::WebCreateAtom { .. } | Self::WebCorrectAtom { .. } => true,
            Self::WebAccept {
                review,
                atom_edit,
                procedure_edit,
                reauthorize,
                keep_core_atom,
            } => {
                (atom_edit.is_none() || procedure_edit.is_none())
                    && ((!reauthorize && keep_core_atom.is_none())
                        || (atom_edit.is_none() && procedure_edit.is_none()))
                    && (!reauthorize || keep_core_atom.is_none())
                    && valid_hex(&review.expected_digest)
            }
            Self::WebProposalDisposition { review, .. } => valid_hex(&review.expected_digest),
            Self::Proposal {
                expected_fingerprint,
                decision,
                edited_payload,
                ..
            } => {
                valid_hex(expected_fingerprint)
                    && match decision {
                        ProposalHumanDecision::EditAndAccept => edited_payload.is_some(),
                        ProposalHumanDecision::Reauthorize => edited_payload.is_none(),
                        ProposalHumanDecision::Accept
                        | ProposalHumanDecision::MergeAndAccept
                        | ProposalHumanDecision::Defer
                        | ProposalHumanDecision::Reject => edited_payload.is_none(),
                    }
            }
            Self::NegativeReview { .. }
            | Self::WebNegativeRevision { .. }
            | Self::WebProcedureSuspend { .. }
            | Self::WebMarkNewAttempt { .. }
            | Self::WebResolveCompeting { .. } => true,
            Self::WebNegativeReview { decision, .. } => {
                *decision != NegativeReviewDecision::RequestRevision
            }
            Self::SupportReplacement { edited_payload, .. } => {
                matches!(
                    edited_payload.as_ref(),
                    ProposalPayload::Atom(payload)
                        if matches!(payload.as_ref(), AtomProposalPayload::Replace { .. })
                ) || matches!(
                    edited_payload.as_ref(),
                    ProposalPayload::Procedure(payload)
                        if matches!(payload.as_ref(), ProcedureProposalPayload::Replace { .. })
                )
            }
            Self::WebSupportReplace {
                support_revisions, ..
            } => valid_web_support_revisions(support_revisions),
            Self::SupportDeprecate { reason, .. } | Self::WebSupportDeprecate { reason, .. } => {
                valid_support_deprecation_reason(reason)
            }
            Self::ResolveCompetingSelected { .. } | Self::MarkNewAttempt { .. } => true,
            Self::ForgetObject {
                expected_revision_ids,
                expected_deletion_generation,
                ..
            } => {
                *expected_deletion_generation > 0
                    && !expected_revision_ids.is_empty()
                    && expected_revision_ids.len() <= 256
                    && expected_revision_ids
                        .windows(2)
                        .all(|pair| pair[0] < pair[1])
            }
            Self::PurgeRepository {
                repository_id,
                repository_confirmation,
                expected_repository_revision,
                expected_deletion_generation,
                ..
            } => {
                repository_confirmation
                    .parse::<evertrace_domain::ids::RepositoryId>()
                    .ok()
                    == Some(*repository_id)
                    && *expected_repository_revision > 0
                    && *expected_deletion_generation > 0
            }
            Self::CreateBackup | Self::VerifyBackup { .. } | Self::CollectGarbage => true,
            Self::RepositoryAccess {
                expected_repository_revision,
                action,
                worktree_id,
                inventory_ref,
                ..
            } => {
                *expected_repository_revision > 0
                    && match action {
                        RepositoryAccessAction::Disable => {
                            worktree_id.is_none() && inventory_ref.is_none()
                        }
                        RepositoryAccessAction::Enable | RepositoryAccessAction::Rescan => {
                            worktree_id.is_some()
                        }
                    }
            }
            Self::Unavailable { .. } => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanDiagnosticState {
    Checked,
    Unavailable,
    Inconsistent,
    NotChecked,
    NotRun,
    Disabled,
    Exhausted,
    Historical,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanDiagnosticCheck {
    pub name: String,
    pub state: HumanDiagnosticState,
    pub count: Option<u64>,
    pub limit: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanTableDiagnostic {
    pub schema_matches: Option<bool>,
    pub version: Option<u64>,
    pub checkpoint: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanDiagnostics {
    pub config_version: u32,
    pub algorithm_revision: u32,
    pub config_hash: String,
    pub observed_at_us: i64,
    pub tables: Vec<HumanTableDiagnostic>,
    pub checks: Vec<HumanDiagnosticCheck>,
    pub host: Option<HostCanaryDiagnostic>,
}

impl HumanDiagnostics {
    pub fn validate(&self) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        self.config_version == 1
            && self.algorithm_revision != 0
            && self.observed_at_us >= 0
            && self.config_hash.len() == 64
            && self
                .config_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            && self.tables.len() == 4
            && self.checks.len() <= 40
            && self.checks.iter().all(|check| {
                seen.insert(&check.name)
                    && matches!(
                        check.name.as_str(),
                        "projection_checkpoints"
                            | "fts_metadata"
                            | "journal_content"
                            | "objects_rows"
                            | "relations_content"
                            | "search_content"
                            | "spool_metadata"
                            | "cas_metadata"
                            | "spool_frames"
                            | "cas_content"
                            | "jobs_queued"
                            | "jobs_leased"
                            | "jobs_failed_history"
                            | "backup_create_history"
                            | "backup_verify_history"
                            | "backup_content_current"
                            | "purge_current"
                            | "native_history_cleanup"
                            | "llm_daily_calls"
                            | "llm_daily_input_tokens"
                            | "llm_daily_output_tokens"
                            | "llm_daily_wall_time_us"
                            | "provider_connectivity"
                            | "acceptance_a_f"
                            | "backup_manifest_sample"
                            | "backup_sample_declared_bytes"
                            | "runtime_generation"
                            | "runtime_snapshot_version"
                            | "recovery_classifier_revision"
                            | "spool_high_watermark_bytes"
                            | "spool_low_watermark_bytes"
                            | "spool_max_main_files"
                            | "object_deletion_current"
                    )
            })
            && self
                .host
                .as_ref()
                .is_none_or(HostCanaryDiagnostic::validate)
    }
}

impl HumanGovernanceResponse {
    pub fn validate(&self) -> bool {
        match self {
            Self::RecordWindow { page } => page.validate(),
            Self::SourceWindow { page } => page.validate(),
            Self::StoredFields { page } => page.validate(),
            Self::RevisionPair { page } => page.validate(),
            Self::MetadataBatch { page } => page.validate(),
            Self::Jobs { page } => page.validate(),
            Self::State { state } => state.validate(),
            Self::CompiledProjections { page } => page.validate(),
            Self::Search { page } => page.validate(),
            Self::ReviewRecords { page } => {
                page.records.len() <= usize::from(HUMAN_PAGE_LIMIT)
                    && page.next_cursor.as_deref().is_none_or(valid_ref)
                    && page.records.iter().all(|row| {
                        valid_ref(&row.row_id)
                            && valid_short(&row.object_kind)
                            && row.object_id.as_deref().is_none_or(valid_ref)
                            && row.current_revision_id.as_deref().is_none_or(valid_ref)
                            && row.lifecycle.as_deref().is_none_or(valid_ref)
                            && row.scope_ref.as_deref().is_none_or(valid_ref)
                            && (row.pending_proposal.is_none()
                                || row.object_kind == "revision_proposal_revision")
                    })
            }
            Self::Export { result } => {
                result.object_count <= 64
                    && result
                        .path
                        .as_ref()
                        .is_none_or(|path| path.len() <= 4096 && path.starts_with('/'))
                    && result.export_id.as_deref().is_none_or(valid_export_id_ref)
                    && result.reason.as_deref().is_none_or(valid_ref)
                    && (!matches!(
                        result.status,
                        HumanExportStatus::Published | HumanExportStatus::PublicationUncertain
                    ) || result.path.is_some() || result.export_id.is_some())
            }
            Self::MemoryPage {
                diagnostics,
                frontier,
                status,
                degraded_reasons,
                items,
                next_cursor,
                query,
                total_count,
                matching_count,
                scope_available,
                counts_complete,
                unresolved_scope_count,
            } => {
                use evertrace_domain::query::{MemoryBrowseCursor, MemoryBrowseOrder};
                let newest = matches!(
                    query.order,
                    MemoryBrowseOrder::RecordedNewest | MemoryBrowseOrder::EventNewest
                );
                let rank = |item: &HumanSnapshotItem| {
                    let event = if query.order.uses_event_time() {
                        i128::from(item.native_event_time_us?)
                    } else {
                        0
                    };
                    let seq = i128::from(item.source_event_seq);
                    Some((
                        if newest { -event } else { event },
                        if newest { -seq } else { seq },
                        item.stable_key.clone(),
                    ))
                };
                query.validate().is_ok()
                    && items.iter().all(|item| rank(item).is_some())
                    && if *scope_available {
                        total_count
                            .zip(*matching_count)
                            .is_some_and(|(total, matching)| {
                                matching <= total && items.len() as u64 <= matching
                            })
                            && (!*counts_complete
                                || query.selection
                                    == evertrace_domain::query::MemoryScopeSelection::All
                                || *unresolved_scope_count == 0)
                    } else {
                        !*counts_complete
                            && total_count.is_none()
                            && matching_count.is_none()
                            && items.is_empty()
                            && next_cursor.is_none()
                    }
                    && valid_human_page(diagnostics, status, degraded_reasons, items, next_cursor)
                    && items.windows(2).all(|pair| rank(&pair[0]) < rank(&pair[1]))
                    && items
                        .iter()
                        .map(|item| &item.stable_key)
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        == items.len()
                    && next_cursor.as_ref().is_none_or(|raw| {
                        raw.len() <= 2048
                            && serde_json::from_str::<MemoryBrowseCursor>(raw).is_ok_and(|cursor| {
                                cursor.validate_for(query).is_ok()
                                    && cursor.frontier == *frontier
                                    && items.last().is_some_and(|last| {
                                        last.stable_key == cursor.row_id
                                            && last.source_event_seq == cursor.source_event_seq
                                            && last.native_event_time_us == cursor.event_time_us
                                    })
                            })
                    })
            }
            Self::Snapshot {
                diagnostics,
                status,
                degraded_reasons,
                items,
                next_cursor,
                ..
            } => {
                valid_human_page(diagnostics, status, degraded_reasons, items, next_cursor)
                    && items
                        .windows(2)
                        .all(|pair| pair[0].stable_key < pair[1].stable_key)
            }
            Self::ProposalReview {
                frontier,
                stable_key,
                content_state,
                restricted_proposal,
                review,
                proposal_base,
                confirmation_digest,
                web_accept_available: available,
                web_support_repair: support_repair,
                web_disposition_available: can_dispose,
                web_edit_available: can_edit,
                atom_edit_preview,
                procedure_edit_preview,
                core_anchor,
            } => {
                let Some(review) = review.as_deref() else {
                    let selection = match (
                        stable_key.as_deref(),
                        restricted_proposal.as_deref(),
                        content_state,
                    ) {
                        (None, None, HumanContentState::Missing) => true,
                        (
                            Some(key),
                            Some(summary),
                            HumanContentState::AccessDenied | HumanContentState::Unavailable,
                        ) => valid_ref(key) && summary.validate(),
                        _ => false,
                    };
                    return selection
                        && proposal_base.is_none()
                        && confirmation_digest.is_none()
                        && core_anchor.is_none()
                        && atom_edit_preview.is_none()
                        && procedure_edit_preview.is_none()
                        && !available
                        && !support_repair
                        && !can_dispose
                        && !can_edit;
                };
                let proposal = &review.proposal;
                let base = proposal_base.as_deref();
                stable_key.as_deref().is_some_and(valid_ref)
                    && *content_state == HumanContentState::Ready
                    && restricted_proposal.is_none()
                    && review.validate()
                    && base.is_none_or(|value| {
                        value.matches_proposal_base(proposal.base_revision_id, proposal.target_id)
                    })
                    && (!can_dispose || web_disposition_available(review, base))
                    && (!support_repair
                        || *available
                            && !can_edit
                            && (proposal.atom_support_replacement().is_some()
                                || proposal.procedure_support_replacement().is_some()))
                    && (!can_edit
                        || review.plain_accept_eligible
                            && review.reauthorization.is_none()
                            && (WebAtomEdit::available(proposal)
                                || WebProcedureEdit::draft(proposal).is_some()))
                    && atom_edit_preview.as_deref().is_none_or(|draft| {
                        let value = &draft.value;
                        let edit = Box::new(WebAtomEdit {
                            text: value.text.clone(),
                            subject: value.subject.clone(),
                            predicate: value.predicate.clone(),
                            object: value.object.clone(),
                        });
                        *can_edit
                            && !available
                            && !can_dispose
                            && edit.edited_draft(proposal).as_ref() == Some(draft)
                            && WebAcceptanceIntent::for_atom_edit(proposal, *frontier, edit)
                                .is_some_and(|intent| {
                                    confirmation_digest.as_deref()
                                        == Some(intent.digest_hex().as_str())
                                })
                    })
                    && procedure_edit_preview.as_deref().is_none_or(|preview| {
                        let edit = WebProcedureEdit::from_draft(&preview.draft);
                        *can_edit
                            && !available
                            && !can_dispose
                            && atom_edit_preview.is_none()
                            && edit.edited_draft(proposal).as_ref() == Some(&preview.draft)
                            && WebAcceptanceIntent::procedure_edit_digest(
                                proposal,
                                *frontier,
                                &edit,
                                &preview.coverage,
                            )
                            .is_some_and(|digest| {
                                confirmation_digest.as_deref()
                                    == Some(evertrace_domain::evidence::hex(&digest).as_str())
                            })
                    })
                    && core_anchor
                        .as_deref()
                        .is_none_or(HumanSemanticDetail::validate)
                    && (!available
                        || confirmation_digest.as_deref().is_some_and(|digest| {
                            (core_anchor_matches(review, core_anchor.as_deref())
                                && review_intent(review, base, *frontier)
                                    .is_some_and(|intent| intent.digest_hex() == digest))
                                || WebAcceptanceIntent::core_conflict_digest(proposal, *frontier)
                                    .is_some_and(|expected| {
                                        evertrace_domain::evidence::hex(&expected) == digest
                                    })
                        }))
                    && confirmation_digest.as_deref().is_none_or(valid_hex)
                    && (confirmation_digest.is_some() == proposal.status.is_open())
            }
            Self::ProposalCreationScope { .. } | Self::MarkNewAttemptAvailability { .. } => true,
            Self::NegativeReviewEvidence { review } => review.as_ref().is_none_or(|review| {
                (review.status == ProcedureNegativeReviewStatus::Pending || review.choices.is_empty())
                    && review.choices.windows(2).all(|pair| pair[0].decision < pair[1].decision)
                    && review.choices.iter().all(|choice| {
                        (1..=64).contains(&choice.result_revisions.len())
                            && choice.result_revisions.windows(2).all(|pair| pair[0] < pair[1])
                    })
            }),
            Self::CompetingChoices { selection } => selection.as_ref().is_none_or(HumanCompetingDetail::validate),
            Self::SupportActionEligibility { replace, deprecate } => !*deprecate || *replace,
            Self::Action { result } => result.validate(),
            Self::Diagnostics {
                diagnostics,
                registered_hosts,
                ..
            } => {
                diagnostics.validate()
                    && registered_hosts.len() <= 16
                    && registered_hosts.iter().all(|host| {
                        valid_ref(&host.host_id)
                            && !host.label.is_empty()
                            && host.label.len() <= 128
                            && !host.label.chars().any(char::is_control)
                    })
            }
            Self::RepositoryAccessOverview { items, .. } => {
                items.len() <= usize::from(HUMAN_PAGE_LIMIT)
                    && items.iter().all(|item| {
                        item.repository_revision > 0
                            && item.display_name.as_deref().is_none_or(valid_short_label)
                            && item.worktrees.len() <= 64
                            && item.worktrees.iter().all(|wt| {
                                wt.worktree_revision > 0
                                    && wt.label.as_deref().is_none_or(valid_short_label)
                            })
                            && item.latest_inventory_refs.len() <= 8
                            && item.active_inventory_jobs.len() <= 64
                    })
            }
            Self::ForgetPreview {
                preview,
                current_revision_ref,
                ..
            } => {
                preview.as_deref().is_none_or(HumanForgetPreview::validate)
                    && current_revision_ref.as_deref().is_none_or(valid_ref)
            }
            Self::RepositoryPurgePreview {
                preview,
                current_revision_ref,
                ..
            } => {
                preview
                    .as_deref()
                    .is_none_or(HumanRepositoryPurgePreview::validate)
                    && current_revision_ref.as_deref().is_none_or(valid_ref)
            }
            Self::ExportDownload { result } => result.validate(),
            Self::WebManagementOutcome { result } => result.validate(),
            Self::Conflict {
                current_revision_ref,
                ..
            } => current_revision_ref.as_deref().is_none_or(valid_ref),
        }
    }
}

#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum HumanSemanticContent {
    Digest(Box<evertrace_domain::semantic::SemanticDigest>),
    Atom(Box<evertrace_domain::semantic::Atom>),
    Procedure(Box<evertrace_domain::procedure::ProcedureRevision>),
    CoreMembership(Box<evertrace_domain::semantic::CoreMembership>),
}

pub use evertrace_domain::query::HumanContentState;

#[derive(Clone, Debug, serde::Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanMemoryPreview {
    pub state: HumanContentState,
    pub title: Option<String>,
    pub excerpt: Option<String>,
    pub origin: Option<evertrace_domain::query::MemorySummaryOrigin>,
    pub truncated: bool,
}
impl HumanMemoryPreview {
    fn validate(&self) -> bool {
        if self.state == HumanContentState::Ready {
            self.title.as_ref().is_none_or(|value| {
                !value.trim().is_empty()
                    && value.len() <= 512
                    && !value.chars().any(char::is_control)
            }) && (self.title.is_some() || self.excerpt.is_some())
                && self
                    .excerpt
                    .as_ref()
                    .is_none_or(|value| !value.is_empty() && value.len() <= 1024)
                && self.origin.is_some()
        } else {
            self.title.is_none()
                && self.excerpt.is_none()
                && self.origin.is_none()
                && !self.truncated
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSemanticDetail {
    pub object_ref: Option<String>,
    pub revision_ref: Option<String>,
    pub state: HumanContentState,
    pub preview: Option<String>,
    pub original_bytes: u64,
    pub content: Option<HumanSemanticContent>,
}

impl HumanSemanticDetail {
    fn validate(&self) -> bool {
        if self
            .preview
            .as_ref()
            .is_some_and(|text| text.chars().count() > 160)
            || self
                .object_ref
                .iter()
                .chain(self.revision_ref.iter())
                .any(|reference| reference.is_empty() || reference.len() > 4096)
        {
            return false;
        }
        let Some(content) = &self.content else {
            return self.state != HumanContentState::Ready
                && if self.state == HumanContentState::TooLarge {
                    self.original_bytes > 32 * 1024
                } else {
                    self.preview.is_none() && self.original_bytes == 0
                };
        };
        if self.state != HumanContentState::Ready {
            return false;
        }
        let valid_identity = match content {
            HumanSemanticContent::Digest(value) => {
                value.validate().is_ok()
                    && self.object_ref.as_deref()
                        == Some(value.semantic_digest_id.to_string().as_str())
                    && self.revision_ref == self.object_ref
            }
            HumanSemanticContent::Atom(value) => {
                value.validate().is_ok()
                    && self.object_ref.as_deref() == Some(value.atom_id.to_string().as_str())
                    && self.revision_ref.as_deref() == Some(value.revision_id.to_string().as_str())
            }
            HumanSemanticContent::Procedure(value) => {
                value.validate().is_ok()
                    && self.object_ref.as_deref() == Some(value.procedure_id.to_string().as_str())
                    && self.revision_ref.as_deref() == Some(value.revision_id.to_string().as_str())
            }
            HumanSemanticContent::CoreMembership(value) => {
                value.validate().is_ok()
                    && self.object_ref.as_deref()
                        == Some(value.core_membership_id.to_string().as_str())
                    && self.revision_ref.as_deref()
                        == Some(value.membership_revision_id.to_string().as_str())
            }
        };
        valid_identity
            && serde_json::to_vec(content).is_ok_and(|bytes| {
                bytes.len() <= 32 * 1024 && bytes.len() as u64 == self.original_bytes
            })
    }
}

impl HumanProposalMetadata {
    fn validate(&self) -> bool {
        valid_hex(&self.fingerprint)
            && !self.source_cohort_refs.is_empty()
            && self.source_cohort_refs.len() <= 256
            && self
                .source_cohort_refs
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && self.source_cohort_refs.iter().all(|value| valid_ref(value))
    }
}

impl HumanProposalReview {
    fn validate(&self) -> bool {
        let proposal = &self.proposal;
        proposal.validate().is_ok()
            && self.capability_coverage.as_ref().is_none_or(|coverage| {
                coverage.validate() && matches!(proposal.payload, ProposalPayload::Procedure(_))
            })
            && (self.plain_accept_eligible
                == (self.reauthorization.is_none() && plain_accept_eligible(proposal))
                || self.plain_accept_eligible
                    && self.reauthorization.is_none()
                    && proposal.status.is_open()
                    && proposal.core_member_base().is_some())
            && (!self.merge_and_accept_eligible
                || proposal.target_kind == ProposalTargetKind::Atom
                    && proposal.operation == ProposalOperation::Merge
                    && proposal.status.is_open()
                    && proposal.eligibility != ProposalEligibility::AutoEligibleFull)
            && self.reauthorization.as_ref().is_none_or(|reference| {
                reference.deletion_generation > 0
                    && valid_ref(&reference.purge_job_audit_ref)
                    && !self.plain_accept_eligible
                    && proposal.operation == ProposalOperation::Create
                    && proposal.status.is_open()
                    && proposal.eligibility == ProposalEligibility::ManualRequired
            })
    }
}

impl HumanSemanticDetail {
    fn matches_proposal_base(
        &self,
        revision: Option<RevisionId>,
        target: Option<ProposalTargetId>,
    ) -> bool {
        if !self.validate()
            || !revision
                .is_some_and(|id| self.revision_ref.as_deref() == Some(id.to_string().as_str()))
        {
            return false;
        }
        let Some(object) = &self.object_ref else {
            return true;
        };
        match target {
            Some(ProposalTargetId::Atom(id)) => {
                object == &id.to_string()
                    && self
                        .content
                        .as_ref()
                        .is_none_or(|value| matches!(value, HumanSemanticContent::Atom(_)))
            }
            Some(ProposalTargetId::Procedure(id)) => {
                object == &id.to_string()
                    && self
                        .content
                        .as_ref()
                        .is_none_or(|value| matches!(value, HumanSemanticContent::Procedure(_)))
            }
            Some(ProposalTargetId::CoreMembership(id)) => {
                object == &id.to_string()
                    && self.content.as_ref().is_none_or(|value| {
                        matches!(value, HumanSemanticContent::CoreMembership(_))
                    })
            }
            None => false,
        }
    }
}

impl HumanSnapshotItem {
    fn validate(&self) -> bool {
        if !self.reading_preview.as_ref().is_none_or(|preview| {
            preview.validate()
                && matches!(
                    self.object_kind.as_str(),
                    "semantic_digest"
                        | "atom_revision"
                        | "procedure_revision"
                        | "core_membership"
                        | "revision_proposal_revision"
                        | "work_episode"
                )
        }) {
            return false;
        }
        self.semantic_detail.as_ref().is_none_or(|detail| {
            detail.validate()
                && detail.object_ref == self.object_ref
                && detail.revision_ref == self.revision_ref
                && detail.content.as_ref().is_none_or(|content| match content {
                    HumanSemanticContent::Digest(_) => self.object_kind == "semantic_digest",
                    HumanSemanticContent::Atom(_) => self.object_kind == "atom_revision",
                    HumanSemanticContent::Procedure(_) => self.object_kind == "procedure_revision",
                    HumanSemanticContent::CoreMembership(_) => {
                        self.object_kind == "core_membership"
                    }
                })
        }) && self.proposal_base.as_ref().is_none_or(|detail| {
            self.proposal.as_ref().is_some_and(|proposal| {
                detail.matches_proposal_base(proposal.base_revision_id, proposal.target_id)
            })
        }) && ((self.item_kind == HumanItemKind::RevisionProposal) == self.proposal.is_some())
            && ((self.category == HumanItemCategory::NegativeReview)
                == self.negative_review.is_some())
            && self.proposal.as_ref().is_none_or(|proposal| {
                proposal.validate()
                    && self.object_ref.as_deref() == Some(proposal.proposal_id.to_string().as_str())
                    && self.revision_ref.as_deref()
                        == Some(proposal.current_revision_id.to_string().as_str())
            })
            && self.proposal_review.as_ref().is_none_or(|review| {
                let Some(summary) = self.proposal.as_ref() else {
                    return false;
                };
                let proposal = &review.proposal;
                review.validate()
                    && proposal.proposal_id == summary.proposal_id
                    && proposal.proposal_revision_id == summary.current_revision_id
                    && evertrace_domain::evidence::hex(&proposal.fingerprint) == summary.fingerprint
                    && proposal.target_kind == summary.target_kind
                    && proposal.target_id == summary.target_id
                    && proposal.operation == summary.operation
                    && proposal.base_revision_id == summary.base_revision_id
                    && proposal.source_cohort_refs == summary.source_cohort_refs
                    && proposal.eligibility == summary.eligibility
                    && proposal.status == summary.status
            })
            && self
                .support_detail
                .as_ref()
                .is_none_or(|detail| detail.validate(self))
            && self.competing_detail.as_ref().is_none_or(|detail| {
                self.category == HumanItemCategory::CompetingResolution
                    && self.object_kind == "competing_attempt_group"
                    && self.revision_ref.as_deref()
                        == Some(detail.expected_group_revision_id.to_string().as_str())
                    && detail.validate()
            })
            && self.forget_preview.as_ref().is_none_or(|preview| {
                preview.deletion_generation > 0
                    && !preview.exact_revision_ids.is_empty()
                    && preview.exact_revision_ids.len() <= 256
                    && preview
                        .exact_revision_ids
                        .windows(2)
                        .all(|pair| pair[0] < pair[1])
                    && preview
                        .exact_revision_ids
                        .binary_search(&preview.current_revision_id)
                        .is_ok()
                    && self.revision_ref.as_deref()
                        == Some(preview.current_revision_id.to_string().as_str())
                    && self.object_ref.as_deref() == Some(preview.target.object_ref().as_str())
            })
            && self
                .repository_purge_preview
                .as_ref()
                .is_none_or(|preview| {
                    preview.repository_revision > 0
                        && preview.deletion_generation > 0
                        && self.object_kind == "repository"
                        && self.object_ref.as_deref()
                            == Some(preview.repository_id.to_string().as_str())
                        && self.revision_ref.as_deref()
                            == Some(
                                format!(
                                    "{}@{}",
                                    preview.repository_id, preview.repository_revision
                                )
                                .as_str(),
                            )
                })
            && self.negative_review.as_ref().is_none_or(|review| {
                self.revision_ref.as_deref()
                    == Some(review.current_review_revision_id.to_string().as_str())
                    && (!matches!(
                        review.status,
                        ProcedureNegativeReviewStatus::Upheld
                            | ProcedureNegativeReviewStatus::Dismissed
                            | ProcedureNegativeReviewStatus::Superseded
                    ) || review.available_decisions.is_empty())
                    && review.available_decisions.len() <= 4
                    && review
                        .available_decisions
                        .windows(2)
                        .all(|pair| pair[0] < pair[1])
            })
            && self
                .system_detail
                .as_ref()
                .is_none_or(|detail| detail.validate(self))
            && valid_ref(&self.stable_key)
            && valid_short(&self.object_kind)
            && self.source_event_seq > 0
            && family_matches_class(self.row_class, self.family)
            && category_matches(self)
            && [
                self.object_ref.as_deref(),
                self.revision_ref.as_deref(),
                self.lifecycle.as_deref(),
                self.epistemic.as_deref(),
                self.authority.as_deref(),
                self.publication_state.as_deref(),
                self.support_state.as_deref(),
                self.scope_ref.as_deref(),
            ]
            .into_iter()
            .flatten()
            .all(valid_ref)
    }
}

fn plain_accept_eligible(proposal: &RevisionProposal) -> bool {
    proposal.status.is_open()
        && proposal.eligibility != ProposalEligibility::AutoEligibleFull
        && match &proposal.payload {
            ProposalPayload::Atom(payload) => matches!(
                payload.as_ref(),
                AtomProposalPayload::Create { .. }
                    | AtomProposalPayload::Replace { .. }
                    | AtomProposalPayload::Deprecate { .. }
                    | AtomProposalPayload::Reclassify { .. }
            ),
            ProposalPayload::Procedure(payload) => matches!(
                payload.as_ref(),
                ProcedureProposalPayload::Create { .. } | ProcedureProposalPayload::Replace { .. }
            ),
            ProposalPayload::CoreMembership(payload) => matches!(
                payload.as_ref(),
                CoreMembershipProposalPayload::Create { .. }
            ),
            ProposalPayload::ReservedTarget { .. } => false,
        }
}

impl HumanSupportDetail {
    fn validate(&self, item: &HumanSnapshotItem) -> bool {
        let sorted_unique = |values: &[RevisionId]| values.windows(2).all(|pair| pair[0] < pair[1]);
        let mut classified = self.surviving_support_refs.clone();
        classified.extend(&self.invalid_or_missing_refs);
        classified.sort();
        let support_sufficient = self.surviving_support_refs.len()
            >= usize::from(self.threshold.minimum_surviving_support);
        let state_consistent = match self.state {
            GlobalSupportState::Valid => {
                support_sufficient
                    && self.provenance_degraded == !self.invalid_or_missing_refs.is_empty()
            }
            GlobalSupportState::Insufficient => !support_sufficient,
            GlobalSupportState::Invalidated => self.threshold.require_authorization,
            GlobalSupportState::RevalidationPending => true,
        };
        item.row_class == HumanRowClass::Object
            && item.family == HumanObjectFamily::Atom
            && matches!(
                item.category,
                HumanItemCategory::Support | HumanItemCategory::Semantic
            )
            && item.object_kind == "global_support_validation"
            && item.lifecycle.as_deref()
                == Some(match self.state {
                    GlobalSupportState::Valid => "valid",
                    GlobalSupportState::RevalidationPending => "revalidation_pending",
                    GlobalSupportState::Insufficient => "insufficient",
                    GlobalSupportState::Invalidated => "invalidated",
                })
            && item.object_ref.as_deref()
                == Some(self.support_contract_revision_id.to_string().as_str())
            && item.revision_ref.as_deref()
                == Some(self.validation_revision_id.to_string().as_str())
            && valid_ref(&self.successor_ref)
            && self.dependency_generation > 0
            && self.threshold.validate().is_ok()
            && !self.support_revision_refs.is_empty()
            && self.support_revision_refs.len() <= 256
            && self.authorization_revision_refs.len() <= 256
            && self.surviving_support_refs.len() <= 256
            && self.invalid_or_missing_refs.len() <= 256
            && self.trigger_refs.len() <= 256
            && sorted_unique(&self.support_revision_refs)
            && sorted_unique(&self.authorization_revision_refs)
            && sorted_unique(&self.surviving_support_refs)
            && sorted_unique(&self.invalid_or_missing_refs)
            && self.trigger_refs.windows(2).all(|pair| pair[0] < pair[1])
            && self.trigger_refs.iter().all(|value| valid_ref(value))
            && usize::from(self.threshold.minimum_surviving_support)
                <= self.support_revision_refs.len()
            && (!self.threshold.require_authorization
                || !self.authorization_revision_refs.is_empty())
            && state_consistent
            && self.surviving_support_refs.iter().all(|reference| {
                self.support_revision_refs.contains(reference)
                    && !self.invalid_or_missing_refs.contains(reference)
            })
            && self
                .invalid_or_missing_refs
                .iter()
                .all(|reference| self.support_revision_refs.contains(reference))
            && (self.state == GlobalSupportState::RevalidationPending
                || classified == self.support_revision_refs)
            && self.initial_replacement_payload.as_ref().is_none_or(|payload| {
                self.state != GlobalSupportState::Valid
                    && (matches!(
                        payload.as_ref(),
                        ProposalPayload::Atom(value)
                            if matches!(value.as_ref(), AtomProposalPayload::Replace { .. })
                    ) || matches!(
                        payload.as_ref(),
                        ProposalPayload::Procedure(value)
                            if matches!(value.as_ref(), ProcedureProposalPayload::Replace { .. })
                    ))
            })
            && (!self.deprecate_available
                || self.state != GlobalSupportState::Valid
                    && matches!(
                        self.initial_replacement_payload.as_deref(),
                        Some(ProposalPayload::Atom(payload))
                            if matches!(payload.as_ref(), AtomProposalPayload::Replace { .. })
                    ))
    }
}

impl HumanSystemDetail {
    fn validate(&self, item: &HumanSnapshotItem) -> bool {
        if matches!(self, Self::Job { .. } | Self::Config { .. })
            && (item.row_class != HumanRowClass::Runtime
                || item.family != HumanObjectFamily::Runtime
                || item.category != HumanItemCategory::Runtime
                || item.object_kind != "runtime_event"
                || item.object_ref.is_some()
                || item.revision_ref.is_some())
        {
            return false;
        }
        match self {
            Self::Repository {
                repository_id,
                repository_revision,
                ..
            } => {
                item.object_kind == "repository"
                    && *repository_revision > 0
                    && item.object_ref.as_deref() == Some(repository_id.to_string().as_str())
            }
            Self::CapabilityInventory {
                job_id,
                repository_id: _,
                repository_revision,
                worktree_id: _,
                cwd,
                state,
                source_count,
                signature_count,
                unobserved_source_count,
                unknown_contract_count,
                asset_names,
            } => {
                item.object_kind == "capability_inventory"
                    && *repository_revision > 0
                    && item.object_ref.as_deref() == Some(job_id.to_string().as_str())
                    && cwd.starts_with('/')
                    && cwd.len() <= 4096
                    && !cwd.chars().any(char::is_control)
                    && matches!(
                        state.as_str(),
                        "recorded"
                            | "ready"
                            | "stale"
                            | "disabled"
                            | "revoked"
                            | "purged"
                            | "unobserved"
                    )
                    && asset_names.len() <= 16
                    && asset_names.iter().all(|name| valid_short(name))
                    && (state == "ready"
                        || source_count.is_none()
                            && signature_count.is_none()
                            && unobserved_source_count.is_none()
                            && unknown_contract_count.is_none()
                            && asset_names.is_empty())
            }
            Self::Job { detail } => {
                let HumanJobDetail {
                    job_id,
                    target_revision,
                    target_generation,
                    job_kind,
                    algorithm_revision,
                    model_id,
                    state,
                    attempt,
                    backoff_until_us,
                    lease_until_us,
                    budget,
                    terminal_reason,
                    terminal_result_ref,
                    backup_summary,
                    gc_summary,
                    ..
                } = detail.as_ref();
                let terminal = terminal_reason.is_some();
                item.stable_key == format!("runtime:job:{job_id}")
                    && [
                        target_revision.as_str(),
                        job_kind.as_str(),
                        algorithm_revision.as_str(),
                    ]
                    .into_iter()
                    .all(valid_ref)
                    && model_id.as_deref().is_none_or(valid_ref)
                    && terminal_result_ref.as_deref().is_none_or(valid_ref)
                    && *target_generation > 0
                    && *attempt > 0
                    && backoff_until_us.is_none_or(|value| value >= 0)
                    && lease_until_us.is_none_or(|value| value > 0)
                    && (*state == HumanJobState::Leased) == lease_until_us.is_some()
                    && matches!(state, HumanJobState::Queued | HumanJobState::Leased) != terminal
                    && (*state == HumanJobState::Succeeded)
                        == (*terminal_reason == Some(HumanJobTerminalReason::Completed))
                    && (*state == HumanJobState::Failed)
                        == terminal_reason
                            .is_some_and(|reason| reason != HumanJobTerminalReason::Completed)
                    && (terminal_result_ref.is_none() || terminal)
                    && backup_summary.as_ref().is_none_or(|summary| {
                        *state == HumanJobState::Succeeded
                            && *terminal_reason == Some(HumanJobTerminalReason::Completed)
                            && match summary.validation_result {
                                HumanBackupValidationResult::VerifiedBeforePublish => {
                                    job_kind == "quiesced_backup_create_v1"
                                }
                                HumanBackupValidationResult::VerifyJobPassed => {
                                    job_kind == "quiesced_backup_verify_v1"
                                }
                            }
                            && summary.validate()
                    })
                    && budget.validate()
                    && gc_summary.as_ref().is_none_or(|summary| {
                        job_kind == "two_pass_gc_v1"
                            && valid_hex(&summary.checksum)
                            && summary.mark_watermark <= summary.sweep_watermark
                            && summary.marked_candidates <= summary.examined_files
                            && summary.examined_files <= budget.max_items
                            && summary.deleted_count <= summary.marked_candidates
                            && summary.unknown_count <= summary.marked_candidates
                            && summary
                                .deleted_count
                                .checked_add(summary.unknown_count)
                                .is_some_and(|count| count <= summary.marked_candidates)
                            && summary.conservative_prune.len() <= 4
                            && summary.conservative_prune.iter().all(|result| {
                                valid_short(&result.table)
                                    && result.bytes_removed.is_some()
                                        == result.old_versions.is_some()
                            })
                            && (*state != HumanJobState::Succeeded
                                || (summary.unknown_count == 0
                                    && summary.conservative_prune.len() == 4
                                    && summary
                                        .conservative_prune
                                        .iter()
                                        .all(|result| result.bytes_removed.is_some())))
                    })
            }
            Self::SessionImport {
                session_id,
                source_instance_id,
                body_state,
                access,
                workspace,
                repository_read_restrictions,
            } => {
                valid_ref(session_id)
                    && repository_read_restrictions.as_ref().is_none_or(|ids| {
                        ids.len() <= 16 && ids.windows(2).all(|pair| pair[0] < pair[1])
                    })
                    && valid_ref(source_instance_id)
                    && item.object_kind == "session_import_current"
                    && matches!(
                        body_state.as_str(),
                        "NotImported"
                            | "Queued"
                            | "Importing"
                            | "Imported"
                            | "BlockedUntrusted"
                            | "BlockedUnapproved"
                            | "BlockedScopeUnresolved"
                            | "Partial"
                            | "Failed"
                            | "SourceReplaced"
                    )
                    && matches!(access.as_str(), "None" | "Approved" | "Revoked")
                    && matches!(
                        workspace.as_str(),
                        "Repository" | "NonRepository" | "Ambiguous" | "Unavailable"
                    )
            }
            Self::Config {
                config_version,
                reload,
                ..
            } => {
                *config_version > 0
                    && match item.stable_key.as_str() {
                        "runtime:config:current" => reload.as_ref().is_none_or(|detail| {
                            detail.outcome == ConfigReloadOutcome::Applied && detail.validate()
                        }),
                        "runtime:config:attempt" => {
                            reload.as_ref().is_some_and(ConfigReloadAudit::validate)
                        }
                        _ => false,
                    }
            }
        }
    }
}

impl HumanJobBudget {
    fn validate(&self) -> bool {
        self.max_items > 0
            && self.max_wall_time_ms > 0
            && self.max_bytes != Some(0)
            && self.max_input_tokens != Some(0)
            && self.max_output_tokens != Some(0)
            && self.max_calls != Some(0)
    }
}

impl HumanBackupSummary {
    fn validate(&self) -> bool {
        let legacy = match (self.journal.version, self.objects.version) {
            (None, None) => false,
            (Some(journal), Some(objects)) if journal > 0 && objects > 0 => true,
            _ => return false,
        };
        self.frontier > 0
            && self.journal.frontier == self.frontier
            && self.objects.frontier > 0
            && self.objects.frontier <= self.frontier
            && (legacy || self.objects.frontier == self.frontier)
            && self.compiler_watermark == self.objects.frontier
            && match (&self.relations, &self.search) {
                (None, None) => self.index_generation == 0,
                (Some(relations), Some(search)) => {
                    (if legacy {
                        relations.version.is_some_and(|version| version > 0)
                    } else {
                        relations.version.is_none()
                    }) && relations.frontier <= self.frontier
                        && search.version.is_some_and(|version| version > 0)
                        && search.frontier <= self.frontier
                        && self.index_generation > 0
                }
                _ => false,
            }
            && self.effective_config_hash != [0; 32]
            && self.runtime_generation > 0
            && match self.hook_current_generation {
                Some(generation) => {
                    generation > 0
                        && self.hook_retained_generations.contains(&generation)
                        && !self.hook_retained_generations.is_empty()
                        && self.hook_retained_generations.len() <= 4096
                        && self
                            .hook_retained_generations
                            .windows(2)
                            .all(|pair| pair[0] < pair[1])
                        && usize::try_from(self.session_pinned_hook_artifact_count)
                            .is_ok_and(|count| count <= self.hook_retained_generations.len())
                        && self.session_pinned_hook_artifact_count <= self.hook_pin_count
                }
                None => {
                    self.hook_retained_generations.is_empty()
                        && self.hook_pin_count == 0
                        && self.session_pinned_hook_artifact_count == 0
                }
            }
            && self.file_count > 0
            && self.total_bytes > 0
            && self.required_space_bytes <= self.available_space_bytes_at_preflight
    }
}

fn family_matches_class(row_class: HumanRowClass, family: HumanObjectFamily) -> bool {
    match row_class {
        HumanRowClass::Object => !matches!(
            family,
            HumanObjectFamily::Runtime | HumanObjectFamily::Projection
        ),
        HumanRowClass::Runtime => family == HumanObjectFamily::Runtime,
        HumanRowClass::Projection => family == HumanObjectFamily::Projection,
    }
}

fn valid_human_page(
    diagnostics: &Option<Box<HumanDiagnostics>>,
    status: &HumanSnapshotStatus,
    reasons: &[HumanDegradedReason],
    items: &[HumanSnapshotItem],
    next: &Option<String>,
) -> bool {
    ((matches!(status, HumanSnapshotStatus::Ready) && reasons.is_empty())
        || (matches!(status, HumanSnapshotStatus::Degraded) && !reasons.is_empty()))
        && reasons.windows(2).all(|pair| pair[0] < pair[1])
        && items.len() <= usize::from(HUMAN_PAGE_LIMIT)
        && items.iter().all(HumanSnapshotItem::validate)
        && next.as_deref().is_none_or(valid_ref)
        && diagnostics.as_ref().is_none_or(|value| value.validate())
}

fn category_matches(item: &HumanSnapshotItem) -> bool {
    use HumanItemCategory as Category;
    match item.category {
        Category::Proposal => {
            item.item_kind == HumanItemKind::RevisionProposal
                && item.object_kind == "revision_proposal_revision"
        }
        Category::ProposalRevision => {
            item.item_kind == HumanItemKind::Generic
                && item.object_kind == "revision_proposal_revision"
        }
        Category::Support => matches!(
            item.object_kind.as_str(),
            "global_support_contract" | "global_support_validation"
        ),
        Category::NegativeReview => matches!(
            item.object_kind.as_str(),
            "procedure_negative_evidence" | "procedure_negative_review"
        ),
        Category::SegmentationCorrection => item.object_kind == "work_episode",
        Category::RecoveryCorrection => item.object_kind == "recovery_capture_request_revision",
        Category::Assignment => item.object_kind == "work_binding",
        Category::CompetingResolution => item.object_kind == "competing_attempt_group",
        Category::AttemptResume => item.object_kind == "attempt",
        Category::LaneLifecycle => item.object_kind == "execution_lane",
        Category::CaptureIntegrity => item.object_kind == "capture_receipt",
        Category::WorktreeLineage => item.object_kind == "worktree_transition",
        Category::ReviewHold => item.publication_state.as_deref() == Some("review_hold"),
        Category::Repository => matches!(
            item.object_kind.as_str(),
            "repository"
                | "worktree"
                | "worktree_snapshot"
                | "worktree_transition"
                | "integration_event"
        ),
        Category::Research => matches!(
            item.object_kind.as_str(),
            "experiment_run" | "result_evidence" | "work_artifact"
        ),
        Category::RecoveryEvidence => matches!(
            item.object_kind.as_str(),
            "recovery_capture_request_revision"
                | "recovery_bundle"
                | "recovery_application_revision"
        ),
        Category::SessionImport => item.object_kind == "session_import_current",
        Category::SemanticDerivation => item.object_kind == "semantic_derivation_run",
        Category::Runtime => item.row_class == HumanRowClass::Runtime,
        Category::Projection => item.row_class == HumanRowClass::Projection,
        Category::Evidence => item.family == HumanObjectFamily::Evidence,
        Category::Work => item.family == HumanObjectFamily::Work,
        Category::Semantic => item.family == HumanObjectFamily::Atom,
        Category::Procedure => item.family == HumanObjectFamily::Procedure,
    }
}

impl HumanActionResult {
    fn validate(&self) -> bool {
        let refs_valid = [
            self.current_revision_ref.as_deref(),
            self.audit_event_ref.as_deref(),
            self.reason.as_deref(),
        ]
        .into_iter()
        .flatten()
        .all(valid_ref);
        refs_valid
            && match self.status {
                HumanActionStatus::Applied => {
                    self.current_revision_ref.is_some()
                        && self.audit_event_ref.is_some()
                        && self.reason.is_none()
                }
                HumanActionStatus::NoDelta => {
                    self.current_revision_ref.is_some()
                        && self.audit_event_ref.is_none()
                        && self.reason.is_none()
                }
                HumanActionStatus::Conflict => {
                    self.audit_event_ref.is_none() && self.reason.is_some()
                }
                HumanActionStatus::Unavailable => {
                    self.audit_event_ref.is_none() && self.reason.is_some()
                }
                HumanActionStatus::Unknown => {
                    self.current_revision_ref.is_none()
                        && self.audit_event_ref.is_none()
                        && self.reason.is_none()
                }
            }
    }
}

fn valid_short(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

fn valid_ref(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn valid_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_short_label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

fn valid_export_id_ref(value: &str) -> bool {
    let Some(raw) = value.strip_prefix("export-") else {
        return false;
    };
    raw.parse::<RequestId>()
        .is_ok_and(|parsed| parsed.to_string() == raw)
}

fn valid_export_file_ref(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_digit() || !bytes[1].is_ascii_digit() {
        return false;
    }
    let Ok(index) = name[..2].parse::<usize>() else {
        return false;
    };
    (1..=64).contains(&index) && matches!(&name[2..], "-object.md" | "-protected.bin")
}

impl HumanForgetPreview {
    fn validate(&self) -> bool {
        self.deletion_generation > 0
            && !self.exact_revision_ids.is_empty()
            && self.exact_revision_ids.len() <= 256
            && self.exact_revision_ids.windows(2).all(|p| p[0] < p[1])
    }
}

impl HumanRepositoryPurgePreview {
    fn validate(&self) -> bool {
        self.repository_revision > 0 && self.deletion_generation > 0
    }
}

impl HumanExportDownloadResult {
    fn validate(&self) -> bool {
        valid_export_id_ref(&self.export_id)
            && self.files.len() <= 128
            && self
                .files
                .iter()
                .all(|entry| valid_export_file_ref(&entry.file_name))
            && self.file_name.as_deref().is_none_or(valid_export_file_ref)
            && self.data_base64.len() <= 380_000
    }
}

impl WebManagementOutcomeQuery {
    fn validate(&self) -> bool {
        match self {
            Self::SessionImport { session_id, action } => {
                !session_id.is_empty()
                    && session_id.len() <= 512
                    && !session_id.chars().any(char::is_control)
                    && matches!(action.as_str(), "queue_import" | "revoke_access")
            }
            Self::RepositoryAccess {
                expected_repository_revision,
                ..
            }
            | Self::PurgeRepository {
                expected_repository_revision,
                ..
            } => *expected_repository_revision > 0,
            Self::ForgetObject {
                expected_deletion_generation,
                ..
            } => *expected_deletion_generation > 0,
            Self::MaintenanceJob { job_kind } => {
                matches!(job_kind.as_str(), "create_backup" | "verify_backup" | "collect_garbage")
            }
            Self::Recovery { .. } | Self::ConfigReload => true,
        }
    }
}

impl WebManagementOutcomeResult {
    fn validate(&self) -> bool {
        matches!(self.status.as_str(), "applied" | "unknown")
            && self.current_revision_ref.as_deref().is_none_or(valid_ref)
            && self.audit_event_ref.as_deref().is_none_or(valid_ref)
            && self.reason.as_deref().is_none_or(valid_ref)
            && self.config_hash.as_deref().is_none_or(valid_hex)
    }
}
/// Current process-local observation, never a capability grant or durable audit.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostCanaryDiagnostic {
    pub scope: HostCanaryScope,
    pub status: HostCanaryStatus,
    pub native_delivery_observed: bool,
    pub mcp_claim_consumed: bool,
    pub capture_receipt_observed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualification: Option<HostCanaryQualification>,
}

/// Fixed display/check projection of the daemon's evaluated current report.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostCanaryQualification {
    pub hook_activation: CanaryHookActivation,
    pub mcp_binding: CanaryMcpBinding,
    pub mcp_mechanism: CanaryMcpMechanism,
    pub capture: CanaryGateQualification,
    pub recovery: CanaryGateQualification,
    pub active_search_due: CanaryGateQualification,
    pub strong_normalization: CanaryGateQualification,
    pub project_policy: CanaryGateQualification,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryHookActivation {
    Missing,
    PendingTrust,
    Active,
    Disabled,
    HashChanged,
    CanaryFailed,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryMcpBinding {
    Exact,
    ConnectionScoped,
    CwdOnly,
    Unavailable,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryMcpMechanism {
    DirectProtocol,
    HookStamped,
    ConnectionLease,
    Cwd,
    None,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryGateResult {
    Enabled,
    Disabled,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryGateReason {
    RequirementsSatisfied,
    MissingEvidence,
    EvidenceIntegrityFailed,
    ManifestInsufficient,
    SourceNotClosed,
    GapOrOutage,
    PairingIncomplete,
    SubagentTraceIncomplete,
    RecoveryNotFenced,
    RecoveryCanaryFailed,
    HookInactive,
    CueBoundaryUnavailable,
    SessionBindingUnproven,
    IdentityUnstable,
    CorrelationUnproven,
    PolicySurfaceUndeclared,
    PolicyNotLoaded,
    PolicyReadbackMismatch,
    PolicyRevoked,
    PolicyScopeUnresolved,
    TrustUnavailable,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryGateQualification {
    pub result: CanaryGateResult,
    pub reason: CanaryGateReason,
}

impl HostCanaryQualification {
    // Native source canaries prove normalization independently of an installed Hook/MCP round trip.
    fn observed_normalization_only(&self) -> bool {
        self.hook_activation == CanaryHookActivation::Missing
            && self.mcp_binding == CanaryMcpBinding::Unavailable
            && self.mcp_mechanism == CanaryMcpMechanism::None
            && self.strong_normalization.result == CanaryGateResult::Enabled
            && [
                &self.capture,
                &self.recovery,
                &self.active_search_due,
                &self.project_policy,
            ]
            .into_iter()
            .all(|gate| gate.result == CanaryGateResult::Disabled)
    }

    fn validate(&self) -> bool {
        [
            &self.capture,
            &self.recovery,
            &self.active_search_due,
            &self.strong_normalization,
            &self.project_policy,
        ]
        .into_iter()
        .all(|gate| {
            (gate.result == CanaryGateResult::Enabled)
                == (gate.reason == CanaryGateReason::RequirementsSatisfied)
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostCanaryScope {
    Installed,
    Candidate { check_id: String, generation: u64 },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostCanaryStatus {
    NotRun,
    Running,
    Unavailable,
    BudgetExceeded,
    EvidenceMissing,
    TimedOut,
    IdentityChanged,
    Interrupted,
    Observed,
}

impl HostCanaryDiagnostic {
    pub fn validate(&self) -> bool {
        self.qualification
            .as_ref()
            .is_none_or(HostCanaryQualification::validate)
            && (match &self.scope {
                HostCanaryScope::Installed => true,
                HostCanaryScope::Candidate {
                    check_id,
                    generation,
                } => *generation > 0 && check_id.parse::<evertrace_domain::ids::JobId>().is_ok(),
            })
            && (!self.capture_receipt_observed || self.native_delivery_observed)
            && match self.status {
                HostCanaryStatus::Observed => {
                    self.native_delivery_observed
                        && (self.mcp_claim_consumed
                            || matches!(self.scope, HostCanaryScope::Installed)
                                && !self.capture_receipt_observed
                                && self.qualification.as_ref().is_some_and(
                                    HostCanaryQualification::observed_normalization_only,
                                ))
                }
                HostCanaryStatus::EvidenceMissing => true,
                _ => {
                    !self.native_delivery_observed
                        && !self.mcp_claim_consumed
                        && !self.capture_receipt_observed
                }
            }
    }
}

#[cfg(test)]
mod human_backup_summary_tests {
    use super::*;

    fn summary(legacy: bool) -> HumanBackupSummary {
        HumanBackupSummary {
            frontier: 5,
            journal: HumanBackupTableState {
                version: legacy.then_some(3),
                frontier: 5,
            },
            objects: HumanBackupTableState {
                version: legacy.then_some(3),
                frontier: if legacy { 3 } else { 5 },
            },
            relations: Some(HumanBackupTableState {
                version: legacy.then_some(3),
                frontier: 4,
            }),
            search: Some(HumanBackupTableState {
                version: Some(3),
                frontier: 4,
            }),
            committed_source_watermark_count: 0,
            spool_source_watermark_count: 0,
            live_cas_count: 0,
            spool_cas_count: 0,
            spool_file_count: 0,
            spool_generation_count: 0,
            normal_spool_frame_count: 0,
            isolated_spool_frame_count: 0,
            emergency_gap_count: 0,
            quarantine_count: 0,
            runtime_outbox_watermark: 0,
            index_generation: 1,
            compiler_watermark: if legacy { 3 } else { 5 },
            effective_config_hash: [1; 32],
            runtime_generation: 1,
            hook_current_generation: None,
            hook_retained_generations: Vec::new(),
            hook_pin_count: 0,
            session_pinned_hook_artifact_count: 0,
            object_deletion_generation: 0,
            repository_purge_generation: 0,
            file_count: 1,
            total_bytes: 1,
            required_space_bytes: 1,
            available_space_bytes_at_preflight: 1,
            validation_result: HumanBackupValidationResult::VerifiedBeforePublish,
        }
    }

    fn response(summary: HumanBackupSummary) -> HumanGovernanceResponse {
        let job_id = JobId::new_v7();
        HumanGovernanceResponse::Snapshot {
            diagnostics: None,
            frontier: 1,
            status: HumanSnapshotStatus::Ready,
            degraded_reasons: Vec::new(),
            items: vec![HumanSnapshotItem {
                reading_preview: None,
                semantic_detail: None,
                proposal_base: None,
                item_kind: HumanItemKind::Generic,
                proposal: None,
                proposal_review: None,
                support_detail: None,
                competing_detail: None,
                forget_preview: None,
                repository_purge_preview: None,
                negative_review: None,
                system_detail: Some(HumanSystemDetail::Job {
                    detail: Box::new(HumanJobDetail {
                        native_history_cleanup_availability: None,
                        job_id,
                        target_revision: "revision:1".into(),
                        target_watermark: 1,
                        target_generation: 1,
                        job_kind: "quiesced_backup_create_v1".into(),
                        algorithm_revision: "algorithm:1".into(),
                        model_id: None,
                        priority: 0,
                        state: HumanJobState::Succeeded,
                        attempt: 1,
                        backoff_until_us: None,
                        lease_until_us: None,
                        config_hash: [1; 32],
                        budget: HumanJobBudget {
                            max_items: 1,
                            max_bytes: None,
                            max_input_tokens: None,
                            max_output_tokens: None,
                            max_calls: None,
                            max_wall_time_ms: 1,
                        },
                        terminal_reason: Some(HumanJobTerminalReason::Completed),
                        terminal_result_ref: Some("backup:1".into()),
                        backup_summary: Some(summary),
                        gc_summary: None,
                    }),
                }),
                stable_key: format!("runtime:job:{job_id}"),
                row_class: HumanRowClass::Runtime,
                family: HumanObjectFamily::Runtime,
                category: HumanItemCategory::Runtime,
                object_kind: "runtime_event".into(),
                object_ref: None,
                revision_ref: None,
                lifecycle: None,
                epistemic: None,
                authority: None,
                publication_state: None,
                support_state: None,
                scope_ref: None,
                native_event_time_us: None,
                source_event_seq: 1,
            }],
            next_cursor: None,
        }
    }

    #[test]
    fn human_response_accepts_supported_current_and_legacy_backup_shapes() {
        assert!(response(summary(false)).validate());
        assert!(response(summary(true)).validate());

        let mut mixed = summary(true);
        mixed.objects.version = None;
        assert!(!response(mixed).validate());
    }
}
