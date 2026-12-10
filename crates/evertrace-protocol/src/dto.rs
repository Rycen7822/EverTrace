use evertrace_domain::{
    ids::{AttemptId, JobId, ProcedureNegativeEvidenceId},
    procedure::{ProcedureDraft, ProcedureNegativeReviewStatus},
    purge::{ObjectDeletionTarget, ObjectReauthorizationRef},
    semantic::{
        AtomDraft, AtomProposalPayload, ProposalEligibility, ProposalOperation, ProposalPayload,
        ProposalStatus, ProposalTargetId, ProposalTargetKind,
    },
};
pub use evertrace_domain::{
    ids::{RequestId, RevisionProposalId},
    query::{ExactReadQuery, MetadataReadOutcome},
    revision::RevisionId,
    semantic::{
        HumanAtomCorrection, HumanAtomCreation, HumanCreationScope, RevisionProposal,
        WebAcceptanceIntent, WebAtomEdit, WebProcedureCoverage, WebProcedureEdit, WebProposalEdit,
    },
};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_SIZE: usize = 1_048_576;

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
    ReviewRecords {
        automatic: bool,
        expected_frontier: Option<u64>,
        after: Option<String>,
        limit: u16,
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
    WebNegativeReviewEvidence {
        negative_evidence_id: ProcedureNegativeEvidenceId,
        expected_frontier: u64,
    },
    WebMarkNewAttemptAvailability {
        expected_frontier: u64,
        expected_attempt_revision_id: RevisionId,
    },
    WebCompetingChoices {
        expected_frontier: u64,
        expected_group_revision_id: RevisionId,
    },
    WebSupportActionEligibility {
        expected_validation_revision_id: RevisionId,
        expected_frontier: u64,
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
pub enum RepositoryAccessAction {
    Disable,
    Enable,
    Rescan,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum VitalityWakeTarget {
    Atom {
        atom_id: evertrace_domain::ids::AtomId,
    },
    Procedure {
        procedure_id: evertrace_domain::ids::ProcedureId,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HumanActionRequest {
    WebCreateAtom {
        intent: Box<HumanAtomCreation>,
    },
    WebCreateProcedure {
        intent: Box<evertrace_domain::semantic::HumanProcedureSeed>,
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
    WebWakeMemory {
        target: VitalityWakeTarget,
    },
    WebMarkNewAttempt {
        expected_attempt_revision_id: RevisionId,
    },
    WebResolveCompeting {
        expected_group_revision_id: RevisionId,
        chosen_attempt_id: AttemptId,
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
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n & 63] as char
        } else {
            '='
        });
    }
    out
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
pub struct HumanCompetingDetail {
    pub expected_group_revision_id: RevisionId,
    pub eligible_attempt_ids: Vec<AttemptId>,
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
    Web,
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
    Export {
        result: HumanExportResult,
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
    let mut deprecated_atom_scope = None;
    let mut deprecated_procedure_scope = None;
    if let Some(revision) = review.proposal.base_revision_id {
        let base = base.filter(|base| base.state == HumanContentState::Ready)?;
        let matches_base = match base.content.as_ref() {
            Some(HumanSemanticContent::Procedure(base)) => {
                if review.proposal.operation == ProposalOperation::Deprecate {
                    deprecated_procedure_scope = Some(base.draft.scope);
                }
                base.revision_id == revision
                    && review.proposal.target_id
                        == Some(ProposalTargetId::Procedure(base.procedure_id))
            }
            Some(HumanSemanticContent::Atom(base)) => {
                if review.proposal.operation == ProposalOperation::Deprecate
                    && review.proposal.support_deprecation_validation().is_none()
                {
                    deprecated_atom_scope = Some(base.scope.clone());
                }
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
    if let Some(scope) = deprecated_atom_scope {
        return evertrace_domain::semantic::WebAcceptanceIntent::for_atom_deprecation(
            &review.proposal,
            frontier,
            scope,
        );
    }
    if let Some(scope) = deprecated_procedure_scope {
        return evertrace_domain::semantic::WebAcceptanceIntent::for_procedure_deprecation(
            &review.proposal,
            frontier,
            scope,
        );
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
                    | HumanActionRequest::WebCreateProcedure { .. }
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
                        | HumanActionRequest::WebWakeMemory { .. }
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
            Self::WebCreationScope {
                expected_frontier, ..
            }
            | Self::WebNegativeReviewEvidence {
                expected_frontier, ..
            }
            | Self::WebSupportActionEligibility {
                expected_frontier, ..
            }
            | Self::WebMarkNewAttemptAvailability {
                expected_frontier, ..
            }
            | Self::WebCompetingChoices {
                expected_frontier, ..
            } => *expected_frontier != 0,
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
            Self::WebCreateAtom { .. }
            | Self::WebCreateProcedure { .. }
            | Self::WebCorrectAtom { .. } => true,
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
            Self::WebNegativeRevision { .. }
            | Self::WebProcedureSuspend { .. }
            | Self::WebWakeMemory { .. }
            | Self::WebMarkNewAttempt { .. }
            | Self::WebResolveCompeting { .. } => true,
            Self::WebNegativeReview { decision, .. } => {
                *decision != NegativeReviewDecision::RequestRevision
            }
            Self::WebSupportReplace {
                support_revisions, ..
            } => valid_web_support_revisions(support_revisions),
            Self::WebSupportDeprecate { reason, .. } => valid_support_deprecation_reason(reason),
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
                            | "jobs_queued_primary"
                            | "jobs_queued_normalization"
                            | "jobs_leased"
                            | "jobs_failed_history"
                            | "background_scheduler"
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

fn valid_ref(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn valid_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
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
                matches!(
                    job_kind.as_str(),
                    "create_backup" | "verify_backup" | "collect_garbage"
                )
            }
            Self::Recovery { .. } | Self::ConfigReload => true,
        }
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Current process-local observation, never a capability grant or durable audit.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostCanaryDiagnostic {
    pub status: HostCanaryStatus,
    pub native_delivery_observed: bool,
    pub mcp_claim_consumed: bool,
    pub capture_receipt_observed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub simulated_local_smoke: bool,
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
    /// Proves only the observed delivery and binding mechanisms, never
    /// CaptureComplete, unique execution lanes, recovery, policy or @due.
    pub fn installed_path_observed(&self) -> bool {
        self.status == HostCanaryStatus::Observed
            && self.native_delivery_observed
            && self.mcp_claim_consumed
    }

    pub fn validate(&self) -> bool {
        (!self.capture_receipt_observed || self.native_delivery_observed)
            && match self.status {
                HostCanaryStatus::Observed => {
                    self.native_delivery_observed && self.mcp_claim_consumed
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
mod procedure_deprecation_review_tests {
    use super::*;
    use evertrace_domain::{
        ids::{ProcedureId, RepositoryId},
        procedure::{
            ProcedureActions, ProcedureDone, ProcedureKind, ProcedureRevision, ProcedureScope,
            ProcedureWhen,
        },
        semantic::{
            ConstraintExpr, ConstraintField, ProcedureProposalPayload, ProposalCreatedBy,
            ProposalEligibility, ProposalPayload, ProposalStatus, RevisionProposal,
        },
    };

    #[test]
    fn web_review_confirmation_builds_procedure_deprecation_intent() {
        let repo = RepositoryId::new_v7();
        let proc_id = ProcedureId::new_v7();
        let base_rev = RevisionId::new_v7();
        let scope = ProcedureScope::Repository {
            repository_id: repo,
        };
        let base_proc = ProcedureRevision {
            procedure_id: proc_id,
            revision_id: base_rev,
            parent_revision_id: None,
            revision_generation: 1,
            draft: ProcedureDraft {
                scope,
                title: "old".into(),
                summary: "old".into(),
                kind: ProcedureKind::Workflow,
                when: ProcedureWhen {
                    goals: vec!["g".into()],
                    targets: vec!["t".into()],
                    signals: vec!["s".into()],
                    stage: "build".into(),
                    requires: vec!["r".into()],
                    excludes: Vec::new(),
                },
                condition_ir_version: 1,
                applicability_expr: ConstraintExpr::Exists {
                    field: ConstraintField::Toolchain,
                },
                avoid_expr: ConstraintExpr::Exists {
                    field: ConstraintField::FailureSignature,
                },
                completion_expr: ConstraintExpr::Exists {
                    field: ConstraintField::VerifierState,
                },
                stage_alignment: None,
                actions: ProcedureActions {
                    stages: vec!["s1".into()],
                    branches: Vec::new(),
                    avoid: Vec::new(),
                },
                done: ProcedureDone {
                    success: vec!["ok".into()],
                    abort: vec!["err".into()],
                    verify: vec!["test".into()],
                },
                pitfalls: Vec::new(),
                evidence_refs: vec!["obs:1".into()],
                support_revision_refs: Vec::new(),
            },
            source_watermark: 1,
            created_at_us: 100,
        };
        let mut proposal = RevisionProposal {
            proposal_id: RevisionProposalId::new_v7(),
            proposal_revision_id: RevisionId::new_v7(),
            parent_proposal_revision_id: None,
            target_kind: ProposalTargetKind::Procedure,
            target_id: Some(ProposalTargetId::Procedure(proc_id)),
            base_revision_id: Some(base_rev),
            operation: ProposalOperation::Deprecate,
            payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Deprecate {
                reason: "superseded".into(),
            })),
            evidence_refs: vec!["obs:1".into()],
            source_cohort_refs: vec!["obs:1".into()],
            source_cohort_hash: [0; 32],
            fingerprint: [0; 32],
            eligibility: ProposalEligibility::ManualRequired,
            status: ProposalStatus::Pending,
            waiting_on: Vec::new(),
            review_reason: None,
            created_by: ProposalCreatedBy::Agent,
            acceptance: None,
            created_at_us: 200,
            reviewed_at_us: None,
        };
        proposal.source_cohort_hash = proposal.recompute_source_cohort_hash().unwrap();
        proposal.fingerprint = proposal.recompute_fingerprint().unwrap();
        let review = HumanProposalReview {
            proposal: Box::new(proposal),
            plain_accept_eligible: true,
            merge_and_accept_eligible: false,
            capability_coverage: None,
            reauthorization: None,
        };
        let base = HumanSemanticDetail {
            object_ref: Some(proc_id.to_string()),
            revision_ref: Some(base_rev.to_string()),
            state: HumanContentState::Ready,
            preview: None,
            original_bytes: 0,
            content: Some(HumanSemanticContent::Procedure(Box::new(base_proc))),
        };
        let (_, intent) = web_review_confirmation(&review, Some(&base), 42, None).unwrap();
        let intent = intent.expect("procedure deprecation intent");
        assert_eq!(intent.deprecated_procedure_scope, Some(scope));
        assert!(intent.procedure_coverage.is_none());
    }
}
