use std::fmt;

use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    evidence::{
        CaptureGapMarkerEvidence, CaptureOutageInterval, EvidenceSurface, HostOccurrence,
        Operation, ScopeEffect, SourceInstanceId, SourceObservation, SourceReceipt, SourceRevision,
        SourceRevisionMode,
    },
    ids::{CaptureOutageIntervalId, CommandId, ExecutionLaneId, JobId, SourceObservationId},
    inventory::CapabilityInventoryRecorded,
    procedure::{
        ProcedureNegativeEvidence, ProcedureNegativeReviewEvent, ProcedureRevision,
        ProcedureStateEvent, ProcedureUsageRevision,
    },
    purge::{ObjectDeletionLedgerEvent, ScopePurgeProgress},
    recall::RecallLedgerEvent,
    repository::{
        IntegrationEvent, RecoveryApplication, RecoveryBundle, RecoveryCaptureRequest,
        RecoveryRequestStatus, RepositoryInstance, WorktreeInstance, WorktreeSnapshot,
        WorktreeTransition,
    },
    semantic::{
        Atom, CoreMembership, GlobalSuccessorSupportContract, GlobalSupportValidationEvent,
        ProposalAcceptanceAuthority, ResultEvidence, RevisionProposal, Scenario,
        SemanticDerivationRun, SemanticDigest,
    },
    work::{
        AdmissionFailureObservability, Attempt, CaptureReceipt, CompetingAttemptGroup,
        ExecutionLane, OperationBurst, SegmentationCorrection, Task, WorkArtifact,
        WorkBindingRevision, WorkCheckpoint, WorkEpisode, Workstream,
    },
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const JOURNAL_PAYLOAD_SCHEMA: u16 = 1;
pub(crate) const ATOM_RECORDED_EVENT_TYPE: &str = "atom_recorded_v1";
const MAX_IDENTIFIER_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordClass {
    ObjectEvent,
    RuntimeEvent,
    ProjectionControl,
}

impl RecordClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObjectEvent => "object_event",
            Self::RuntimeEvent => "runtime_event",
            Self::ProjectionControl => "projection_control",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "object_event" => Ok(Self::ObjectEvent),
            "runtime_event" => Ok(Self::RuntimeEvent),
            "projection_control" => Ok(Self::ProjectionControl),
            _ => Err(StoreError::StoreCorrupt),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectFamily {
    Evidence,
    Work,
    Atom,
    Procedure,
    RevisionProposal,
}

impl ObjectFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
            Self::Work => "work",
            Self::Atom => "atom",
            Self::Procedure => "procedure",
            Self::RevisionProposal => "revision_proposal",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "evidence" => Ok(Self::Evidence),
            "work" => Ok(Self::Work),
            "atom" => Ok(Self::Atom),
            "procedure" => Ok(Self::Procedure),
            "revision_proposal" => Ok(Self::RevisionProposal),
            _ => Err(StoreError::StoreCorrupt),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Hook,
    Session,
    Manual,
    Import,
    System,
    Model,
}

impl SourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Session => "session",
            Self::Manual => "manual",
            Self::Import => "import",
            Self::System => "system",
            Self::Model => "model",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "hook" => Ok(Self::Hook),
            "session" => Ok(Self::Session),
            "manual" => Ok(Self::Manual),
            "import" => Ok(Self::Import),
            "system" => Ok(Self::System),
            "model" => Ok(Self::Model),
            _ => Err(StoreError::StoreCorrupt),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirtyTargetKind {
    ObjectsProjection,
    EvidenceSurface,
    PhysicalNormalization,
    CaptureReconciliation,
    CaptureLiveness,
    RuntimeJob,
    RuntimeOutbox,
}

impl DirtyTargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObjectsProjection => "objects_projection",
            Self::EvidenceSurface => "evidence_surface",
            Self::PhysicalNormalization => "physical_normalization",
            Self::CaptureReconciliation => "capture_reconciliation",
            Self::CaptureLiveness => "capture_liveness",
            Self::RuntimeJob => "runtime_job",
            Self::RuntimeOutbox => "runtime_outbox",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Leased,
    Succeeded,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobBudget {
    pub max_items: u32,
    pub max_bytes: Option<u64>,
    pub max_input_tokens: Option<u64>,
    pub max_output_tokens: Option<u64>,
    pub max_calls: Option<u32>,
    pub max_wall_time_ms: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobTerminalOutcome {
    Succeeded,
    Failed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobTerminalReason {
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
pub struct JobTerminalAudit {
    pub outcome: JobTerminalOutcome,
    pub reason: JobTerminalReason,
    pub result_ref: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventScope {
    pub project_id: Option<String>,
    pub repository_id: Option<String>,
    pub worktree_id: Option<String>,
    pub task_id: Option<String>,
    pub workstream_id: Option<String>,
    pub session_id: Option<String>,
    pub execution_lane_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DirtyTarget {
    pub target_kind: DirtyTargetKind,
    pub target_id: String,
    pub algorithm_revision: String,
    pub source_watermark: u64,
}

impl DirtyTarget {
    pub fn stable_key(&self) -> String {
        length_key(&[
            self.target_kind.as_str(),
            &self.target_id,
            &self.algorithm_revision,
            &self.source_watermark.to_string(),
        ])
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxEntry {
    pub outbox_id: String,
    pub dirty: DirtyTarget,
}

pub const SEMANTIC_SYNTHESIS_JOB_KIND: &str = "semantic_synthesis_v1";
pub const PHASE_REFINEMENT_JOB_KIND: &str = "phase_refinement_v1";
pub const SESSION_SEGMENTATION_JOB_KIND: &str = "session_episode_segmentation_v1";
pub const ASSET_EXTRACTION_JOB_KIND: &str = "asset_extraction_v1";
pub const PROCEDURE_DISTILLATION_JOB_KIND: &str = "procedure_distillation_v1";
pub const DEEP_DREAM_JOB_KIND: &str = "deep_dream_v1";
pub const MECHANICAL_FORGETTING_JOB_KIND: &str = "mechanical_forgetting_v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DurableJob {
    pub job_id: JobId,
    pub idempotency_key: String,
    pub target_revision: String,
    pub target_watermark: u64,
    pub target_generation: u64,
    pub kind: String,
    pub algorithm_revision: String,
    pub model_id: Option<String>,
    pub priority: i16,
    pub state: JobStatus,
    pub attempt: u32,
    pub backoff_until_us: Option<i64>,
    pub config_hash: [u8; 32],
    pub budget: JobBudget,
    pub terminal: Option<Box<JobTerminalAudit>>,
    pub lease_until_us: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobLease {
    pub job_id: JobId,
    pub target_generation: u64,
    pub attempt: u32,
    pub lease_until_us: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigAudit {
    pub config_version: u32,
    pub effective_config_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reload: Option<ConfigReloadAudit>,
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
    Web,
}

impl ConfigAudit {
    pub fn is_applied(&self) -> bool {
        self.reload
            .as_ref()
            .is_none_or(|detail| detail.outcome == ConfigReloadOutcome::Applied)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaleGenerationAudit {
    pub job_id: JobId,
    pub expected_generation: u64,
    pub observed_generation: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRevisionRecorded {
    pub source_instance_id: SourceInstanceId,
    pub source_revision: SourceRevision,
    pub previous_source_revision: Option<SourceRevision>,
    pub mode: SourceRevisionMode,
    pub recorded_at_us: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceImportEarlierPrefix {
    pub fence_byte: u64,
    pub through_byte: u64,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub digest: Option<String>,
}

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceIngestWatermark {
    pub source_instance_id: SourceInstanceId,
    pub source_revision: SourceRevision,
    pub source_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_prefix_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earlier_prefix: Option<SourceImportEarlierPrefix>,
}

impl SourceIngestWatermark {
    pub fn stable_key(&self) -> String {
        length_key(&[
            self.source_instance_id.as_str(),
            self.source_revision.as_str(),
        ])
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizationWatermark {
    pub source_observation_id: SourceObservationId,
    pub resolver_version: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceCloseDecision {
    Passed,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IndependentSourceReconciliation {
    pub source_instance_id: SourceInstanceId,
    pub source_revision: SourceRevision,
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub evidence_refs: Vec<String>,
}

impl IndependentSourceReconciliation {
    fn validate(&self) -> Result<(), StoreError> {
        if self.first_sequence > self.last_sequence || self.evidence_refs.is_empty() {
            return Err(StoreError::InvalidInput);
        }
        for reference in &self.evidence_refs {
            validate_identifier(reference)?;
        }
        require_unique_values(&self.evidence_refs)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCloseRange {
    pub source_instance_id: SourceInstanceId,
    pub source_revision: SourceRevision,
    pub eligible_event_manifest_refs: Vec<String>,
    pub first_sequence: u64,
    pub close_watermark: u64,
    pub observed_through_sequence: u64,
    pub admission_failure_observability: AdmissionFailureObservability,
    pub independent_reconciliation: Option<IndependentSourceReconciliation>,
}

impl SourceCloseRange {
    pub fn source_revision_ref(&self) -> String {
        source_revision_ref(&self.source_instance_id, &self.source_revision)
    }

    pub fn close_watermark_ref(&self) -> String {
        format!("{}:{}", self.source_revision_ref(), self.close_watermark)
    }

    fn validate(&self) -> Result<(), StoreError> {
        if self.eligible_event_manifest_refs.is_empty()
            || self.first_sequence > self.close_watermark
            || self.observed_through_sequence > self.close_watermark
        {
            return Err(StoreError::InvalidInput);
        }
        for reference in &self.eligible_event_manifest_refs {
            validate_identifier(reference)?;
        }
        require_unique_values(&self.eligible_event_manifest_refs)?;
        if let Some(independent) = &self.independent_reconciliation {
            independent.validate()?;
            if independent.source_instance_id == self.source_instance_id
                && independent.source_revision == self.source_revision
            {
                return Err(StoreError::InvalidInput);
            }
        }
        Ok(())
    }

    fn is_complete(&self) -> bool {
        self.observed_through_sequence == self.close_watermark
            && matches!(
                self.admission_failure_observability,
                AdmissionFailureObservability::Complete
                    | AdmissionFailureObservability::Reconcilable
            )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCloseReconciliation {
    pub reconciliation_ref: String,
    pub execution_lane_id: ExecutionLaneId,
    pub sources: Vec<SourceCloseRange>,
    pub unresolved_gap_refs: Vec<String>,
    pub unresolved_outage_interval_refs: Vec<CaptureOutageIntervalId>,
    decision: SourceCloseDecision,
}

impl SourceCloseReconciliation {
    pub fn new(
        reconciliation_ref: impl Into<String>,
        execution_lane_id: ExecutionLaneId,
        sources: Vec<SourceCloseRange>,
        unresolved_gap_refs: Vec<String>,
        unresolved_outage_interval_refs: Vec<CaptureOutageIntervalId>,
    ) -> Result<Self, StoreError> {
        let mut value = Self {
            reconciliation_ref: reconciliation_ref.into(),
            execution_lane_id,
            sources,
            unresolved_gap_refs,
            unresolved_outage_interval_refs,
            decision: SourceCloseDecision::Failed,
        };
        value.decision = value.derived_decision();
        value.validate()?;
        Ok(value)
    }

    pub const fn decision(&self) -> SourceCloseDecision {
        self.decision
    }

    pub const fn passed(&self) -> bool {
        matches!(self.decision, SourceCloseDecision::Passed)
    }

    pub fn source_revision_refs(&self) -> Vec<String> {
        self.sources
            .iter()
            .map(SourceCloseRange::source_revision_ref)
            .collect()
    }

    pub fn close_watermark_refs(&self) -> Vec<String> {
        self.sources
            .iter()
            .map(SourceCloseRange::close_watermark_ref)
            .collect()
    }

    fn derived_decision(&self) -> SourceCloseDecision {
        if !self.sources.is_empty()
            && self.sources.iter().all(SourceCloseRange::is_complete)
            && self.unresolved_gap_refs.is_empty()
            && self.unresolved_outage_interval_refs.is_empty()
        {
            SourceCloseDecision::Passed
        } else {
            SourceCloseDecision::Failed
        }
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        validate_identifier(&self.reconciliation_ref)?;
        if self.sources.is_empty() || self.decision != self.derived_decision() {
            return Err(StoreError::InvalidInput);
        }
        for source in &self.sources {
            source.validate()?;
        }
        let source_refs = self.source_revision_refs();
        require_unique_values(&source_refs)?;
        for reference in &self.unresolved_gap_refs {
            validate_identifier(reference)?;
        }
        require_unique_values(&self.unresolved_gap_refs)?;
        require_unique_values(&self.unresolved_outage_interval_refs)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum JournalPayload {
    DirtyTarget(DirtyTarget),
    OutboxEnqueued(OutboxEntry),
    JobState(DurableJob),
    JobLease(JobLease),
    ConfigAudit(ConfigAudit),
    StaleGenerationAudit(StaleGenerationAudit),
    SourceRevisionRecorded(SourceRevisionRecorded),
    SourceReceiptRecorded(Box<SourceReceipt>),
    SourceObservationRecorded(Box<SourceObservation>),
    SourceIngestWatermark(SourceIngestWatermark),
    EvidenceSurfaceRecorded(Box<EvidenceSurface>),
    HostOccurrenceNormalized(Box<HostOccurrence>),
    OperationDerived(Box<Operation>),
    ScopeEffectDerived(Box<ScopeEffect>),
    NormalizationWatermark(NormalizationWatermark),
    ExecutionLaneRecorded(Box<ExecutionLane>),
    CaptureReceiptRecorded(Box<CaptureReceipt>),
    CaptureGapMarkerRecorded(Box<CaptureGapMarkerEvidence>),
    CaptureOutageIntervalRecorded(Box<CaptureOutageInterval>),
    SourceCloseReconciliation(SourceCloseReconciliation),
    RepositoryInstanceRecorded(Box<RepositoryInstance>),
    CapabilityInventoryRecorded(Box<CapabilityInventoryRecorded>),
    WorktreeInstanceRecorded(Box<WorktreeInstance>),
    WorktreeSnapshotRecorded(Box<WorktreeSnapshot>),
    WorktreeTransitionRecorded(Box<WorktreeTransition>),
    IntegrationEventRecorded(Box<IntegrationEvent>),
    TaskRecorded(Box<Task>),
    WorkstreamRecorded(Box<Workstream>),
    WorkBindingRecorded(Box<WorkBindingRevision>),
    AttemptRecorded(Box<Attempt>),
    CompetingAttemptGroupRecorded(Box<CompetingAttemptGroup>),
    OperationBurstRecorded(Box<OperationBurst>),
    WorkEpisodeRecorded(Box<WorkEpisode>),
    WorkCheckpointRecorded(Box<WorkCheckpoint>),
    SegmentationCorrectionRecorded(Box<SegmentationCorrection>),
    RecoveryCaptureRequestRecorded(Box<RecoveryCaptureRequest>),
    RecoveryBundleRecorded(Box<RecoveryBundle>),
    RecoveryApplicationRecorded(Box<RecoveryApplication>),
    ResultEvidenceRecorded(Box<ResultEvidence>),
    WorkArtifactRecorded(Box<WorkArtifact>),
    AtomRecorded(Box<Atom>),
    RevisionProposalRecorded(Box<RevisionProposal>),
    ProcedureRevisionRecorded(Box<ProcedureRevision>),
    ProcedureStateRecorded(Box<ProcedureStateEvent>),
    ProcedureUsageRecorded(Box<ProcedureUsageRevision>),
    ProcedureNegativeEvidenceRecorded(Box<ProcedureNegativeEvidence>),
    ProcedureNegativeReviewRecorded(Box<ProcedureNegativeReviewEvent>),
    ScenarioRecorded(Box<Scenario>),
    CoreMembershipRecorded(Box<CoreMembership>),
    GlobalSupportContractRecorded(Box<GlobalSuccessorSupportContract>),
    GlobalSupportValidationRecorded(Box<GlobalSupportValidationEvent>),
    SemanticDigestRecorded(Box<SemanticDigest>),
    SemanticDerivationRunRecorded(Box<SemanticDerivationRun>),
    ObjectDeletionLedgerRecorded(Box<ObjectDeletionLedgerEvent>),
    ScopePurgeProgressRecorded(Box<ScopePurgeProgress>),
    RecallLedgerRecorded(Box<RecallLedgerEvent>),
    SessionImportEventRecorded(Box<crate::session_import::SessionImportEvent>),
}

impl JournalPayload {
    pub(crate) fn payload_schema(&self) -> u16 {
        use evertrace_domain::semantic::{
            ProposalAcceptanceAuthority, UserAuthorizationMode, WEB_ACCEPTANCE_EVENT_MANIFEST_REF,
            is_human_authoring_manifest,
        };
        let web = match self {
            Self::SourceReceiptRecorded(receipt) => {
                receipt.eligible_event_manifest_ref == WEB_ACCEPTANCE_EVENT_MANIFEST_REF
                    || is_human_authoring_manifest(&receipt.eligible_event_manifest_ref)
            }
            Self::RevisionProposalRecorded(proposal) => {
                proposal.acceptance.as_ref().is_some_and(|acceptance| {
                    matches!(
                        acceptance.authority_basis,
                        ProposalAcceptanceAuthority::WebAcceptance { .. }
                    )
                })
            }
            Self::AtomRecorded(atom) => atom
                .user_authorization_provenance
                .as_ref()
                .is_some_and(|user| user.mode == UserAuthorizationMode::WebAcceptance),
            _ => false,
        };
        if web { 2 } else { JOURNAL_PAYLOAD_SCHEMA }
    }

    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::DirtyTarget(_) => "dirty_target_v1",
            Self::OutboxEnqueued(_) => "outbox_enqueued_v1",
            Self::JobState(_) => "job_state_v1",
            Self::JobLease(_) => "job_lease_v1",
            Self::ConfigAudit(_) => "config_audit_v1",
            Self::StaleGenerationAudit(_) => "stale_generation_audit_v1",
            Self::SourceRevisionRecorded(_) => "source_revision_recorded_v1",
            Self::SourceReceiptRecorded(_) => "source_receipt_recorded_v1",
            Self::SourceObservationRecorded(_) => "source_observation_recorded_v1",
            Self::SourceIngestWatermark(_) => "source_ingest_watermark_v1",
            Self::EvidenceSurfaceRecorded(_) => "evidence_surface_recorded_v1",
            Self::HostOccurrenceNormalized(_) => "host_occurrence_normalized_v1",
            Self::OperationDerived(_) => "operation_derived_v1",
            Self::ScopeEffectDerived(_) => "scope_effect_derived_v1",
            Self::NormalizationWatermark(_) => "normalization_watermark_v1",
            Self::ExecutionLaneRecorded(_) => "execution_lane_recorded_v1",
            Self::CaptureReceiptRecorded(_) => "capture_receipt_recorded_v1",
            Self::CaptureGapMarkerRecorded(_) => "capture_gap_marker_recorded_v1",
            Self::CaptureOutageIntervalRecorded(_) => "capture_outage_interval_recorded_v1",
            Self::SourceCloseReconciliation(_) => "source_close_reconciliation_v1",
            Self::RepositoryInstanceRecorded(_) => "repository_instance_recorded_v1",
            Self::CapabilityInventoryRecorded(_) => "capability_inventory_recorded_v1",
            Self::WorktreeInstanceRecorded(_) => "worktree_instance_recorded_v1",
            Self::WorktreeSnapshotRecorded(_) => "worktree_snapshot_recorded_v1",
            Self::WorktreeTransitionRecorded(_) => "worktree_transition_recorded_v1",
            Self::IntegrationEventRecorded(_) => "integration_event_recorded_v1",
            Self::TaskRecorded(_) => "task_recorded_v1",
            Self::WorkstreamRecorded(_) => "workstream_recorded_v1",
            Self::WorkBindingRecorded(_) => "work_binding_recorded_v1",
            Self::AttemptRecorded(_) => "attempt_recorded_v1",
            Self::CompetingAttemptGroupRecorded(_) => "competing_attempt_group_recorded_v1",
            Self::OperationBurstRecorded(_) => "operation_burst_recorded_v1",
            Self::WorkEpisodeRecorded(_) => "work_episode_recorded_v1",
            Self::WorkCheckpointRecorded(_) => "work_checkpoint_recorded_v1",
            Self::SegmentationCorrectionRecorded(_) => "segmentation_correction_recorded_v1",
            Self::RecoveryCaptureRequestRecorded(_) => "recovery_capture_request_recorded_v1",
            Self::RecoveryBundleRecorded(_) => "recovery_bundle_recorded_v1",
            Self::RecoveryApplicationRecorded(_) => "recovery_application_recorded_v1",
            Self::ResultEvidenceRecorded(_) => "result_evidence_recorded_v1",
            Self::WorkArtifactRecorded(_) => "work_artifact_recorded_v1",
            Self::AtomRecorded(_) => ATOM_RECORDED_EVENT_TYPE,
            Self::RevisionProposalRecorded(_) => "revision_proposal_recorded_v1",
            Self::ProcedureRevisionRecorded(_) => "procedure_revision_recorded_v1",
            Self::ProcedureStateRecorded(_) => "procedure_state_recorded_v1",
            Self::ProcedureUsageRecorded(_) => "procedure_usage_recorded_v1",
            Self::ProcedureNegativeEvidenceRecorded(_) => "procedure_negative_evidence_recorded_v1",
            Self::ProcedureNegativeReviewRecorded(_) => "procedure_negative_review_recorded_v1",
            Self::ScenarioRecorded(_) => "scenario_recorded_v1",
            Self::CoreMembershipRecorded(_) => "core_membership_recorded_v1",
            Self::GlobalSupportContractRecorded(_) => "global_support_contract_recorded_v1",
            Self::GlobalSupportValidationRecorded(_) => "global_support_validation_recorded_v1",
            Self::SemanticDigestRecorded(_) => "semantic_digest_recorded_v1",
            Self::SemanticDerivationRunRecorded(_) => "semantic_derivation_run_recorded_v1",
            Self::ObjectDeletionLedgerRecorded(_) => "object_deletion_ledger_recorded_v1",
            Self::ScopePurgeProgressRecorded(_) => "scope_purge_progress_recorded_v1",
            Self::RecallLedgerRecorded(_) => "recall_ledger_recorded_v1",
            Self::SessionImportEventRecorded(_) => "session_import_event_recorded_v1",
        }
    }

    pub const fn record_class(&self) -> RecordClass {
        match self {
            Self::EvidenceSurfaceRecorded(_) => RecordClass::ProjectionControl,
            Self::SourceRevisionRecorded(_)
            | Self::SourceReceiptRecorded(_)
            | Self::SourceObservationRecorded(_)
            | Self::HostOccurrenceNormalized(_)
            | Self::OperationDerived(_)
            | Self::ScopeEffectDerived(_) => RecordClass::ObjectEvent,
            Self::ExecutionLaneRecorded(_)
            | Self::CaptureReceiptRecorded(_)
            | Self::CaptureGapMarkerRecorded(_)
            | Self::CaptureOutageIntervalRecorded(_)
            | Self::RepositoryInstanceRecorded(_)
            | Self::CapabilityInventoryRecorded(_)
            | Self::WorktreeInstanceRecorded(_)
            | Self::WorktreeSnapshotRecorded(_)
            | Self::WorktreeTransitionRecorded(_)
            | Self::IntegrationEventRecorded(_) => RecordClass::ObjectEvent,
            Self::TaskRecorded(_)
            | Self::WorkstreamRecorded(_)
            | Self::WorkBindingRecorded(_)
            | Self::AttemptRecorded(_)
            | Self::CompetingAttemptGroupRecorded(_) => RecordClass::ObjectEvent,
            Self::OperationBurstRecorded(_)
            | Self::WorkEpisodeRecorded(_)
            | Self::WorkCheckpointRecorded(_) => RecordClass::ObjectEvent,
            Self::SegmentationCorrectionRecorded(_) => RecordClass::ObjectEvent,
            Self::RecoveryCaptureRequestRecorded(_)
            | Self::RecoveryBundleRecorded(_)
            | Self::RecoveryApplicationRecorded(_) => RecordClass::ObjectEvent,
            Self::ResultEvidenceRecorded(_)
            | Self::WorkArtifactRecorded(_)
            | Self::AtomRecorded(_)
            | Self::RevisionProposalRecorded(_)
            | Self::ProcedureRevisionRecorded(_)
            | Self::ProcedureStateRecorded(_)
            | Self::ProcedureUsageRecorded(_)
            | Self::ProcedureNegativeEvidenceRecorded(_)
            | Self::ProcedureNegativeReviewRecorded(_)
            | Self::ScenarioRecorded(_)
            | Self::CoreMembershipRecorded(_)
            | Self::GlobalSupportContractRecorded(_)
            | Self::GlobalSupportValidationRecorded(_)
            | Self::SemanticDigestRecorded(_)
            | Self::SemanticDerivationRunRecorded(_)
            | Self::ObjectDeletionLedgerRecorded(_)
            | Self::ScopePurgeProgressRecorded(_)
            | Self::RecallLedgerRecorded(_) => RecordClass::ObjectEvent,
            Self::SessionImportEventRecorded(_) => RecordClass::RuntimeEvent,
            _ => RecordClass::RuntimeEvent,
        }
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        match self {
            Self::DirtyTarget(value) => validate_dirty(value),
            Self::OutboxEnqueued(value) => {
                validate_identifier(&value.outbox_id)?;
                validate_dirty(&value.dirty)
            }
            Self::JobState(value) => validate_job(value),
            Self::JobLease(value) => {
                if value.target_generation == 0 || value.attempt == 0 || value.lease_until_us <= 0 {
                    return Err(StoreError::InvalidInput);
                }
                Ok(())
            }
            Self::ConfigAudit(value) => {
                if value.config_version == 0 {
                    return Err(StoreError::InvalidInput);
                }
                if let Some(detail) = &value.reload {
                    validate_identifier(&detail.actor)?;
                }
                Ok(())
            }
            Self::StaleGenerationAudit(value) => {
                if value.expected_generation == value.observed_generation {
                    return Err(StoreError::InvalidInput);
                }
                Ok(())
            }
            Self::SourceRevisionRecorded(value) => {
                validate_identifier(value.source_instance_id.as_str())?;
                validate_identifier(value.source_revision.as_str())?;
                if value.recorded_at_us < 0
                    || (value.mode == SourceRevisionMode::Replacement
                        && value.previous_source_revision.is_none())
                    || (value.mode == SourceRevisionMode::Append
                        && value.previous_source_revision.is_some())
                {
                    return Err(StoreError::InvalidInput);
                }
                if let Some(previous) = &value.previous_source_revision {
                    validate_identifier(previous.as_str())?;
                    if previous == &value.source_revision {
                        return Err(StoreError::InvalidInput);
                    }
                }
                Ok(())
            }
            Self::SessionImportEventRecorded(value) => value.validate(),
            Self::SourceReceiptRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::SourceObservationRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::SourceIngestWatermark(value) => {
                validate_identifier(value.source_instance_id.as_str())?;
                validate_identifier(value.source_revision.as_str())?;
                let invalid_digest = |digest: &str| {
                    digest.len() != 64
                        || digest
                            .bytes()
                            .any(|byte| !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase())
                };
                if value
                    .confirmed_prefix_digest
                    .as_deref()
                    .is_some_and(invalid_digest)
                    || value.earlier_prefix.as_ref().is_some_and(|prefix| {
                        prefix.through_byte > prefix.fence_byte
                            || prefix.fence_byte > value.source_sequence
                            || (prefix.through_byte == 0) != prefix.digest.is_none()
                            || (prefix.fence_byte == value.source_sequence)
                                != value.confirmed_prefix_digest.is_none()
                            || prefix.digest.as_deref().is_some_and(invalid_digest)
                    })
                {
                    return Err(StoreError::InvalidInput);
                }
                Ok(())
            }
            Self::EvidenceSurfaceRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::HostOccurrenceNormalized(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::OperationDerived(value) => value.validate().map_err(|_| StoreError::InvalidInput),
            Self::ScopeEffectDerived(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::NormalizationWatermark(value) => {
                if value.resolver_version == 0 {
                    return Err(StoreError::InvalidInput);
                }
                Ok(())
            }
            Self::ExecutionLaneRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::CaptureReceiptRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::CaptureGapMarkerRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::CaptureOutageIntervalRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::SourceCloseReconciliation(value) => value.validate(),
            Self::RepositoryInstanceRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::CapabilityInventoryRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::WorktreeInstanceRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::WorktreeSnapshotRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::WorktreeTransitionRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::IntegrationEventRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::TaskRecorded(value) => value.validate().map_err(|_| StoreError::InvalidInput),
            Self::WorkstreamRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::WorkBindingRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::AttemptRecorded(value) => value.validate().map_err(|_| StoreError::InvalidInput),
            Self::CompetingAttemptGroupRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::OperationBurstRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::WorkEpisodeRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::WorkCheckpointRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::SegmentationCorrectionRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::RecoveryCaptureRequestRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::RecoveryBundleRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::RecoveryApplicationRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::ResultEvidenceRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::WorkArtifactRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::AtomRecorded(value) => value.validate().map_err(|_| StoreError::InvalidInput),
            Self::RevisionProposalRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::ProcedureRevisionRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::ProcedureStateRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::ProcedureUsageRecorded(value) => {
                if value.validate() {
                    Ok(())
                } else {
                    Err(StoreError::InvalidInput)
                }
            }
            Self::ProcedureNegativeEvidenceRecorded(value) => {
                if value.validate() {
                    Ok(())
                } else {
                    Err(StoreError::InvalidInput)
                }
            }
            Self::ProcedureNegativeReviewRecorded(value) => {
                if value.validate() {
                    Ok(())
                } else {
                    Err(StoreError::InvalidInput)
                }
            }
            Self::ScenarioRecorded(value) => value.validate().map_err(|_| StoreError::InvalidInput),
            Self::CoreMembershipRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::GlobalSupportContractRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::SemanticDigestRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::SemanticDerivationRunRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::ObjectDeletionLedgerRecorded(value) => {
                if value.validate() {
                    Ok(())
                } else {
                    Err(StoreError::InvalidInput)
                }
            }
            Self::ScopePurgeProgressRecorded(value) => {
                if value.validate() {
                    Ok(())
                } else {
                    Err(StoreError::InvalidInput)
                }
            }
            Self::GlobalSupportValidationRecorded(value) => {
                value.validate().map_err(|_| StoreError::InvalidInput)
            }
            Self::RecallLedgerRecorded(value) => {
                if value.validate() {
                    Ok(())
                } else {
                    Err(StoreError::InvalidInput)
                }
            }
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        let json = serde_json::to_string(self).expect("closed journal payload serializes");
        let rest = json
            .strip_prefix("{\"kind\":\"")
            .expect("tagged journal payload prefix");
        let (kind, wire) = rest
            .split_once("\",\"value\":")
            .expect("tagged journal payload value");
        let wire = wire
            .strip_suffix('}')
            .expect("tagged journal payload suffix");
        tagged(kind, vec![("closed_payload_json", text(wire))])
    }

    pub fn canonical_json(&self) -> Result<String, StoreError> {
        serde_json::to_string(self).map_err(|_| StoreError::Serialization)
    }

    #[cfg(test)]
    pub(crate) fn canonical_json_into(&self, output: &mut Vec<u8>) -> Result<(), StoreError> {
        output.clear();
        serde_json::to_writer(output, self).map_err(|_| StoreError::Serialization)
    }

    pub(crate) fn matches_canonical_json(&self, expected: &str) -> Result<bool, StoreError> {
        struct Comparison<'a> {
            remaining: &'a [u8],
            matched: bool,
        }
        impl std::io::Write for Comparison<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.matched {
                    if let Some(remaining) = self.remaining.strip_prefix(bytes) {
                        self.remaining = remaining;
                    } else {
                        self.matched = false;
                    }
                }
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut comparison = Comparison {
            remaining: expected.as_bytes(),
            matched: true,
        };
        serde_json::to_writer(&mut comparison, self).map_err(|_| StoreError::Serialization)?;
        Ok(comparison.matched && comparison.remaining.is_empty())
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub(crate) enum JournalPayloadRef<'a> {
    #[serde(rename = "source_receipt_recorded")]
    Receipt(&'a SourceReceipt),
    #[serde(rename = "source_observation_recorded")]
    Observation(&'a SourceObservation),
    #[serde(rename = "evidence_surface_recorded")]
    Surface(&'a EvidenceSurface),
}

impl JournalPayloadRef<'_> {
    pub(crate) fn validate(&self) -> Result<(), StoreError> {
        match self {
            Self::Receipt(value) => value.validate().map_err(|_| StoreError::InvalidInput),
            Self::Observation(value) => value.validate().map_err(|_| StoreError::InvalidInput),
            Self::Surface(value) => value.validate().map_err(|_| StoreError::InvalidInput),
        }
    }

    pub(crate) fn canonical_json(&self) -> Result<String, StoreError> {
        serde_json::to_string(self).map_err(|_| StoreError::Serialization)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalEventDraft {
    pub occurred_at_us: i64,
    pub source_kind: SourceKind,
    pub scope: EventScope,
    pub causation_id: Option<String>,
    pub correlation_id: Option<String>,
    pub effective_config_hash: [u8; 32],
    pub algorithm_revision: String,
    pub payload: JournalPayload,
}

impl JournalEventDraft {
    pub fn runtime(
        occurred_at_us: i64,
        effective_config_hash: [u8; 32],
        algorithm_revision: impl Into<String>,
        payload: JournalPayload,
    ) -> Self {
        Self {
            occurred_at_us,
            source_kind: SourceKind::System,
            scope: EventScope::default(),
            causation_id: None,
            correlation_id: None,
            effective_config_hash,
            algorithm_revision: algorithm_revision.into(),
            payload,
        }
    }

    fn validate(&self) -> Result<(), StoreError> {
        if self.occurred_at_us < 0 {
            return Err(StoreError::InvalidInput);
        }
        validate_identifier(&self.algorithm_revision)?;
        validate_optional_identifier(self.causation_id.as_deref())?;
        validate_optional_identifier(self.correlation_id.as_deref())?;
        for value in [
            self.scope.project_id.as_deref(),
            self.scope.repository_id.as_deref(),
            self.scope.worktree_id.as_deref(),
            self.scope.task_id.as_deref(),
            self.scope.workstream_id.as_deref(),
            self.scope.session_id.as_deref(),
            self.scope.execution_lane_id.as_deref(),
        ] {
            validate_optional_identifier(value)?;
        }
        self.payload.validate()
    }

    fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::Map(vec![
            (
                "occurred_at_us".into(),
                CanonicalValue::Integer(i128::from(self.occurred_at_us)),
            ),
            ("source_kind".into(), text(self.source_kind.as_str())),
            ("scope".into(), scope_value(&self.scope)),
            (
                "causation_id".into(),
                optional_text(self.causation_id.as_deref()),
            ),
            (
                "correlation_id".into(),
                optional_text(self.correlation_id.as_deref()),
            ),
            (
                "effective_config_hash".into(),
                CanonicalValue::Bytes(self.effective_config_hash.to_vec()),
            ),
            ("algorithm_revision".into(), text(&self.algorithm_revision)),
            ("payload".into(), self.payload.canonical_value()),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalCommand {
    command_id: CommandId,
    events: Vec<JournalEventDraft>,
}

impl JournalCommand {
    pub fn new(command_id: CommandId, events: Vec<JournalEventDraft>) -> Result<Self, StoreError> {
        if events.is_empty() || u16::try_from(events.len()).is_err() {
            return Err(StoreError::InvalidInput);
        }
        Ok(Self { command_id, events })
    }

    pub const fn command_id(&self) -> CommandId {
        self.command_id
    }

    pub fn events(&self) -> &[JournalEventDraft] {
        &self.events
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitOutcome {
    pub command_id: CommandId,
    pub first_seq: u64,
    pub last_seq: u64,
    pub event_ids: Vec<String>,
    pub replayed: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct PreparedEvent {
    pub event_id: String,
    pub ordinal: u16,
    pub event_type: &'static str,
    pub record_class: RecordClass,
    pub payload_schema: u16,
    pub payload_json: String,
    pub content_hash: [u8; 32],
    pub draft: JournalEventDraft,
}

#[derive(Clone, Debug)]
pub(crate) struct PreparedCommand {
    pub command_id: CommandId,
    pub command_hash: [u8; 32],
    pub event_count: u16,
    pub events: Vec<PreparedEvent>,
}

fn validate_recovery_command(events: &[JournalEventDraft]) -> Result<(), StoreError> {
    let requests = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::RecoveryCaptureRequestRecorded(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let bundles = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::RecoveryBundleRecorded(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    for (bundle_index, event) in events.iter().enumerate() {
        let JournalPayload::RecoveryBundleRecorded(bundle) = &event.payload else {
            continue;
        };
        let snapshot_position = events.iter().position(|candidate| {
            matches!(
                &candidate.payload,
                JournalPayload::WorktreeSnapshotRecorded(snapshot)
                    if snapshot.worktree_snapshot_id == bundle.source_snapshot_id
            )
        });
        if !bundle.attempt_anchor_claims.is_empty()
            && snapshot_position.is_some_and(|snapshot_index| snapshot_index >= bundle_index)
        {
            return Err(StoreError::InvalidInput);
        }
    }

    for (index, left) in requests.iter().enumerate() {
        if requests[index + 1..].iter().any(|right| {
            right.recovery_capture_request_id == left.recovery_capture_request_id
                || right.request_revision_id == left.request_revision_id
        }) {
            return Err(StoreError::InvalidInput);
        }
    }
    for (index, left) in bundles.iter().enumerate() {
        if bundles[index + 1..]
            .iter()
            .any(|right| right.recovery_bundle_id == left.recovery_bundle_id)
        {
            return Err(StoreError::InvalidInput);
        }
        let paired = requests.iter().any(|request| {
            request.request_status.is_terminal()
                && request.recovery_bundle_id == Some(left.recovery_bundle_id)
                && left
                    .trigger_request_ids
                    .contains(&request.recovery_capture_request_id)
                && request.pre_operation_snapshot_id == Some(left.source_snapshot_id)
                && request.worktree_instance_id == left.source_worktree_instance_id
        });
        if !paired {
            return Err(StoreError::InvalidInput);
        }
    }
    for request in requests {
        if request.request_status == RecoveryRequestStatus::Pending
            && (!bundles.is_empty() || request.parent_request_revision_id.is_some())
        {
            return Err(StoreError::InvalidInput);
        }
        if let Some(bundle_id) = request.recovery_bundle_id
            && let Some(bundle) = bundles
                .iter()
                .find(|bundle| bundle.recovery_bundle_id == bundle_id)
            && (!bundle
                .trigger_request_ids
                .contains(&request.recovery_capture_request_id)
                || request.pre_operation_snapshot_id != Some(bundle.source_snapshot_id)
                || request.worktree_instance_id != bundle.source_worktree_instance_id)
        {
            return Err(StoreError::InvalidInput);
        }
    }
    Ok(())
}

fn validate_semantic_command(events: &[JournalEventDraft]) -> Result<(), StoreError> {
    let mut withdrawal_atom = None;
    for (proposal_index, proposal) in
        events
            .iter()
            .enumerate()
            .filter_map(|(index, event)| match &event.payload {
                JournalPayload::RevisionProposalRecorded(value)
                    if value.status == evertrace_domain::semantic::ProposalStatus::Accepted =>
                {
                    Some((index, value.as_ref()))
                }
                _ => None,
            })
    {
        let acceptance = proposal
            .acceptance
            .as_ref()
            .ok_or(StoreError::InvalidInput)?;
        let (successor_ref, expected_support_refs, expected_contract_ref, forbid_support_contract) =
            match acceptance.accepted_target.clone() {
                evertrace_domain::semantic::AcceptedProposalTarget::CoreConflict => {
                    let observation = acceptance
                        .acceptance_event_ref
                        .parse()
                        .map_err(|_| StoreError::InvalidInput)?;
                    if events.iter().any(|event| match &event.payload {
                        JournalPayload::SourceReceiptRecorded(_)
                        | JournalPayload::SourceObservationRecorded(_)
                        | JournalPayload::SourceIngestWatermark(_)
                        | JournalPayload::RevisionProposalRecorded(_)
                        | JournalPayload::GlobalSupportValidationRecorded(_) => false,
                        JournalPayload::EvidenceSurfaceRecorded(value) => {
                            value.source_observation_revision_ref != observation
                        }
                        JournalPayload::DirtyTarget(value) => match value.target_kind {
                            DirtyTargetKind::RuntimeJob => false,
                            DirtyTargetKind::EvidenceSurface
                            | DirtyTargetKind::PhysicalNormalization => {
                                value.target_id != acceptance.acceptance_event_ref
                            }
                            _ => true,
                        },
                        JournalPayload::OutboxEnqueued(value) => {
                            value.dirty.target_kind != DirtyTargetKind::RuntimeJob
                        }
                        JournalPayload::JobState(value) => value.kind != "support_closure",
                        JournalPayload::ProcedureStateRecorded(value) => {
                            !value.is_support_review_hold()
                                || event.algorithm_revision
                                    != crate::projections::WEB_PROCEDURE_SUPPORT_HOLD_REVISION
                        }
                        _ => true,
                    }) {
                        return Err(StoreError::InvalidInput);
                    }
                    continue;
                }
                evertrace_domain::semantic::AcceptedProposalTarget::Atom {
                    atom_id,
                    atom_revision_id,
                    ..
                } => {
                    let conflict_loser = match &acceptance.authority_basis {
                        ProposalAcceptanceAuthority::WebAcceptance { intent, .. } => {
                            intent.core_conflict_loser(proposal)
                        }
                        _ => None,
                    };
                    let matching_atoms = events
                        .iter()
                        .enumerate()
                        .filter_map(|(index, event)| {
                            if index > proposal_index
                                && let JournalPayload::AtomRecorded(atom) = &event.payload
                                && atom.atom_id == atom_id
                                && atom.revision_id == atom_revision_id
                                && match conflict_loser {
                                    Some(base) => atom.parent_revision_id == Some(base),
                                    None => {
                                        atom.accepted_proposal_id == Some(proposal.proposal_id)
                                            && atom.accepted_proposal_revision_id
                                                == Some(proposal.proposal_revision_id)
                                    }
                                }
                            {
                                Some(atom.as_ref())
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<_>>();
                    let [atom] = matching_atoms.as_slice() else {
                        return Err(StoreError::InvalidInput);
                    };
                    let global =
                        matches!(atom.scope, evertrace_domain::semantic::AtomScope::Global);
                    let deprecated = atom.lifecycle_status
                        == evertrace_domain::semantic::AtomLifecycleStatus::Deprecated;
                    if conflict_loser.is_some() {
                        if !deprecated || withdrawal_atom.replace(atom.revision_id).is_some() {
                            return Err(StoreError::InvalidInput);
                        }
                    } else if global
                        && deprecated
                        && proposal.operation
                            != evertrace_domain::semantic::ProposalOperation::Deprecate
                    {
                        return Err(StoreError::InvalidInput);
                    }
                    (
                        atom_revision_id.to_string(),
                        (global && !deprecated).then(|| atom.supports_revision_refs.clone()),
                        None,
                        global && deprecated,
                    )
                }
                evertrace_domain::semantic::AcceptedProposalTarget::CoreMembership {
                    core_membership_id,
                    membership_revision_id,
                } => {
                    let base = proposal.core_member_base();
                    let replacement = proposal.core_replacement_atom();
                    let matching = events
                        .iter()
                        .enumerate()
                        .filter_map(|(index, event)| match &event.payload {
                            JournalPayload::CoreMembershipRecorded(value)
                                if index > proposal_index
                                    && value.core_membership_id == core_membership_id
                                    && value.membership_revision_id == membership_revision_id
                                    && value.created_by_acceptance_ref
                                        == proposal.proposal_revision_id
                                    && if let Some((id, base, _, scope)) = base {
                                        id == core_membership_id
                                            && &value.scope_identity == scope
                                            && value.supersedes_membership_revision_id == Some(base)
                                            && match replacement {
                                                Some(atom) => {
                                                    value.active
                                                        && value.atom_revision_id == atom
                                                        && value.authorization_revision_refs
                                                            == [proposal.proposal_revision_id]
                                                }
                                                None => !value.active,
                                            }
                                    } else {
                                        value.active
                                            && value.authorization_revision_refs
                                                == vec![proposal.proposal_revision_id]
                                    } =>
                            {
                                Some(value.as_ref())
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    let [membership] = matching.as_slice() else {
                        return Err(StoreError::InvalidInput);
                    };
                    if let Some((_, _, base_atom, scope)) = base {
                        let ProposalAcceptanceAuthority::WebAcceptance {
                            user_source_observation_ref,
                            ..
                        } = acceptance.authority_basis
                        else {
                            return Err(StoreError::InvalidInput);
                        };
                        let retired = events.iter().skip(proposal_index+1).filter_map(|event| {
                            match &event.payload {
                                JournalPayload::AtomRecorded(value) if value.parent_revision_id == Some(base_atom)
                                    && value.scope == scope.atom_scope()
                                    && (replacement.is_some() || value.revision_id == membership.atom_revision_id)
                                    && value.lifecycle_status == evertrace_domain::semantic::AtomLifecycleStatus::Deprecated
                                    && value.source_observation_refs.contains(&user_source_observation_ref) => Some(value.revision_id),
                                _ => None,
                            }
                        }).collect::<Vec<_>>();
                        let [atom] = retired.as_slice() else {
                            return Err(StoreError::InvalidInput);
                        };
                        if withdrawal_atom.replace(*atom).is_some() {
                            return Err(StoreError::InvalidInput);
                        }
                    }
                    if base.is_some() && replacement.is_none() {
                        (membership_revision_id.to_string(), None, None, true)
                    } else {
                        (
                            membership_revision_id.to_string(),
                            Some(vec![membership.atom_revision_id]),
                            Some(membership.support_contract_ref),
                            false,
                        )
                    }
                }
                evertrace_domain::semantic::AcceptedProposalTarget::Procedure {
                    procedure_id,
                    procedure_revision_id,
                    ..
                } => {
                    let matching = events
                        .iter()
                        .enumerate()
                        .filter_map(|(index, event)| match &event.payload {
                            JournalPayload::ProcedureRevisionRecorded(value)
                                if index > proposal_index
                                    && value.procedure_id == procedure_id
                                    && value.revision_id == procedure_revision_id =>
                            {
                                Some(value.as_ref())
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    let evertrace_domain::semantic::ProposalPayload::Procedure(payload) =
                        &proposal.payload
                    else {
                        return Err(StoreError::InvalidInput);
                    };
                    let require_superseded_state = |rev_id,
                                                    expected_reason|
                     -> Result<(), StoreError> {
                        let states = events
                            .iter()
                            .filter_map(|event| match &event.payload {
                                JournalPayload::ProcedureStateRecorded(value)
                                    if value.procedure_revision_id == rev_id =>
                                {
                                    Some(value.as_ref())
                                }
                                _ => None,
                            })
                            .collect::<Vec<_>>();
                        let [superseded] = states.as_slice() else {
                            return Err(StoreError::InvalidInput);
                        };
                        if superseded.from_state.is_none()
                            || superseded.to_state
                                != evertrace_domain::procedure::ProcedurePublicationState::Superseded
                            || superseded.reason != expected_reason
                            || superseded.resume_state.is_some()
                        {
                            return Err(StoreError::InvalidInput);
                        }
                        Ok(())
                    };
                    if proposal.operation
                        == evertrace_domain::semantic::ProposalOperation::Deprecate
                    {
                        if !matching.is_empty()
                            || !matches!(
                                payload.as_ref(),
                                evertrace_domain::semantic::ProcedureProposalPayload::Deprecate { .. }
                            )
                            || proposal.target_id
                                != Some(evertrace_domain::semantic::ProposalTargetId::Procedure(
                                    procedure_id,
                                ))
                            || proposal.base_revision_id != Some(procedure_revision_id)
                            || events.iter().any(|event| {
                                matches!(
                                    &event.payload,
                                    JournalPayload::ProcedureRevisionRecorded(value)
                                        if value.procedure_id == procedure_id
                                )
                            })
                        {
                            return Err(StoreError::InvalidInput);
                        }
                        require_superseded_state(
                            procedure_revision_id,
                            evertrace_domain::procedure::ProcedureStateReason::Manual,
                        )?;
                        (procedure_revision_id.to_string(), None, None, true)
                    } else if matching.is_empty()
                        && proposal.operation
                            == evertrace_domain::semantic::ProposalOperation::Replace
                        && matches!(
                            payload.as_ref(),
                            evertrace_domain::semantic::ProcedureProposalPayload::Replace { .. }
                        )
                        && proposal.target_id
                            == Some(evertrace_domain::semantic::ProposalTargetId::Procedure(
                                procedure_id,
                            ))
                        && proposal.base_revision_id == Some(procedure_revision_id)
                    {
                        if events.iter().any(|event| {
                            matches!(
                                &event.payload,
                                JournalPayload::ProcedureRevisionRecorded(_)
                                    | JournalPayload::ProcedureStateRecorded(_)
                                    | JournalPayload::GlobalSupportContractRecorded(_)
                                    | JournalPayload::GlobalSupportValidationRecorded(_)
                            )
                        }) {
                            return Err(StoreError::InvalidInput);
                        }
                        (procedure_revision_id.to_string(), None, None, false)
                    } else {
                        let [procedure] = matching.as_slice() else {
                            return Err(StoreError::InvalidInput);
                        };
                        let Some(expected_draft) = payload.draft() else {
                            return Err(StoreError::InvalidInput);
                        };
                        if procedure.draft != *expected_draft {
                            return Err(StoreError::InvalidInput);
                        }
                        match (payload.as_ref(), proposal.operation) {
                            (
                                evertrace_domain::semantic::ProcedureProposalPayload::Create {
                                    ..
                                },
                                evertrace_domain::semantic::ProposalOperation::Create,
                            ) if proposal.target_id.is_none()
                                && proposal.base_revision_id.is_none()
                                && procedure.parent_revision_id.is_none()
                                && procedure.revision_generation == 1 => {}
                            (
                                evertrace_domain::semantic::ProcedureProposalPayload::Replace {
                                    ..
                                },
                                evertrace_domain::semantic::ProposalOperation::Replace,
                            ) if proposal.target_id
                                == Some(
                                    evertrace_domain::semantic::ProposalTargetId::Procedure(
                                        procedure.procedure_id,
                                    ),
                                )
                                && proposal.base_revision_id == procedure.parent_revision_id
                                && procedure.revision_generation > 1 => {}
                            (
                                evertrace_domain::semantic::ProcedureProposalPayload::Merge {
                                    merged_revision_refs,
                                    ..
                                },
                                evertrace_domain::semantic::ProposalOperation::Merge,
                            ) if proposal.target_id
                                == Some(
                                    evertrace_domain::semantic::ProposalTargetId::Procedure(
                                        procedure.procedure_id,
                                    ),
                                )
                                && proposal.base_revision_id == procedure.parent_revision_id
                                && procedure.revision_generation > 1
                                && procedure
                                    .parent_revision_id
                                    .is_some_and(|base| merged_revision_refs.contains(&base)) => {}
                            _ => return Err(StoreError::InvalidInput),
                        }
                        let target_states = events
                            .iter()
                            .filter_map(|event| match &event.payload {
                                JournalPayload::ProcedureStateRecorded(value)
                                    if value.procedure_revision_id == procedure_revision_id =>
                                {
                                    Some(value.as_ref())
                                }
                                _ => None,
                            })
                            .collect::<Vec<_>>();
                        let [initial_state] = target_states.as_slice() else {
                            return Err(StoreError::InvalidInput);
                        };
                        if initial_state.from_state.is_some()
                            || initial_state.to_state
                                != evertrace_domain::procedure::ProcedurePublicationState::ActiveProbationary
                            || initial_state.reason
                                != evertrace_domain::procedure::ProcedureStateReason::Accepted
                            || initial_state.resume_state.is_some()
                        {
                            return Err(StoreError::InvalidInput);
                        }
                        if let Some(merged_refs) = payload.merged_revision_refs() {
                            for rev_id in merged_refs {
                                require_superseded_state(
                                    *rev_id,
                                    evertrace_domain::procedure::ProcedureStateReason::Replaced,
                                )?;
                            }
                        } else if let Some(parent_revision_id) = procedure.parent_revision_id {
                            require_superseded_state(
                                parent_revision_id,
                                evertrace_domain::procedure::ProcedureStateReason::Replaced,
                            )?;
                        }
                        (
                            procedure_revision_id.to_string(),
                            matches!(
                                procedure.draft.scope,
                                evertrace_domain::procedure::ProcedureScope::Global
                            )
                            .then(|| procedure.draft.support_revision_refs.clone()),
                            None,
                            false,
                        )
                    }
                }
            };
        if forbid_support_contract {
            if events.iter().any(|event| {
                matches!(
                    &event.payload,
                    JournalPayload::GlobalSupportContractRecorded(value)
                        if value.successor_revision_or_membership_ref == successor_ref
                ) || matches!(
                    &event.payload,
                    JournalPayload::GlobalSupportValidationRecorded(value)
                        if value.successor_ref == successor_ref
                )
            }) {
                return Err(StoreError::InvalidInput);
            }
            continue;
        }
        let Some(expected_support_refs) = expected_support_refs else {
            continue;
        };
        let contracts = events
            .iter()
            .filter_map(|event| match &event.payload {
                JournalPayload::GlobalSupportContractRecorded(value)
                    if value.successor_revision_or_membership_ref == successor_ref =>
                {
                    Some(value.as_ref())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let [contract] = contracts.as_slice() else {
            return Err(StoreError::InvalidInput);
        };
        let validations = events
            .iter()
            .filter_map(|event| match &event.payload {
                JournalPayload::GlobalSupportValidationRecorded(value)
                    if value.support_contract_ref == contract.support_contract_revision_id
                        && value.successor_ref == successor_ref
                        && value.dependency_generation == 1
                        && value.state == evertrace_domain::semantic::GlobalSupportState::Valid =>
                {
                    Some(value.as_ref())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let [validation] = validations.as_slice() else {
            return Err(StoreError::InvalidInput);
        };
        if contract.support_revision_refs != expected_support_refs
            || expected_contract_ref
                .is_some_and(|expected| contract.support_contract_revision_id != expected)
            || contract.authorization_revision_refs != vec![proposal.proposal_revision_id]
            || contract.promotion_proposal_revision_id != proposal.proposal_revision_id
            || validation.surviving_support_refs != contract.support_revision_refs
            || !validation.invalid_or_missing_refs.is_empty()
            || validation.provenance_degraded
            || !validation.trigger_refs.is_empty()
            || validation.validator_revision != contract.promotion_validator_revision
        {
            return Err(StoreError::InvalidInput);
        }
        let matching_dirty = events
            .iter()
            .filter_map(|event| match &event.payload {
                JournalPayload::DirtyTarget(value)
                    if value.target_kind == DirtyTargetKind::RuntimeJob
                        && value.target_id == contract.support_contract_revision_id.to_string()
                        && value.source_watermark == 1 =>
                {
                    Some(value)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let [dirty] = matching_dirty.as_slice() else {
            return Err(StoreError::InvalidInput);
        };
        if events
            .iter()
            .filter(|event| {
                matches!(&event.payload, JournalPayload::OutboxEnqueued(value) if &value.dirty == *dirty)
            })
            .count()
            != 1
        {
            return Err(StoreError::InvalidInput);
        }
    }
    for procedure in events.iter().filter_map(|event| match &event.payload {
        JournalPayload::ProcedureRevisionRecorded(value) => Some(value.as_ref()),
        _ => None,
    }) {
        let matching_acceptances = events
            .iter()
            .filter(|event| {
                matches!(&event.payload, JournalPayload::RevisionProposalRecorded(proposal)
                    if proposal.status == evertrace_domain::semantic::ProposalStatus::Accepted
                        && matches!(proposal.acceptance.as_ref().map(|value| &value.accepted_target),
                            Some(evertrace_domain::semantic::AcceptedProposalTarget::Procedure {
                                procedure_id,
                                procedure_revision_id,
                                ..
                            }) if *procedure_id == procedure.procedure_id
                                && *procedure_revision_id == procedure.revision_id))
            })
            .count();
        if matching_acceptances != 1 {
            return Err(StoreError::InvalidInput);
        }
    }
    for contract in events.iter().filter_map(|event| match &event.payload {
        JournalPayload::GlobalSupportContractRecorded(value) => Some(value.as_ref()),
        _ => None,
    }) {
        if events
            .iter()
            .filter(|event| {
                matches!(&event.payload, JournalPayload::RevisionProposalRecorded(proposal)
                    if proposal.proposal_revision_id == contract.promotion_proposal_revision_id
                        && proposal.status == evertrace_domain::semantic::ProposalStatus::Accepted)
            })
            .count()
            != 1
        {
            return Err(StoreError::InvalidInput);
        }
    }
    for atom in events.iter().filter_map(|event| match &event.payload {
        JournalPayload::AtomRecorded(value) if value.accepted_proposal_revision_id.is_some() => {
            Some(value.as_ref())
        }
        _ => None,
    }) {
        if withdrawal_atom == Some(atom.revision_id) {
            continue;
        }
        let (Some(proposal_id), Some(proposal_revision_id)) = (
            atom.accepted_proposal_id,
            atom.accepted_proposal_revision_id,
        ) else {
            return Err(StoreError::InvalidInput);
        };
        let matching = events
            .iter()
            .filter(|event| {
                matches!(
                    &event.payload,
                    JournalPayload::RevisionProposalRecorded(proposal)
                        if proposal.proposal_id == proposal_id
                            && proposal.proposal_revision_id == proposal_revision_id
                            && proposal.status
                                == evertrace_domain::semantic::ProposalStatus::Accepted
                )
            })
            .count();
        if matching != 1 {
            return Err(StoreError::InvalidInput);
        }
    }
    for negative in events.iter().filter_map(|event| match &event.payload {
        JournalPayload::ProcedureNegativeEvidenceRecorded(value) => Some(value.as_ref()),
        _ => None,
    }) {
        let reviews = events
            .iter()
            .filter_map(|event| match &event.payload {
                JournalPayload::ProcedureNegativeReviewRecorded(value)
                    if value.negative_evidence_id == negative.negative_evidence_id
                        && value.review_generation == 1
                        && value.status
                            == evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending =>
                {
                    Some(value.as_ref())
                }
                _ => None,
            })
            .count();
        let states = events
            .iter()
            .filter_map(|event| match &event.payload {
                JournalPayload::ProcedureStateRecorded(value)
                    if value.procedure_revision_id == negative.procedure_revision_id
                        && value.evidence_refs
                            == vec![negative.negative_evidence_id.to_string()] =>
                {
                    Some((value.to_state, value.reason))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let expected_state = match negative.level {
            evertrace_domain::procedure::ProcedureNegativeLevel::Ineffective => None,
            evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm
                if negative.attribution_basis
                    == evertrace_domain::procedure::ProcedureAttributionBasis::ResolvedLocalized =>
            {
                None
            }
            evertrace_domain::procedure::ProcedureNegativeLevel::SuspectedHarm => Some((
                evertrace_domain::procedure::ProcedurePublicationState::ReviewHold,
                evertrace_domain::procedure::ProcedureStateReason::SuspectedHarm,
            )),
            evertrace_domain::procedure::ProcedureNegativeLevel::ConfirmedHarm => Some((
                evertrace_domain::procedure::ProcedurePublicationState::Suspended,
                evertrace_domain::procedure::ProcedureStateReason::ConfirmedHarm,
            )),
        };
        if reviews != 1
            || states.len() > 1
            || states
                .first()
                .is_some_and(|state| Some(*state) != expected_state)
        {
            return Err(StoreError::InvalidInput);
        }
    }
    Ok(())
}

pub(crate) const RECALL_SUPPRESSED_BEFORE_DELIVERY: &str = "suppressed_stale_before_delivery";
pub(crate) const RECALL_SUPPORT_RETIRED: &str = "recall-support-retired-v1";

pub(crate) fn is_recall_retirement(revision: &str) -> bool {
    matches!(
        revision,
        RECALL_SUPPRESSED_BEFORE_DELIVERY | RECALL_SUPPORT_RETIRED
    )
}

pub(crate) fn recall_retirement_body_len<'a>(
    revisions: impl Iterator<Item = &'a str>,
) -> Result<usize, StoreError> {
    let mut body_len = 0;
    let mut suffix = false;
    for revision in revisions {
        if is_recall_retirement(revision) {
            suffix = true;
        } else if suffix {
            return Err(StoreError::InvalidInput);
        } else {
            body_len += 1;
        }
    }
    if body_len == 0 {
        return Err(StoreError::InvalidInput);
    }
    Ok(body_len)
}

pub(crate) fn prepare_command(command: &JournalCommand) -> Result<PreparedCommand, StoreError> {
    let event_count = u16::try_from(command.events.len()).map_err(|_| StoreError::InvalidInput)?;
    if event_count == 0 {
        return Err(StoreError::InvalidInput);
    }
    for draft in &command.events {
        draft.validate()?;
    }
    let body_len = recall_retirement_body_len(
        command
            .events
            .iter()
            .map(|draft| draft.algorithm_revision.as_str()),
    )?;
    let (body, retirements) = command.events.split_at(body_len);
    if retirements
        .iter()
        .any(|draft| !matches!(draft.payload, JournalPayload::RecallLedgerRecorded(_)))
    {
        return Err(StoreError::InvalidInput);
    }
    for outbox in body.iter().filter_map(|draft| {
        if let JournalPayload::OutboxEnqueued(outbox) = &draft.payload {
            Some(outbox)
        } else {
            None
        }
    }) {
        let paired_dirty = body.iter().any(|draft| {
            matches!(&draft.payload, JournalPayload::DirtyTarget(dirty) if dirty == &outbox.dirty)
        });
        if !paired_dirty {
            return Err(StoreError::InvalidInput);
        }
    }
    validate_evidence_command(body)?;
    validate_normalization_command(body)?;
    crate::repository::validate_repository_command(body)?;
    validate_recovery_command(body)?;
    validate_semantic_command(body)?;
    validate_work_identity_command(body)?;
    let command_value = CanonicalValue::Map(vec![
        ("command_id".into(), text(&command.command_id.to_string())),
        (
            "events".into(),
            CanonicalValue::Sequence(
                command
                    .events
                    .iter()
                    .map(JournalEventDraft::canonical_value)
                    .collect(),
            ),
        ),
    ]);
    let command_hash =
        sha256("journal_command_v1", 1, &command_value).map_err(|_| StoreError::Serialization)?;
    let mut events = Vec::with_capacity(command.events.len());
    for (index, draft) in command.events.iter().cloned().enumerate() {
        let ordinal = u16::try_from(index).map_err(|_| StoreError::InvalidInput)?;
        let event_hash = sha256(
            "journal_event_v1",
            1,
            &CanonicalValue::Sequence(vec![
                text(&command.command_id.to_string()),
                integer(ordinal),
            ]),
        )
        .map_err(|_| StoreError::Serialization)?;
        let payload_schema = draft.payload.payload_schema();
        let content_hash = sha256(
            "journal_payload_v1",
            u32::from(payload_schema),
            &draft.payload.canonical_value(),
        )
        .map_err(|_| StoreError::Serialization)?;
        let payload_json = draft.payload.canonical_json()?;
        events.push(PreparedEvent {
            event_id: hex(&event_hash),
            ordinal,
            event_type: draft.payload.event_type(),
            record_class: draft.payload.record_class(),
            payload_schema,
            payload_json,
            content_hash,
            draft,
        });
    }
    Ok(PreparedCommand {
        command_id: command.command_id,
        command_hash,
        event_count,
        events,
    })
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum StoreError {
    #[error("store input is invalid")]
    InvalidInput,
    #[error("store path is invalid")]
    InvalidPath,
    #[error("store path has an invalid type")]
    InvalidType,
    #[error("store path has the wrong owner")]
    WrongOwner,
    #[error("store path permissions are invalid")]
    InvalidPermissions,
    #[error("another store writer is active")]
    WriterAlreadyRunning,
    #[error("journal command conflicts with an existing command")]
    IdempotencyConflict,
    #[error("journal frontier changed before command append")]
    StaleFrontier,
    #[error("S10 reconciliation dependency closure exceeds its safety ceiling")]
    ReconciliationDependencyOverflow,
    #[error("store data is corrupt")]
    StoreCorrupt,
    #[error("store migration failed")]
    Migration,
    #[error("store projection failed")]
    Projection,
    #[error("store serialization failed")]
    Serialization,
    #[error("store search engine operation failed")]
    SearchEngine,
    #[error("store I/O operation failed")]
    Io,
}

impl fmt::Display for DirtyTargetKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

fn validate_dirty(value: &DirtyTarget) -> Result<(), StoreError> {
    validate_identifier(&value.target_id)?;
    validate_identifier(&value.algorithm_revision)
}

fn validate_job(value: &DurableJob) -> Result<(), StoreError> {
    for item in [
        value.idempotency_key.as_str(),
        value.target_revision.as_str(),
        value.kind.as_str(),
        value.algorithm_revision.as_str(),
    ] {
        validate_identifier(item)?;
    }
    validate_optional_identifier(value.model_id.as_deref())?;
    validate_optional_identifier(
        value
            .terminal
            .as_ref()
            .and_then(|terminal| terminal.result_ref.as_deref()),
    )?;
    let synthesis = matches!(
        value.kind.as_str(),
        SEMANTIC_SYNTHESIS_JOB_KIND
            | PHASE_REFINEMENT_JOB_KIND
            | ASSET_EXTRACTION_JOB_KIND
            | PROCEDURE_DISTILLATION_JOB_KIND
            | DEEP_DREAM_JOB_KIND
    ) || matches!(
        value.kind.as_str(),
        "procedure_review_v1" | SESSION_SEGMENTATION_JOB_KIND
    ) && value.model_id.is_some();
    let import = value.kind == "session_import_v1";
    if value.target_generation == 0
        || value.attempt == 0
        || value.backoff_until_us.is_some_and(|time| time < 0)
        || value.lease_until_us.is_some_and(|time| time <= 0)
        || (value.state == JobStatus::Leased) != value.lease_until_us.is_some()
        || value.budget.max_items == 0
            && value.kind != crate::purge::REPOSITORY_SCOPE_PURGE_JOB_KIND
        || value.budget.max_wall_time_ms == 0
        || value.budget.max_bytes == Some(0)
        || value.budget.max_input_tokens == Some(0)
        || value.budget.max_output_tokens == Some(0)
        || value.budget.max_calls == Some(0)
        || synthesis != value.model_id.is_some()
        || synthesis
            && (value.budget.max_bytes.is_none()
                || value.budget.max_input_tokens.is_none()
                || value.budget.max_output_tokens.is_none()
                || value.budget.max_calls.is_none())
        || import
            && (value.budget.max_bytes.is_none()
                || value.budget.max_input_tokens.is_some()
                || value.budget.max_output_tokens.is_some()
                || value.budget.max_calls.is_some())
        || !synthesis
            && !import
            && (value.model_id.is_some()
                || value.budget.max_input_tokens.is_some()
                || value.budget.max_output_tokens.is_some()
                || value.budget.max_calls.is_some())
        || matches!(value.state, JobStatus::Queued | JobStatus::Leased) != value.terminal.is_none()
        || matches!(value.state, JobStatus::Succeeded)
            != matches!(
                value.terminal.as_ref().map(|terminal| terminal.outcome),
                Some(JobTerminalOutcome::Succeeded)
            )
        || matches!(value.state, JobStatus::Failed)
            != matches!(
                value.terminal.as_ref().map(|terminal| terminal.outcome),
                Some(JobTerminalOutcome::Failed)
            )
        || value.terminal.as_deref().is_some_and(|terminal| {
            (terminal.outcome == JobTerminalOutcome::Succeeded)
                != (terminal.reason == JobTerminalReason::Completed)
        })
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

fn validate_identifier(value: &str) -> Result<(), StoreError> {
    if value.is_empty()
        || value.len() > MAX_IDENTIFIER_BYTES
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

fn validate_optional_identifier(value: Option<&str>) -> Result<(), StoreError> {
    value.map_or(Ok(()), validate_identifier)
}

pub fn source_revision_ref(
    source_instance_id: &SourceInstanceId,
    source_revision: &SourceRevision,
) -> String {
    format!(
        "{}@{}",
        source_instance_id.as_str(),
        source_revision.as_str()
    )
}

fn require_unique_values<T: Ord>(values: &[T]) -> Result<(), StoreError> {
    if values
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != values.len()
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

fn validate_work_identity_command(events: &[JournalEventDraft]) -> Result<(), StoreError> {
    let tasks = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::TaskRecorded(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut by_id = std::collections::BTreeMap::new();
    for task in &tasks {
        if by_id.insert(task.task_id, *task).is_some() {
            return Err(StoreError::InvalidInput);
        }
    }
    for task in &tasks {
        if !task.split_into_task_ids.is_empty() {
            if task.predecessor_revision_id.is_none() || !task.lifecycle.is_terminal() {
                return Err(StoreError::InvalidInput);
            }
            for child_id in &task.split_into_task_ids {
                let child = by_id.get(child_id).ok_or(StoreError::InvalidInput)?;
                if child.split_from_task_id != Some(task.task_id)
                    || child.predecessor_revision_id.is_some()
                {
                    return Err(StoreError::InvalidInput);
                }
            }
        }
        if let Some(source_id) = task.split_from_task_id {
            let source = by_id.get(&source_id).ok_or(StoreError::InvalidInput)?;
            if !source.split_into_task_ids.contains(&task.task_id) {
                return Err(StoreError::InvalidInput);
            }
        }
        if !task.merged_from_task_ids.is_empty() {
            for source_id in &task.merged_from_task_ids {
                let source = by_id.get(source_id).ok_or(StoreError::InvalidInput)?;
                if source.merged_into_task_id != Some(task.task_id)
                    || source.predecessor_revision_id.is_none()
                    || !source.lifecycle.is_terminal()
                {
                    return Err(StoreError::InvalidInput);
                }
            }
        }
        if let Some(target_id) = task.merged_into_task_id {
            let target = by_id.get(&target_id).ok_or(StoreError::InvalidInput)?;
            if !target.merged_from_task_ids.contains(&task.task_id) {
                return Err(StoreError::InvalidInput);
            }
        }
    }
    Ok(())
}

fn validate_evidence_command(events: &[JournalEventDraft]) -> Result<(), StoreError> {
    let has_evidence = events.iter().any(|event| {
        matches!(
            &event.payload,
            JournalPayload::SourceRevisionRecorded(_)
                | JournalPayload::SourceReceiptRecorded(_)
                | JournalPayload::SourceObservationRecorded(_)
                | JournalPayload::SourceIngestWatermark(_)
                | JournalPayload::EvidenceSurfaceRecorded(_)
        )
    });
    if !has_evidence {
        return Ok(());
    }
    let receipts = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::SourceReceiptRecorded(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let observations = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::SourceObservationRecorded(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let watermarks = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::SourceIngestWatermark(value) => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();
    let surfaces = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::EvidenceSurfaceRecorded(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let surface_dirty = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::DirtyTarget(value)
                if value.target_kind == DirtyTargetKind::EvidenceSurface =>
            {
                Some(value)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let normalization_dirty = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::DirtyTarget(value)
                if value.target_kind == DirtyTargetKind::PhysicalNormalization =>
            {
                Some(value)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if receipts.is_empty()
        && observations.is_empty()
        && watermarks.len() == 1
        && surfaces.is_empty()
        && surface_dirty.is_empty()
        && normalization_dirty.is_empty()
        && events.iter().any(|event| match &event.payload {
            JournalPayload::SessionImportEventRecorded(session) => {
                session.source_instance_id.as_deref()
                    == Some(watermarks[0].source_instance_id.as_str())
            }
            _ => false,
        })
    {
        return Ok(());
    }
    if receipts.len() == 1 {
        if observations.len() != 1
            || watermarks.len() != 1
            || normalization_dirty.len() > 1
            || surfaces.len() > 1
        {
            return Err(StoreError::InvalidInput);
        }
        let receipt = receipts[0];
        let observation = observations[0];
        let watermark = watermarks[0];
        let allow_elided_surface_dirty = (surfaces.len() == 1
            && crate::session_import::is_session_import_source(
                watermark.source_instance_id.as_str(),
            ))
            || crate::session_import::is_weak_session_import_observation(observation, receipt);
        if surface_dirty.len() > 1 || (surface_dirty.is_empty() && !allow_elided_surface_dirty) {
            return Err(StoreError::InvalidInput);
        }
        let surface_dirty = surface_dirty.first().copied();
        let normalization_dirty = normalization_dirty.first().copied();
        if normalization_dirty.is_none()
            && !crate::session_import::is_weak_session_import_observation(observation, receipt)
        {
            return Err(StoreError::InvalidInput);
        }
        let historical_prefix_receipt =
            crate::session_import::is_session_import_source(watermark.source_instance_id.as_str())
                && watermark.earlier_prefix.as_ref().is_some_and(|prefix| {
                    prefix.digest.is_some()
                        && receipt.source_byte_range.as_ref().is_some_and(|range| {
                            range.start < range.end
                                && range.end == receipt.source_sequence
                                && range.end == prefix.through_byte
                                && range.end <= prefix.fence_byte
                        })
                });
        if receipt.source_observation_id != observation.source_observation_id
            || receipt.source_receipt_id != observation.source_receipt_ref
            || receipt.source_instance_id != observation.source_instance_id
            || receipt.source_revision != observation.source_revision
            || receipt.source_record_identity != observation.source_record_identity
            || receipt.source_instance_id != watermark.source_instance_id
            || receipt.source_revision != watermark.source_revision
            || (receipt.source_sequence != watermark.source_sequence && !historical_prefix_receipt)
            || surface_dirty.is_some_and(|dirty| {
                dirty.target_id != observation.source_observation_id.to_string()
                    || dirty.source_watermark != receipt.source_sequence
            })
            || normalization_dirty.is_some_and(|dirty| {
                dirty.target_id != observation.source_observation_id.to_string()
                    || dirty.source_watermark != receipt.source_sequence
            })
            || surfaces.first().is_some_and(|surface| {
                surface.source_observation_revision_ref != observation.source_observation_id
            })
        {
            return Err(StoreError::InvalidInput);
        }
        for revision in events.iter().filter_map(|event| match &event.payload {
            JournalPayload::SourceRevisionRecorded(value) => Some(value),
            _ => None,
        }) {
            if revision.source_instance_id != receipt.source_instance_id
                || revision.source_revision != receipt.source_revision
                || revision.mode != receipt.source_revision_mode
                || revision.previous_source_revision != receipt.previous_source_revision
            {
                return Err(StoreError::InvalidInput);
            }
        }
        return Ok(());
    }

    if receipts.is_empty()
        || observations.len() != receipts.len()
        || watermarks.len() != 1
        || surface_dirty.len() > receipts.len()
        || normalization_dirty.len() > receipts.len()
        || surfaces.len() > receipts.len()
    {
        return Err(StoreError::InvalidInput);
    }
    let watermark = watermarks[0];
    if !crate::session_import::is_session_import_source(watermark.source_instance_id.as_str()) {
        return Err(StoreError::InvalidInput);
    }
    let mut obs_by_id = std::collections::BTreeMap::new();
    for observation in &observations {
        if obs_by_id
            .insert(observation.source_observation_id, *observation)
            .is_some()
        {
            return Err(StoreError::InvalidInput);
        }
    }
    let mut seq_by_obs = std::collections::BTreeMap::new();
    let mut non_weak_obs = std::collections::BTreeSet::new();
    let mut prev_end: Option<u64> = None;
    for receipt in &receipts {
        let Some(observation) = obs_by_id.get(&receipt.source_observation_id).copied() else {
            return Err(StoreError::InvalidInput);
        };
        let Some(range) = receipt.source_byte_range.as_ref() else {
            return Err(StoreError::InvalidInput);
        };
        if range.start >= range.end
            || range.end != receipt.source_sequence
            || prev_end.is_some_and(|prev| range.start != prev)
            || receipt.source_receipt_id != observation.source_receipt_ref
            || receipt.source_instance_id != observation.source_instance_id
            || receipt.source_revision != observation.source_revision
            || receipt.source_record_identity != observation.source_record_identity
            || receipt.source_instance_id != watermark.source_instance_id
            || receipt.source_revision != watermark.source_revision
        {
            return Err(StoreError::InvalidInput);
        }
        prev_end = Some(range.end);
        seq_by_obs.insert(observation.source_observation_id, receipt.source_sequence);
        if !crate::session_import::is_weak_session_import_observation(observation, receipt) {
            non_weak_obs.insert(observation.source_observation_id);
        }
    }
    let last_receipt = receipts[receipts.len() - 1];
    let historical_prefix_batch = watermark.earlier_prefix.as_ref().is_some_and(|prefix| {
        prefix.digest.is_some()
            && last_receipt.source_sequence == prefix.through_byte
            && last_receipt.source_sequence <= prefix.fence_byte
            && receipts[0]
                .source_byte_range
                .as_ref()
                .is_some_and(|first| first.end <= prefix.fence_byte)
    });
    if last_receipt.source_sequence != watermark.source_sequence && !historical_prefix_batch {
        return Err(StoreError::InvalidInput);
    }
    let mut surfaced_obs = std::collections::BTreeSet::new();
    for surface in &surfaces {
        if !seq_by_obs.contains_key(&surface.source_observation_revision_ref)
            || !surfaced_obs.insert(surface.source_observation_revision_ref)
        {
            return Err(StoreError::InvalidInput);
        }
    }
    let mut surface_dirty_obs = std::collections::BTreeSet::new();
    for dirty in &surface_dirty {
        let Ok(obs_id) = dirty
            .target_id
            .parse::<evertrace_domain::ids::SourceObservationId>()
        else {
            return Err(StoreError::InvalidInput);
        };
        if seq_by_obs.get(&obs_id) != Some(&dirty.source_watermark)
            || !surface_dirty_obs.insert(obs_id)
        {
            return Err(StoreError::InvalidInput);
        }
    }
    for obs_id in seq_by_obs.keys() {
        if non_weak_obs.contains(obs_id)
            && !surfaced_obs.contains(obs_id)
            && !surface_dirty_obs.contains(obs_id)
        {
            return Err(StoreError::InvalidInput);
        }
    }
    let mut norm_dirty_obs = std::collections::BTreeSet::new();
    for dirty in &normalization_dirty {
        let Ok(obs_id) = dirty
            .target_id
            .parse::<evertrace_domain::ids::SourceObservationId>()
        else {
            return Err(StoreError::InvalidInput);
        };
        if seq_by_obs.get(&obs_id) != Some(&dirty.source_watermark)
            || !non_weak_obs.contains(&obs_id)
            || !norm_dirty_obs.insert(obs_id)
        {
            return Err(StoreError::InvalidInput);
        }
    }
    if norm_dirty_obs.len() != non_weak_obs.len() {
        return Err(StoreError::InvalidInput);
    }
    let mut rev_count = 0_usize;
    let first_receipt = receipts[0];
    for revision in events.iter().filter_map(|event| match &event.payload {
        JournalPayload::SourceRevisionRecorded(value) => Some(value),
        _ => None,
    }) {
        rev_count += 1;
        if rev_count > 1
            || revision.source_instance_id != first_receipt.source_instance_id
            || revision.source_revision != first_receipt.source_revision
            || revision.mode != first_receipt.source_revision_mode
            || revision.previous_source_revision != first_receipt.previous_source_revision
        {
            return Err(StoreError::InvalidInput);
        }
    }
    Ok(())
}

fn validate_normalization_command(events: &[JournalEventDraft]) -> Result<(), StoreError> {
    let occurrences = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::HostOccurrenceNormalized(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let operations = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::OperationDerived(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let effects = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::ScopeEffectDerived(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let watermarks = events
        .iter()
        .filter_map(|event| match &event.payload {
            JournalPayload::NormalizationWatermark(value) => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();
    if occurrences.is_empty()
        && operations.is_empty()
        && effects.is_empty()
        && watermarks.is_empty()
    {
        return Ok(());
    }
    if occurrences.is_empty() || watermarks.is_empty() {
        return Err(StoreError::InvalidInput);
    }
    let occurrence_ids = occurrences
        .iter()
        .map(|value| value.host_occurrence_id)
        .collect::<std::collections::BTreeSet<_>>();
    let operation_ids = operations
        .iter()
        .map(|value| value.operation_id)
        .collect::<std::collections::BTreeSet<_>>();
    let effect_ids = effects
        .iter()
        .map(|value| value.scope_effect_id)
        .collect::<std::collections::BTreeSet<_>>();
    if occurrence_ids.len() != occurrences.len()
        || operation_ids.len() != operations.len()
        || effect_ids.len() != effects.len()
        || operations
            .iter()
            .any(|operation| !occurrence_ids.contains(&operation.host_occurrence_id))
        || effects
            .iter()
            .any(|effect| !operation_ids.contains(&effect.operation_id))
        || operations.iter().any(|operation| {
            operation
                .scope_effect_ids
                .iter()
                .any(|id| !effect_ids.contains(id))
        })
        || watermarks.iter().any(|watermark| {
            !occurrences.iter().any(|occurrence| {
                occurrence
                    .source_observation_refs
                    .contains(&watermark.source_observation_id)
                    && occurrence.correlation_resolver_version == watermark.resolver_version
            })
        })
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

fn tagged(kind: &str, entries: Vec<(&str, CanonicalValue)>) -> CanonicalValue {
    CanonicalValue::Map(vec![
        ("kind".into(), text(kind)),
        (
            "value".into(),
            CanonicalValue::Map(
                entries
                    .into_iter()
                    .map(|(key, value)| (key.into(), value))
                    .collect(),
            ),
        ),
    ])
}

fn scope_value(value: &EventScope) -> CanonicalValue {
    text(&serde_json::to_string(value).expect("event scope serializes"))
}

fn text(value: &str) -> CanonicalValue {
    CanonicalValue::String(value.to_owned())
}

fn optional_text(value: Option<&str>) -> CanonicalValue {
    value.map_or(CanonicalValue::Null, text)
}

fn integer(value: impl Into<i128>) -> CanonicalValue {
    CanonicalValue::Integer(value.into())
}

fn length_key(parts: &[&str]) -> String {
    let mut output = String::new();
    for part in parts {
        output.push_str(&part.len().to_string());
        output.push(':');
        output.push_str(part);
    }
    output
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    #[test]
    fn canonical_json_comparison_requires_the_exact_complete_bytes() {
        let payload = super::JournalPayload::ConfigAudit(super::ConfigAudit {
            config_version: 1,
            effective_config_hash: [7; 32],
            reload: None,
        });
        let canonical = payload.canonical_json().unwrap();
        let mut reused_scratch = b"stale bytes".to_vec();
        payload.canonical_json_into(&mut reused_scratch).unwrap();
        assert_eq!(reused_scratch, serde_json::to_vec(&payload).unwrap());
        assert_eq!(std::str::from_utf8(&reused_scratch).unwrap(), canonical);
        assert!(payload.matches_canonical_json(&canonical).unwrap());
        assert!(
            !payload
                .matches_canonical_json(&canonical[..canonical.len() - 1])
                .unwrap()
        );
        assert!(
            !payload
                .matches_canonical_json(&format!("{canonical}\n"))
                .unwrap()
        );
        let changed = canonical.replacen("\"config_version\":1", "\"config_version\":2", 1);
        assert_ne!(changed, canonical);
        assert!(!payload.matches_canonical_json(&changed).unwrap());
    }

    #[test]
    fn legacy_config_audit_keeps_its_original_json_and_canonical_shape() {
        use super::*;
        let audit = ConfigAudit {
            config_version: 1,
            effective_config_hash: [7; 32],
            reload: None,
        };
        let json = serde_json::to_value(&audit).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 2);
        assert_eq!(serde_json::from_value::<ConfigAudit>(json).unwrap(), audit);
        let wire = serde_json::to_string(&audit).unwrap();
        let payload = JournalPayload::ConfigAudit(audit);
        assert_eq!(
            payload.canonical_value(),
            CanonicalValue::Map(vec![
                ("kind".into(), CanonicalValue::String("config_audit".into())),
                (
                    "value".into(),
                    CanonicalValue::Map(vec![(
                        "closed_payload_json".into(),
                        CanonicalValue::String(wire),
                    )])
                ),
            ])
        );
    }
    use super::*;

    fn direct_range() -> SourceCloseRange {
        SourceCloseRange {
            source_instance_id: SourceInstanceId::parse("source-a").unwrap(),
            source_revision: SourceRevision::parse("revision-a").unwrap(),
            eligible_event_manifest_refs: vec!["eligible-a".into()],
            first_sequence: 1,
            close_watermark: 3,
            observed_through_sequence: 3,
            admission_failure_observability: AdmissionFailureObservability::Complete,
            independent_reconciliation: None,
        }
    }

    #[test]
    fn source_close_decision_is_derived_and_tamper_evident() {
        let lane_id = ExecutionLaneId::new_v7();
        let passed = SourceCloseReconciliation::new(
            "close-proof-a",
            lane_id,
            vec![direct_range()],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(passed.decision(), SourceCloseDecision::Passed);

        let failed = SourceCloseReconciliation::new(
            "close-proof-b",
            lane_id,
            vec![direct_range()],
            vec!["gap-a".into()],
            Vec::new(),
        )
        .unwrap();
        assert_eq!(failed.decision(), SourceCloseDecision::Failed);

        let mut encoded = serde_json::to_value(&passed).unwrap();
        encoded["decision"] = serde_json::Value::String("failed".into());
        let forged: SourceCloseReconciliation = serde_json::from_value(encoded).unwrap();
        assert_eq!(forged.validate(), Err(StoreError::InvalidInput));
    }

    #[test]
    fn independent_source_must_be_distinct_and_cover_the_closed_range() {
        let mut range = direct_range();
        range.admission_failure_observability = AdmissionFailureObservability::Unavailable;
        range.independent_reconciliation = Some(IndependentSourceReconciliation {
            source_instance_id: range.source_instance_id.clone(),
            source_revision: range.source_revision.clone(),
            first_sequence: 1,
            last_sequence: 3,
            evidence_refs: vec!["independent-a".into()],
        });
        assert_eq!(
            SourceCloseReconciliation::new(
                "close-proof-c",
                ExecutionLaneId::new_v7(),
                vec![range],
                Vec::new(),
                Vec::new(),
            ),
            Err(StoreError::InvalidInput)
        );

        let mut distinct = direct_range();
        distinct.admission_failure_observability = AdmissionFailureObservability::Unavailable;
        distinct.independent_reconciliation = Some(IndependentSourceReconciliation {
            source_instance_id: SourceInstanceId::parse("source-independent").unwrap(),
            source_revision: SourceRevision::parse("revision-independent").unwrap(),
            first_sequence: 100,
            last_sequence: 102,
            evidence_refs: vec!["mapping-not-proven".into()],
        });
        let reconciliation = SourceCloseReconciliation::new(
            "close-proof-d",
            ExecutionLaneId::new_v7(),
            vec![distinct],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(reconciliation.decision(), SourceCloseDecision::Failed);
    }

    #[test]
    fn session_segmentation_job_supports_llm_and_deterministic_budgets() {
        let mut llm_job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: "session_episode_segmentation:sess-1:1:8".into(),
            target_revision: "sess-1".into(),
            target_watermark: 8,
            target_generation: 1,
            kind: SESSION_SEGMENTATION_JOB_KIND.into(),
            algorithm_revision: SESSION_SEGMENTATION_JOB_KIND.into(),
            model_id: Some("model-a".into()),
            priority: 10,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1; 32],
            budget: JobBudget {
                max_items: 32,
                max_bytes: Some(65_536),
                max_input_tokens: Some(8_192),
                max_output_tokens: Some(2_048),
                max_calls: Some(1),
                max_wall_time_ms: 30_000,
            },
            terminal: None,
            lease_until_us: None,
        };
        assert!(validate_job(&llm_job).is_ok());

        let deterministic_job = DurableJob {
            model_id: None,
            budget: JobBudget {
                max_items: 32,
                max_bytes: Some(65_536),
                max_input_tokens: None,
                max_output_tokens: None,
                max_calls: None,
                max_wall_time_ms: 30_000,
            },
            ..llm_job.clone()
        };
        assert!(validate_job(&deterministic_job).is_ok());

        llm_job.budget.max_calls = None;
        assert_eq!(validate_job(&llm_job), Err(StoreError::InvalidInput));
    }

    #[test]
    fn coalesced_session_import_batch_validates_and_rejects_invalid_batches() {
        use evertrace_domain::evidence::{
            CaptureCompleteness, ContentTrust, EvidenceByteRange, EvidenceSourceKind,
            EvidenceSurface, HostCorrelationEvidence, IdentityStrength, InstructionAuthority,
            ObservationRole, SourceArchiveMode, SourceObservation, SourceReceipt,
            SourceRecordIdentity, SourceRevisionMode, SourceRole, evidence_span_hash, hex,
            payload_fingerprint, source_observation_id, source_receipt_id,
        };

        let build_pair = |instance: &SourceInstanceId,
                          revision: &SourceRevision,
                          start: u64,
                          end: u64,
                          with_surface: bool| {
            let record = SourceRecordIdentity::parse(format!("bytes:{start}-{end}")).unwrap();
            let obs_id = source_observation_id(instance, revision, &record).unwrap();
            let rec_id = source_receipt_id(instance, revision, &record).unwrap();
            let text = format!("line {start}-{end}");
            let cas_ref = hex(&payload_fingerprint(1, text.as_bytes(), None).unwrap());
            let receipt = SourceReceipt {
                source_receipt_id: rec_id,
                source_observation_id: obs_id,
                source_kind: EvidenceSourceKind::CodexSessionJsonl,
                identity_domain: "codex-session-jsonl-v1".into(),
                source_instance_id: instance.clone(),
                source_revision: revision.clone(),
                source_revision_mode: SourceRevisionMode::Append,
                previous_source_revision: None,
                source_ref: "session:s1".into(),
                source_session_ref: "s1".into(),
                source_sequence: end,
                source_sequence_origin: Some(0),
                close_watermark: None,
                source_record_identity: record.clone(),
                event_time_us: 100,
                event_time_provenance: None,
                recorded_at_us: 100,
                identity_strength: IdentityStrength::StableSourceSequence,
                capture_completeness: CaptureCompleteness::Complete,
                observation_role: ObservationRole::Message,
                cas_ref: cas_ref.clone(),
                protected_length: text.len() as u64,
                original_length: text.len() as u64,
                protected_secret_digest: None,
                redaction_spans: Vec::new(),
                protected_presentation: None,
                archive_mode: SourceArchiveMode::Exact,
                source_byte_range: Some(EvidenceByteRange { start, end }),
                spool_byte_range: EvidenceByteRange { start, end },
                adapter_manifest_ref: "codex-session-import-v1".into(),
                eligible_event_manifest_ref: "codex-session-import-events-v1".into(),
                adapter_revision: 1,
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
                protection_key_generation: 1,
                repository_instance_id: None,
                worktree_instance_id: None,
                task_id: None,
                lifecycle: None,
                unsupported_record_classification: None,
            };
            let obs = SourceObservation {
                source_observation_id: obs_id,
                source_receipt_ref: rec_id,
                source_instance_id: instance.clone(),
                source_revision: revision.clone(),
                source_record_identity: record,
                source_role: SourceRole::Imported,
                content_trust: ContentTrust::ImportedClaim,
                identity_strength: IdentityStrength::StableSourceSequence,
                capture_completeness: CaptureCompleteness::Complete,
                observation_role: ObservationRole::Message,
                payload_fingerprint: cas_ref,
                correlation: HostCorrelationEvidence {
                    occurrence_schema_version: 1,
                    host_instance_id: None,
                    host_trace_lineage_id: None,
                    host_lane_key: None,
                    canonical_event_family: None,
                    native_request_id: None,
                    physical_execution_ordinal: None,
                    pairing_role: ObservationRole::Message,
                    field_provenance: Vec::new(),
                    adapter_manifest_ref: "codex-session-import-v1".into(),
                    adapter_revision: 1,
                    strong_gate_receipt_ref: None,
                    admission: evertrace_domain::evidence::CorrelationAdmission::Unavailable,
                    partial_correlation_ref: None,
                    possible_duplicate_group_id: None,
                },
                source_local_evidence: None,
                scope_effect_claims: Vec::new(),
                adapter_revision: 1,
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
            };
            let mut drafts = vec![
                JournalEventDraft::runtime(
                    100,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
                ),
                JournalEventDraft::runtime(
                    100,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::SourceObservationRecorded(Box::new(obs.clone())),
                ),
            ];
            if !crate::session_import::is_weak_session_import_observation(&obs, &receipt) {
                drafts.push(JournalEventDraft::runtime(
                    100,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: obs_id.to_string(),
                        algorithm_revision: "capture-v1".into(),
                        source_watermark: end,
                    }),
                ));
            }
            if with_surface {
                let surface = EvidenceSurface {
                    source_observation_revision_ref: obs_id,
                    source_role: SourceRole::Imported,
                    content_trust: ContentTrust::ImportedClaim,
                    instruction_authority: InstructionAuthority::None,
                    task_id: None,
                    repository_instance_id: None,
                    worktree_instance_id: None,
                    event_time_us: 100,
                    recorded_at_us: 100,
                    source_sequence: end,
                    capture_completeness: CaptureCompleteness::Complete,
                    canonicalization_version: 1,
                    span_hash: hex(&evidence_span_hash(obs_id, 1, &text).unwrap()),
                    projection_generation: 1,
                    protected_text: text,
                };
                drafts.push(JournalEventDraft::runtime(
                    100,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(surface)),
                ));
            }
            drafts
        };

        let rev = SourceRevision::parse("rev-1").unwrap();
        let sess_inst = SourceInstanceId::parse("session-rollout:s1:s1").unwrap();
        let mut valid_drafts = build_pair(&sess_inst, &rev, 0, 10, true);
        valid_drafts.extend(build_pair(&sess_inst, &rev, 10, 22, true));
        valid_drafts.push(JournalEventDraft::runtime(
            100,
            [1; 32],
            "capture-v1",
            JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                source_instance_id: sess_inst.clone(),
                source_revision: rev.clone(),
                source_sequence: 22,
                confirmed_prefix_digest: Some("a".repeat(64)),
                earlier_prefix: None,
            }),
        ));
        assert!(
            prepare_command(&JournalCommand::new(CommandId::new_v7(), valid_drafts).unwrap())
                .is_ok()
        );

        // Gap in source_byte_range must be rejected.
        let mut gap_drafts = build_pair(&sess_inst, &rev, 0, 10, true);
        gap_drafts.extend(build_pair(&sess_inst, &rev, 12, 22, true));
        gap_drafts.push(JournalEventDraft::runtime(
            100,
            [1; 32],
            "capture-v1",
            JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                source_instance_id: sess_inst,
                source_revision: rev.clone(),
                source_sequence: 22,
                confirmed_prefix_digest: Some("a".repeat(64)),
                earlier_prefix: None,
            }),
        ));
        assert_eq!(
            prepare_command(&JournalCommand::new(CommandId::new_v7(), gap_drafts).unwrap()).err(),
            Some(StoreError::InvalidInput)
        );

        // Non-session-import multi-receipt command must be rejected.
        let hook_inst = SourceInstanceId::parse("hook-instance:h1").unwrap();
        let mut hook_drafts = build_pair(&hook_inst, &rev, 0, 10, true);
        hook_drafts.extend(build_pair(&hook_inst, &rev, 10, 20, true));
        hook_drafts.push(JournalEventDraft::runtime(
            100,
            [1; 32],
            "capture-v1",
            JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                source_instance_id: hook_inst,
                source_revision: rev,
                source_sequence: 20,
                confirmed_prefix_digest: None,
                earlier_prefix: None,
            }),
        ));
        assert_eq!(
            prepare_command(&JournalCommand::new(CommandId::new_v7(), hook_drafts).unwrap()).err(),
            Some(StoreError::InvalidInput)
        );
    }
}
