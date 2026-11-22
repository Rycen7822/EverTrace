use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    evidence::{
        CaptureGapMarkerEvidence, CaptureOutageInterval, EvidenceSurface, HostOccurrence,
        Operation, ScopeEffect, SourceInstanceId, SourceObservation, SourceReceipt, SourceRevision,
        SourceRevisionMode, hex, payload_fingerprint,
    },
    ids::{
        AtomId, AttemptId, CaptureOutageIntervalId, CasId, CompetingAttemptGroupId,
        ExecutionLaneId, ExperimentRunId, HostOccurrenceId, IntegrationEventId, JobId,
        OperationBurstId, OperationId, ProcedureId, ProcedureNegativeEvidenceId, ProcedureUsageId,
        RecoveryApplicationId, RecoveryBundleId, RecoveryCaptureRequestId, RepositoryId,
        ResultEvidenceId, RevisionProposalId, ScopeEffectId, SourceObservationId, SourceReceiptId,
        TaskId, WorkArtifactId, WorkBindingRevisionId, WorkEpisodeId, WorkstreamId, WorktreeId,
        WorktreeSnapshotId, WorktreeTransitionId,
    },
    procedure::{ProcedureRevision, ProcedureScope, ProcedureUsageRevision},
    purge::{
        ObjectDeletionGuards, ObjectDeletionLedgerEvent, ObjectDeletionPhase, ObjectDeletionTarget,
        ObjectReauthorizationIntent, ScopePurgeStage, ScopePurgeTarget,
    },
    repository::{
        IntegrationEvent, LineageAssessment, RecoveryApplication, RecoveryBundle,
        RecoveryCaptureRequest, RepositoryInstance, WorktreeInstance, WorktreeSnapshot,
        WorktreeTransition,
    },
    revision::RevisionId,
    semantic::{
        AcceptedProposalTarget, Atom, AtomLifecycleStatus, AtomProposalPayload, CoreMembership,
        CoreMembershipProposalPayload, EvidenceCompleteness, GlobalSuccessorSupportContract,
        GlobalSupportState, GlobalSupportValidationEvent, ParserStatus, ProcedureProposalPayload,
        ProposalAcceptanceAuthority, ProposalOperation, ProposalPayload, ProposalStatus,
        ProposalTargetId, ResultEvidence, ResultScope, RevisionProposal,
        TUI_ACCEPTANCE_EVENT_MANIFEST_REF, UserAuthorizationMode, VerifierStatus,
    },
    work::{
        ActiveWorkContext, AssignmentStatus, Attempt, AttemptAdoptionStatus, AttemptBindingStatus,
        AttemptExecutionStatus, AttemptLifecycleStatus, AttemptOutcomeState, AttemptVerification,
        CaptureReceipt, CompetingAttemptGroup, CompetingResolutionStatus, ExecutionLane,
        ExperimentRun, LaneStatus, OperationBurst, ResumeStateAssessment, RunContractValidity,
        RunExecutionStatus, RunObservability, SegmentationCorrection, SourceCoverage, Task,
        TaskIdentityConfidence, WorkArtifact, WorkBindingRevision, WorkCheckpoint, WorkEpisode,
        Workstream,
    },
};

use crate::{
    command::{
        ATOM_RECORDED_EVENT_TYPE, DirtyTarget, DirtyTargetKind, DurableJob, JobStatus,
        JobTerminalReason, JournalCommand, JournalPayload, JournalPayloadRef,
        NormalizationWatermark, ObjectFamily, OutboxEntry, SourceCloseDecision,
        SourceCloseReconciliation, SourceIngestWatermark, SourceKind, SourceRevisionRecorded,
        StoreError, WatermarkAdvanced, source_revision_ref,
    },
    journal::{JournalRow, validate_journal_rows},
    objects::{OBJECTS_CHECKPOINT_ID, ObjectRow, ObjectRowClass, ObjectRowKind},
    purge::{
        ObjectDeletionCandidateAdmission, ObjectDeletionRevisionFact, ObjectDeletionSourceContext,
        ObjectDeletionState, ScopePurgeState, derive_object_deletion_preview, filter_product_rows,
    },
    sqlite_state::{ObjectReconcile, SqliteHandle},
};

mod autoresearch;
mod compiled;
mod inventory;
mod memories;
pub use compiled::{CompiledDirectoryContext, CompiledEntriesContext, CompiledSourceReference};
mod overview;
mod procedure;
mod procedure_effect;
mod procedure_validation;
mod recall_ledger;
#[path = "recall_projection.rs"]
mod recall_projection;
mod recovery;
mod references;
mod scenario_core;
mod segmentation;
mod semantic;
mod source_archive;
pub use references::{ReferenceReadContext, select_object_row_rows, source_references_for};
mod source_catalog;
pub use source_archive::SourceArchiveMetadataContext;
pub(crate) mod synthesis;
pub use autoresearch::AutoresearchCurrentView;
use autoresearch::{record_artifact, record_result, record_run};
pub use inventory::{
    INVENTORY_JOB_KIND, INVENTORY_OBJECT_KIND, InventoryCurrentContext, RepositoryReadContext,
    inventory_job_context_ref, inventory_job_worktree, inventory_repository_target,
};
pub use memories::MemoryBrowseContext;
pub use overview::{MemoryOverviewRun, MemoryOverviewWorkContext};
pub use recovery::{RecoveryCurrentState, RecoveryCurrentView};
pub use segmentation::{
    EpisodeCurrentView, OperationBurstCurrentView, SegmentationCurrentState,
    SegmentationCurrentView, SegmentationReadContext,
};
use segmentation::{
    record_checkpoint, record_correction, record_episode, record_operation_burst,
    validate_episode_relations,
};
pub use semantic::SemanticCurrentView;

pub const RECALL_TRIGGER_INDEX_KIND: &str = recall_projection::RECALL_TRIGGER_INDEX_KIND;

/// Physical reconcile family names, one owner for the storage and reducer
/// sides of the partial objects upsert.
pub(crate) const CORE_INDEX_KIND: &str = scenario_core::CORE_PROJECTION_KIND;
pub(crate) const WIKI_INDEX_KIND: &str = synthesis::WIKI_PROJECTION_KIND;

pub fn recall_trigger_contract(
    row: &ObjectRow,
) -> Result<Option<evertrace_domain::recall::FutureCueContract>, StoreError> {
    recall_projection::contract(row)
}

pub fn recall_need(
    row: &ObjectRow,
) -> Result<Option<evertrace_domain::recall::RecallNeed>, StoreError> {
    recall_ledger::need(row)
}

/// Decode and validate the current compiled Core membership projection.
pub fn l3_core_projection(
    row: &ObjectRow,
) -> Result<Option<evertrace_domain::semantic::L3CoreProjection>, StoreError> {
    scenario_core::ScenarioCoreState::restore_projection(row)
}

/// Decode a compiled Wiki row and verify its canonical projection coordinates.
pub fn wiki_projection(
    row: &ObjectRow,
) -> Result<Option<evertrace_domain::semantic::WikiProjection>, StoreError> {
    synthesis::restore_wiki_projection(row)
}

pub(crate) fn procedure_context_effect(
    row: &ObjectRow,
) -> Result<Option<evertrace_domain::procedure::ProcedureContextEffectProjection>, StoreError> {
    procedure_effect::restore(row)
}

pub(crate) const PROJECTION_GENERATION: u64 = 1;
// S10 fail-closed safety ceiling. Pagination/cursors belong to the later S23 owner.
const MAX_S10_RECONCILIATION_DEPENDENCIES: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionSnapshot {
    pub frontier: u64,
    pub rows: Vec<ObjectRow>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeSchedulerView {
    pub frontier: u64,
    pub dirty: Vec<DirtyTarget>,
    pub outbox: Vec<OutboxEntry>,
    pub jobs: Vec<DurableJob>,
}

impl RuntimeSchedulerView {
    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        Self::from_rows(snapshot.frontier, &snapshot.rows)
    }

    /// The same runtime decode over an explicitly selected row set. Callers
    /// that only merged the current runtime rows with this command's upserts
    /// must not present the result as a complete objects snapshot.
    pub fn from_rows(frontier: u64, rows: &[ObjectRow]) -> Result<Self, StoreError> {
        let mut dirty = BTreeMap::new();
        let mut outbox = BTreeMap::new();
        let mut jobs = BTreeMap::new();
        for row in rows
            .iter()
            .filter(|row| row.row_kind == ObjectRowKind::Data)
        {
            if row.row_class != Some(ObjectRowClass::Runtime) {
                continue;
            }
            if crate::session_import::restore_current(row)?.is_some() {
                continue;
            }
            let Some(json) = row.payload_json.as_deref() else {
                return Err(StoreError::StoreCorrupt);
            };
            let payload: JournalPayload =
                serde_json::from_str(json).map_err(|_| StoreError::StoreCorrupt)?;
            payload.validate().map_err(|_| StoreError::StoreCorrupt)?;
            match payload {
                JournalPayload::DirtyTarget(value) => {
                    if dirty.insert(value.stable_key(), value).is_some() {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                JournalPayload::OutboxEnqueued(value) => {
                    if outbox.insert(value.outbox_id.clone(), value).is_some() {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                JournalPayload::JobState(value) => {
                    if jobs.insert(value.job_id, value).is_some() {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                _ => {}
            }
        }
        Ok(Self {
            frontier,
            dirty: dirty.into_values().collect(),
            outbox: outbox.into_values().collect(),
            jobs: jobs.into_values().collect(),
        })
    }
}

/// The catalog refresh's complete current repository/import facts.
/// It is assembled under the writer's validated admission stamp without
/// formatting unrelated captured payloads into a projection snapshot.
#[derive(Clone, Debug)]
pub struct SessionCatalogCurrentContext {
    pub frontier: u64,
    pub repositories: crate::repository::RepositoryCurrentView,
    pub sessions: crate::session_import::SessionImportCurrentView,
}

#[derive(Clone, Debug, Default)]
pub struct ProcedureEffectCurrentFacts {
    pub frontier: u64,
    pub procedures: BTreeMap<evertrace_domain::revision::RevisionId, (ProcedureRevision, u64)>,
    pub current_procedures: BTreeMap<ProcedureId, evertrace_domain::revision::RevisionId>,
    pub usages: BTreeMap<ProcedureUsageId, (ProcedureUsageRevision, u64)>,
    pub tasks: BTreeMap<TaskId, (Task, u64)>,
    pub attempts: BTreeMap<AttemptId, (Attempt, u64)>,
    pub runs: BTreeMap<ExperimentRunId, (ExperimentRun, u64)>,
    pub results: BTreeMap<evertrace_domain::revision::RevisionId, (ResultEvidence, u64)>,
    pub current_results: BTreeMap<ResultEvidenceId, evertrace_domain::revision::RevisionId>,
    pub episodes: BTreeMap<evertrace_domain::revision::RevisionId, (WorkEpisode, u64)>,
    pub worktrees: BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
    pub snapshots: BTreeMap<WorktreeSnapshotId, (WorktreeSnapshot, u64)>,
    pub artifacts: BTreeMap<evertrace_domain::revision::RevisionId, (WorkArtifact, u64)>,
    pub current_artifacts: BTreeMap<WorkArtifactId, evertrace_domain::revision::RevisionId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecallCurrentContext {
    pub frontier: u64,
    pub task: Task,
    pub workstream: Workstream,
    pub execution_lane: ExecutionLane,
    pub episode: WorkEpisode,
    pub checkpoint: WorkCheckpoint,
    pub previous_checkpoint: Option<WorkCheckpoint>,
    pub binding: WorkBindingRevision,
    pub atoms: Vec<RecallCurrentAtom>,
    pub needs: Vec<evertrace_domain::recall::RecallNeed>,
    pub last_presentation_attempts:
        BTreeMap<evertrace_domain::ids::RecallNeedId, evertrace_domain::ids::PresentationAttemptId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecallCurrentAtom {
    pub atom: Atom,
    pub source_event_seq: u64,
}

#[derive(Clone, Debug)]
pub struct RecoveryEvidenceCurrentView {
    frontier: u64,
    receipts: BTreeMap<SourceReceiptId, SourceReceipt>,
    observations: BTreeMap<SourceObservationId, SourceObservation>,
}

impl RecoveryEvidenceCurrentView {
    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        let mut view = Self {
            frontier: snapshot.frontier,
            receipts: BTreeMap::new(),
            observations: BTreeMap::new(),
        };
        for row in snapshot.data_rows() {
            let Some(kind) = row.object_kind.as_deref() else {
                continue;
            };
            if !matches!(kind, "source_receipt" | "source_observation") {
                continue;
            }
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            match payload {
                JournalPayload::SourceReceiptRecorded(value) if kind == "source_receipt" => {
                    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
                    if view
                        .receipts
                        .insert(value.source_receipt_id, *value)
                        .is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                JournalPayload::SourceObservationRecorded(value)
                    if kind == "source_observation" =>
                {
                    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
                    if view
                        .observations
                        .insert(value.source_observation_id, *value)
                        .is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                _ => return Err(StoreError::StoreCorrupt),
            }
        }
        Ok(view)
    }

    pub const fn frontier(&self) -> u64 {
        self.frontier
    }

    pub fn observation(&self, id: SourceObservationId) -> Option<&SourceObservation> {
        self.observations.get(&id)
    }

    pub fn receipt_for_observation(&self, id: SourceObservationId) -> Option<&SourceReceipt> {
        let observation = self.observation(id)?;
        self.receipts
            .get(&observation.source_receipt_ref)
            .filter(|receipt| receipt.source_observation_id == id)
    }
}

impl ProjectionSnapshot {
    pub fn data_rows(&self) -> impl Iterator<Item = &ObjectRow> {
        self.rows
            .iter()
            .filter(|row| row.row_kind == ObjectRowKind::Data)
    }

    pub fn row(&self, row_id: &str) -> Option<&ObjectRow> {
        self.rows.iter().find(|row| row.row_id == row_id)
    }

    pub fn live_cas_refs_intersect(
        &self,
        candidates: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, StoreError> {
        self.collect_live_cas_refs(Some(candidates))
    }

    pub fn live_cas_refs(&self) -> Result<BTreeSet<String>, StoreError> {
        self.collect_live_cas_refs(None)
    }

    fn collect_live_cas_refs(
        &self,
        candidates: Option<&BTreeSet<String>>,
    ) -> Result<BTreeSet<String>, StoreError> {
        let mut refs = BTreeSet::new();
        let mut retain = |value: String| {
            if candidates.is_none_or(|candidates| candidates.contains(&value)) {
                refs.insert(value);
            }
        };
        for row in self.data_rows() {
            if recall_projection::contract(row)?.is_some()
                || crate::session_import::restore_current(row)?.is_some()
                || l3_core_projection(row)?.is_some()
                || procedure_effect::restore(row)?.is_some()
                || recall_ledger::need(row)?.is_some()
            {
                continue;
            }
            // Wiki's render identity is recomputed from its sources, not written to CAS.
            if synthesis::restore_wiki_projection(row)?.is_some() {
                continue;
            }
            let payload_json = row
                .payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?;
            let payload: JournalPayload =
                serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
            payload.validate().map_err(|_| StoreError::StoreCorrupt)?;
            match payload {
                JournalPayload::SourceReceiptRecorded(value) => retain(value.cas_ref),
                JournalPayload::CapabilityInventoryRecorded(value) => {
                    retain(value.snapshot_cas_ref);
                    for reference in value.dependency_cas_refs {
                        retain(reference);
                    }
                }
                JournalPayload::WorkArtifactRecorded(value) => {
                    if let Some(value) = value.revision.content_blob_ref {
                        retain(cas_ref_string(value));
                    }
                }
                JournalPayload::ResultEvidenceRecorded(value) => {
                    for value in &value.raw_cas_refs {
                        retain(cas_ref_string(*value));
                    }
                }
                JournalPayload::RecoveryBundleRecorded(value) => {
                    let mut bundle_refs = BTreeSet::new();
                    extend_recovery_bundle_cas_refs(&mut bundle_refs, &value);
                    for value in bundle_refs {
                        retain(value);
                    }
                }
                JournalPayload::RecoveryApplicationRecorded(value) => {
                    for value in &value.selected_cas_refs {
                        retain(cas_ref_string(*value));
                    }
                }
                _ => {}
            }
        }
        Ok(refs)
    }

    pub fn procedure_effect_current_facts(
        &self,
    ) -> Result<ProcedureEffectCurrentFacts, StoreError> {
        let mut facts = ProcedureEffectCurrentFacts {
            frontier: self.frontier,
            ..ProcedureEffectCurrentFacts::default()
        };
        let mut current_procedures = BTreeMap::<ProcedureId, (RevisionId, u64)>::new();
        let mut current_results = BTreeMap::<ResultEvidenceId, (RevisionId, u64)>::new();
        let mut current_artifacts = BTreeMap::<WorkArtifactId, (RevisionId, u64)>::new();
        for row in self.data_rows() {
            if !matches!(
                row.object_kind.as_deref(),
                Some(
                    "procedure_revision"
                        | "procedure_usage_revision"
                        | "task"
                        | "attempt"
                        | "experiment_run"
                        | "result_evidence"
                        | "work_episode"
                        | "worktree"
                        | "worktree_snapshot"
                        | "work_artifact"
                )
            ) {
                continue;
            }
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            macro_rules! latest {
                ($map:expr, $key:expr, $value:expr) => {{
                    let key = $key;
                    if $map
                        .get(&key)
                        .is_none_or(|(_, seq)| *seq < row.source_event_seq)
                    {
                        $map.insert(key, ($value, row.source_event_seq));
                    }
                }};
            }
            match payload {
                JournalPayload::ProcedureRevisionRecorded(value) => {
                    let value = *value;
                    facts
                        .procedures
                        .insert(value.revision_id, (value.clone(), row.source_event_seq));
                    latest!(current_procedures, value.procedure_id, value.revision_id);
                }
                JournalPayload::ProcedureUsageRecorded(value) => {
                    let value = *value;
                    latest!(facts.usages, value.procedure_usage_id, value);
                }
                JournalPayload::TaskRecorded(value) => {
                    let value = *value;
                    latest!(facts.tasks, value.task_id, value);
                }
                JournalPayload::AttemptRecorded(value) => {
                    let value = *value;
                    latest!(facts.attempts, value.attempt_id, value);
                }
                JournalPayload::ExperimentRunRecorded(value) => {
                    let value = *value;
                    latest!(facts.runs, value.run_id, value);
                }
                JournalPayload::ResultEvidenceRecorded(value) => {
                    let value = *value;
                    facts
                        .results
                        .insert(value.revision_id, (value.clone(), row.source_event_seq));
                    latest!(current_results, value.result_evidence_id, value.revision_id);
                }
                JournalPayload::WorkEpisodeRecorded(value) => {
                    let value = *value;
                    facts
                        .episodes
                        .insert(value.revision_id, (value, row.source_event_seq));
                }
                JournalPayload::WorktreeInstanceRecorded(value) => {
                    let value = *value;
                    latest!(facts.worktrees, value.worktree_instance_id, value);
                }
                JournalPayload::WorktreeSnapshotRecorded(value) => {
                    let value = *value;
                    facts
                        .snapshots
                        .insert(value.worktree_snapshot_id, (value, row.source_event_seq));
                }
                JournalPayload::WorkArtifactRecorded(value) => {
                    let value = *value;
                    facts.artifacts.insert(
                        value.revision.revision_id,
                        (value.clone(), row.source_event_seq),
                    );
                    latest!(
                        current_artifacts,
                        value.work_artifact_id,
                        value.revision.revision_id
                    );
                }
                _ => return Err(StoreError::StoreCorrupt),
            }
        }
        facts.current_procedures = current_procedures
            .into_iter()
            .map(|(id, (revision, _))| (id, revision))
            .collect();
        facts.current_results = current_results
            .into_iter()
            .map(|(id, (revision, _))| (id, revision))
            .collect();
        facts.current_artifacts = current_artifacts
            .into_iter()
            .map(|(id, (revision, _))| (id, revision))
            .collect();
        Ok(facts)
    }

    pub fn compile_controlled_procedure_effect(
        &self,
        procedure_revision_id: RevisionId,
    ) -> Result<Vec<evertrace_domain::procedure::ProcedureContextEffectProjection>, StoreError>
    {
        procedure_effect::compile_controlled(self, procedure_revision_id)
    }

    pub fn reconciliation_frontier(
        &self,
        limit: usize,
    ) -> Result<ReconciliationFrontier, StoreError> {
        CurrentFacts::try_from(self.clone())?.reconciliation_frontier(limit)
    }

    pub fn reconciliation_frontier_for_observations(
        &self,
        observation_ids: &[SourceObservationId],
    ) -> Result<ReconciliationFrontier, StoreError> {
        CurrentFacts::try_from(self.clone())?
            .reconciliation_frontier_for_observations(observation_ids)
    }

    pub fn reconciliation_artifact_context(
        &self,
        descriptors: &[ReconciliationArtifactDescriptor],
        limit: usize,
    ) -> Result<ReconciliationArtifactFrontier, StoreError> {
        CurrentFacts::try_from(self.clone())?.reconciliation_artifact_context(descriptors, limit)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WorkIdentityCurrentView {
    pub frontier: u64,
    pub tasks: BTreeMap<TaskId, Task>,
    pub workstreams: BTreeMap<WorkstreamId, Workstream>,
}

impl WorkIdentityCurrentView {
    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        Self::from_rows(snapshot.frontier, &snapshot.rows)
    }

    pub fn from_rows(frontier: u64, rows: &[ObjectRow]) -> Result<Self, StoreError> {
        let mut view = Self {
            frontier,
            ..Self::default()
        };
        for row in rows
            .iter()
            .filter(|row| row.row_kind == ObjectRowKind::Data)
        {
            match row.object_kind.as_deref() {
                Some("task") => {
                    let payload: JournalPayload = serde_json::from_str(
                        row.payload_json
                            .as_deref()
                            .ok_or(StoreError::StoreCorrupt)?,
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                    let JournalPayload::TaskRecorded(task) = payload else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    if row.row_id != format!("object:work:task:{}", task.task_id) {
                        return Err(StoreError::StoreCorrupt);
                    }
                    view.tasks.insert(task.task_id, *task);
                }
                Some("workstream") => {
                    let payload: JournalPayload = serde_json::from_str(
                        row.payload_json
                            .as_deref()
                            .ok_or(StoreError::StoreCorrupt)?,
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                    let JournalPayload::WorkstreamRecorded(workstream) = payload else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    if row.row_id != format!("object:work:workstream:{}", workstream.workstream_id)
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    view.workstreams
                        .insert(workstream.workstream_id, *workstream);
                }
                _ => {}
            }
        }
        Ok(view)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WorkBindingCurrentView {
    pub frontier: u64,
    pub bindings: BTreeMap<OperationId, WorkBindingRevision>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AttemptCurrentView {
    pub frontier: u64,
    pub attempts: BTreeMap<AttemptId, Attempt>,
    pub competing_groups: BTreeMap<CompetingAttemptGroupId, CompetingAttemptGroup>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MarkNewAttemptCurrentView {
    pub frontier: u64,
    pub source: Attempt,
    pub existing_child: Option<Attempt>,
}

fn current_attempt_from_lineage(mut revisions: Vec<Attempt>) -> Result<Attempt, StoreError> {
    revisions.sort_by_key(|value| value.revision_generation);
    for (index, revision) in revisions.iter().enumerate() {
        revision.validate().map_err(|_| StoreError::StoreCorrupt)?;
        let generation = u64::try_from(index + 1).map_err(|_| StoreError::StoreCorrupt)?;
        let predecessor = index
            .checked_sub(1)
            .map(|previous| revisions[previous].revision_id);
        if revision.revision_generation != generation
            || revision.predecessor_revision_id != predecessor
        {
            return Err(StoreError::StoreCorrupt);
        }
        if let Some(previous) = index.checked_sub(1) {
            revisions[previous]
                .validate_successor(revision)
                .map_err(|_| StoreError::StoreCorrupt)?;
        }
    }
    revisions.pop().ok_or(StoreError::StoreCorrupt)
}

fn current_group_from_lineage(
    mut revisions: Vec<CompetingAttemptGroup>,
) -> Result<CompetingAttemptGroup, StoreError> {
    revisions.sort_by_key(|value| value.revision_generation);
    for (index, revision) in revisions.iter().enumerate() {
        revision.validate().map_err(|_| StoreError::StoreCorrupt)?;
        let generation = u64::try_from(index + 1).map_err(|_| StoreError::StoreCorrupt)?;
        let predecessor = index
            .checked_sub(1)
            .map(|previous| revisions[previous].revision_id);
        if revision.revision_generation != generation
            || revision.predecessor_revision_id != predecessor
        {
            return Err(StoreError::StoreCorrupt);
        }
        if let Some(previous) = index.checked_sub(1) {
            revisions[previous]
                .validate_successor(revision)
                .map_err(|_| StoreError::StoreCorrupt)?;
        }
    }
    revisions.pop().ok_or(StoreError::StoreCorrupt)
}

impl AttemptCurrentView {
    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        Self::from_rows(snapshot.frontier, &snapshot.rows)
    }

    pub fn from_rows(frontier: u64, rows: &[ObjectRow]) -> Result<Self, StoreError> {
        let mut view = Self {
            frontier,
            ..Self::default()
        };
        let mut attempt_revisions = BTreeMap::<AttemptId, Vec<Attempt>>::new();
        let mut group_revisions =
            BTreeMap::<CompetingAttemptGroupId, Vec<CompetingAttemptGroup>>::new();
        for row in rows
            .iter()
            .filter(|row| row.row_kind == ObjectRowKind::Data)
        {
            match row.object_kind.as_deref() {
                Some("attempt") => {
                    let payload: JournalPayload = serde_json::from_str(
                        row.payload_json
                            .as_deref()
                            .ok_or(StoreError::StoreCorrupt)?,
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                    let JournalPayload::AttemptRecorded(value) = payload else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    if row.row_id != format!("object:work:attempt:{}", value.revision_id) {
                        return Err(StoreError::StoreCorrupt);
                    }
                    attempt_revisions
                        .entry(value.attempt_id)
                        .or_default()
                        .push(*value);
                }
                Some("competing_attempt_group") => {
                    let payload: JournalPayload = serde_json::from_str(
                        row.payload_json
                            .as_deref()
                            .ok_or(StoreError::StoreCorrupt)?,
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                    let JournalPayload::CompetingAttemptGroupRecorded(value) = payload else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    if row.row_id
                        != format!("object:work:competing_attempt_group:{}", value.revision_id)
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    group_revisions
                        .entry(value.competing_group_id)
                        .or_default()
                        .push(*value);
                }
                _ => {}
            }
        }
        for (id, revisions) in attempt_revisions {
            view.attempts
                .insert(id, current_attempt_from_lineage(revisions)?);
        }
        for (id, revisions) in group_revisions {
            view.competing_groups
                .insert(id, current_group_from_lineage(revisions)?);
        }
        Ok(view)
    }

    pub fn for_competing_group(
        snapshot: &ProjectionSnapshot,
        group_id: CompetingAttemptGroupId,
    ) -> Result<Self, StoreError> {
        let mut view = Self {
            frontier: snapshot.frontier,
            ..Self::default()
        };
        let group_ref = group_id.to_string();
        let mut group_revisions = Vec::new();
        for row in snapshot.data_rows().filter(|row| {
            row.object_kind.as_deref() == Some("competing_attempt_group")
                && row.object_id.as_deref() == Some(group_ref.as_str())
        }) {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            let JournalPayload::CompetingAttemptGroupRecorded(value) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            if value.competing_group_id != group_id
                || row.row_id
                    != format!("object:work:competing_attempt_group:{}", value.revision_id)
            {
                return Err(StoreError::StoreCorrupt);
            }
            group_revisions.push(*value);
        }
        let group = current_group_from_lineage(group_revisions)?;
        let member_ids = group
            .member_attempt_ids
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        let mut attempt_revisions = BTreeMap::<AttemptId, Vec<Attempt>>::new();
        for row in snapshot
            .data_rows()
            .filter(|row| row.object_kind.as_deref() == Some("attempt"))
        {
            let Some(attempt_id) = row
                .object_id
                .as_deref()
                .and_then(|value| value.parse::<AttemptId>().ok())
            else {
                continue;
            };
            if !member_ids.contains(&attempt_id) {
                continue;
            }
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            let JournalPayload::AttemptRecorded(value) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            if value.attempt_id != attempt_id
                || row.row_id != format!("object:work:attempt:{}", value.revision_id)
            {
                return Err(StoreError::StoreCorrupt);
            }
            attempt_revisions
                .entry(attempt_id)
                .or_default()
                .push(*value);
        }
        for member_id in member_ids {
            let revisions = attempt_revisions
                .remove(&member_id)
                .ok_or(StoreError::StoreCorrupt)?;
            view.attempts
                .insert(member_id, current_attempt_from_lineage(revisions)?);
        }
        view.competing_groups.insert(group_id, group);
        Ok(view)
    }
}

impl MarkNewAttemptCurrentView {
    pub fn for_expected_source(
        snapshot: &ProjectionSnapshot,
        expected_revision_id: RevisionId,
    ) -> Result<Option<Self>, StoreError> {
        let expected_row_id = format!("object:work:attempt:{expected_revision_id}");
        let Some(expected_row) = snapshot
            .data_rows()
            .find(|row| row.row_id == expected_row_id)
        else {
            return Ok(None);
        };
        let payload: JournalPayload = serde_json::from_str(
            expected_row
                .payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?,
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
        let JournalPayload::AttemptRecorded(expected_attempt) = payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if expected_row.object_kind.as_deref() != Some("attempt")
            || expected_row.object_id.as_deref()
                != Some(expected_attempt.attempt_id.to_string().as_str())
            || expected_attempt.revision_id != expected_revision_id
            || expected_attempt.validate().is_err()
        {
            return Err(StoreError::StoreCorrupt);
        }
        let source_id = expected_attempt.attempt_id;
        let source_ref = source_id.to_string();
        let mut source_revisions = Vec::new();
        let mut child_id: Option<AttemptId> = None;
        for row in snapshot
            .data_rows()
            .filter(|row| row.object_kind.as_deref() == Some("attempt"))
        {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            let JournalPayload::AttemptRecorded(value) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            if row.row_id != format!("object:work:attempt:{}", value.revision_id) {
                return Err(StoreError::StoreCorrupt);
            }
            if row.object_id.as_deref() == Some(source_ref.as_str()) {
                if value.attempt_id != source_id {
                    return Err(StoreError::StoreCorrupt);
                }
                source_revisions.push(*value);
            } else if value.revision_generation == 1
                && value.predecessor_revision_id.is_none()
                && value.resumes_from_attempt_id == Some(source_id)
            {
                child_id = Some(
                    child_id.map_or(value.attempt_id, |current| current.min(value.attempt_id)),
                );
            }
        }
        let source = current_attempt_from_lineage(source_revisions)?;
        let existing_child = if let Some(child_id) = child_id {
            let child_ref = child_id.to_string();
            let mut revisions = Vec::new();
            for row in snapshot.data_rows().filter(|row| {
                row.object_kind.as_deref() == Some("attempt")
                    && row.object_id.as_deref() == Some(child_ref.as_str())
            }) {
                let payload: JournalPayload = serde_json::from_str(
                    row.payload_json
                        .as_deref()
                        .ok_or(StoreError::StoreCorrupt)?,
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
                let JournalPayload::AttemptRecorded(value) = payload else {
                    return Err(StoreError::StoreCorrupt);
                };
                if value.attempt_id != child_id
                    || row.row_id != format!("object:work:attempt:{}", value.revision_id)
                {
                    return Err(StoreError::StoreCorrupt);
                }
                revisions.push(*value);
            }
            Some(current_attempt_from_lineage(revisions)?)
        } else {
            None
        };
        Ok(Some(Self {
            frontier: snapshot.frontier,
            source,
            existing_child,
        }))
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CompetingResolutionEvidenceView {
    pub frontier: u64,
    pub integrations: BTreeMap<IntegrationEventId, IntegrationEvent>,
    pub run_revisions: BTreeMap<RevisionId, ExperimentRun>,
    pub current_results: BTreeMap<ResultEvidenceId, ResultEvidence>,
}

impl CompetingResolutionEvidenceView {
    const MAX_MEMBERS: usize = 64;
    const MAX_FACT_IDS: usize = Self::MAX_MEMBERS * 64;

    pub fn group_id_for_revision(
        snapshot: &ProjectionSnapshot,
        expected_revision_id: RevisionId,
    ) -> Result<Option<CompetingAttemptGroupId>, StoreError> {
        let expected = expected_revision_id.to_string();
        let mut selected = None;
        for row in snapshot.data_rows() {
            if row.object_kind.as_deref() != Some("competing_attempt_group")
                || row.current_revision_id.as_deref() != Some(expected.as_str())
            {
                continue;
            }
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            payload.validate().map_err(|_| StoreError::StoreCorrupt)?;
            let JournalPayload::CompetingAttemptGroupRecorded(value) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            if value.revision_id != expected_revision_id
                || row.object_id.as_deref() != Some(value.competing_group_id.to_string().as_str())
                || row.row_id
                    != format!("object:work:competing_attempt_group:{}", value.revision_id)
                || selected.replace(value.competing_group_id).is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Ok(selected)
    }

    pub fn for_attempts<'a>(
        snapshot: &ProjectionSnapshot,
        attempts: impl IntoIterator<Item = &'a Attempt>,
    ) -> Result<Self, StoreError> {
        let attempts = attempts.into_iter().collect::<Vec<_>>();
        if attempts.len() > Self::MAX_MEMBERS {
            return Err(StoreError::StoreCorrupt);
        }
        let mut integration_ids = BTreeSet::new();
        let mut result_ids = BTreeSet::new();
        for attempt in attempts {
            attempt.validate().map_err(|_| StoreError::StoreCorrupt)?;
            if attempt.integration_event_refs.len() > Self::MAX_MEMBERS
                || attempt.parent_verification_refs.len() > Self::MAX_MEMBERS
            {
                return Err(StoreError::StoreCorrupt);
            }
            integration_ids.extend(attempt.integration_event_refs.iter().copied());
            result_ids.extend(
                attempt
                    .parent_verification_refs
                    .iter()
                    .filter_map(|reference| reference.parse::<ResultEvidenceId>().ok()),
            );
            if integration_ids.len() > Self::MAX_FACT_IDS || result_ids.len() > Self::MAX_FACT_IDS {
                return Err(StoreError::StoreCorrupt);
            }
        }
        let mut view = Self {
            frontier: snapshot.frontier,
            ..Self::default()
        };
        let mut result_revisions = BTreeMap::<RevisionId, (ResultEvidence, u64)>::new();
        for row in snapshot.data_rows() {
            match row.object_kind.as_deref() {
                Some("integration_event") => {
                    let Some(id) = row
                        .object_id
                        .as_deref()
                        .and_then(|value| value.parse::<IntegrationEventId>().ok())
                    else {
                        continue;
                    };
                    if !integration_ids.contains(&id) {
                        continue;
                    }
                    let payload: JournalPayload = serde_json::from_str(
                        row.payload_json
                            .as_deref()
                            .ok_or(StoreError::StoreCorrupt)?,
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                    let JournalPayload::IntegrationEventRecorded(value) = payload else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
                    if value.integration_event_id != id
                        || row.row_id != crate::repository::integration_row_id(&id)
                        || view.integrations.insert(id, *value).is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                Some("result_evidence") => {
                    let Some(id) = row
                        .object_id
                        .as_deref()
                        .and_then(|value| value.parse::<ResultEvidenceId>().ok())
                    else {
                        continue;
                    };
                    if !result_ids.contains(&id) {
                        continue;
                    }
                    let payload: JournalPayload = serde_json::from_str(
                        row.payload_json
                            .as_deref()
                            .ok_or(StoreError::StoreCorrupt)?,
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                    let JournalPayload::ResultEvidenceRecorded(value) = payload else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
                    if value.result_evidence_id != id
                        || row.row_id
                            != format!("object:work:result_evidence:{}", value.revision_id)
                        || row.current_revision_id.as_deref()
                            != Some(value.revision_id.to_string().as_str())
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    if result_revisions.len() >= Self::MAX_FACT_IDS
                        || result_revisions
                            .insert(value.revision_id, (*value, row.source_event_seq))
                            .is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                _ => {}
            }
        }
        let mut current_results = BTreeMap::new();
        autoresearch::rebuild_results(&mut current_results, &result_revisions)?;
        view.current_results = current_results
            .into_iter()
            .map(|(id, (value, _))| (id, value))
            .collect();
        let run_revision_ids = view
            .current_results
            .values()
            .map(|result| result.experiment_run_revision_id)
            .collect::<BTreeSet<_>>();
        if run_revision_ids.len() > Self::MAX_FACT_IDS {
            return Err(StoreError::StoreCorrupt);
        }
        let run_revision_refs = run_revision_ids
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>();
        for row in snapshot.data_rows().filter(|row| {
            row.object_kind.as_deref() == Some("experiment_run")
                && row
                    .current_revision_id
                    .as_ref()
                    .is_some_and(|id| run_revision_refs.contains(id))
        }) {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            let JournalPayload::ExperimentRunRecorded(value) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            value.validate().map_err(|_| StoreError::StoreCorrupt)?;
            if !run_revision_ids.contains(&value.revision_id)
                || row.row_id != format!("object:work:experiment_run:{}", value.revision_id)
                || row.object_id.as_deref() != Some(value.run_id.to_string().as_str())
                || row.current_revision_id.as_deref()
                    != Some(value.revision_id.to_string().as_str())
                || view
                    .run_revisions
                    .insert(value.revision_id, *value)
                    .is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Ok(view)
    }
}

fn current_binding_lineage<'a>(
    bindings: impl IntoIterator<Item = &'a WorkBindingRevision>,
) -> Result<BTreeMap<OperationId, &'a WorkBindingRevision>, StoreError> {
    let mut by_operation = BTreeMap::<OperationId, Vec<&WorkBindingRevision>>::new();
    for binding in bindings {
        binding.validate().map_err(|_| StoreError::StoreCorrupt)?;
        by_operation
            .entry(binding.operation_id)
            .or_default()
            .push(binding);
    }
    let mut current = BTreeMap::new();
    for (operation_id, revisions) in &mut by_operation {
        revisions.sort_by_key(|value| value.revision_generation);
        for (index, revision) in revisions.iter().enumerate() {
            let generation = u64::try_from(index + 1).map_err(|_| StoreError::StoreCorrupt)?;
            let predecessor = index
                .checked_sub(1)
                .map(|previous| revisions[previous].work_binding_revision_id);
            if revision.revision_generation != generation
                || revision.predecessor_revision_id != predecessor
            {
                return Err(StoreError::StoreCorrupt);
            }
            if let Some(previous) = index.checked_sub(1) {
                revisions[previous]
                    .validate_successor(revision)
                    .map_err(|_| StoreError::StoreCorrupt)?;
            }
        }
        let latest = revisions.last().copied().ok_or(StoreError::StoreCorrupt)?;
        current.insert(*operation_id, latest);
    }
    Ok(current)
}

impl WorkBindingCurrentView {
    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        Self::from_rows(snapshot.frontier, &snapshot.rows)
    }

    pub fn from_rows(frontier: u64, rows: &[ObjectRow]) -> Result<Self, StoreError> {
        let mut revisions = Vec::new();
        for row in rows
            .iter()
            .filter(|row| row.row_kind == ObjectRowKind::Data)
            .filter(|row| row.object_kind.as_deref() == Some("work_binding"))
        {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            let JournalPayload::WorkBindingRecorded(binding) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            let binding = *binding;
            if row.row_id
                != format!(
                    "object:work:work_binding:{}",
                    binding.work_binding_revision_id
                )
            {
                return Err(StoreError::StoreCorrupt);
            }
            binding.validate().map_err(|_| StoreError::StoreCorrupt)?;
            revisions.push(binding);
        }
        let bindings = current_binding_lineage(revisions.iter())?
            .into_iter()
            .map(|(operation_id, binding)| (operation_id, binding.clone()))
            .collect();
        Ok(Self { frontier, bindings })
    }

    pub fn active_context(&self, operation_id: OperationId) -> Option<ActiveWorkContext> {
        self.bindings
            .get(&operation_id)
            .map(ActiveWorkContext::from_current)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedCurrentDependency {
    pub row_id: String,
    pub source_event_seq: u64,
    pub payload: JournalPayload,
}

#[derive(Default)]
struct DependencyCollector {
    by_row_id: BTreeMap<String, NamedCurrentDependency>,
}

impl DependencyCollector {
    fn insert(&mut self, dependency: NamedCurrentDependency) -> Result<(), StoreError> {
        if self.by_row_id.contains_key(&dependency.row_id) {
            return Ok(());
        }
        if self.by_row_id.len() == MAX_S10_RECONCILIATION_DEPENDENCIES {
            return Err(StoreError::ReconciliationDependencyOverflow);
        }
        self.by_row_id.insert(dependency.row_id.clone(), dependency);
        Ok(())
    }

    fn into_dependencies(self) -> Vec<NamedCurrentDependency> {
        self.by_row_id.into_values().collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciliationWorkItem {
    pub row_id: String,
    pub target_kind: crate::command::DirtyTargetKind,
    pub target_id: String,
    pub source_event_seq: u64,
    pub dependencies: Vec<NamedCurrentDependency>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciliationFrontier {
    pub frontier: u64,
    pub items: Vec<ReconciliationWorkItem>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ReconciliationArtifactKind {
    GapMarker,
    Quarantine,
    Outage,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ReconciliationArtifactDescriptor {
    pub kind: ReconciliationArtifactKind,
    pub artifact_id: String,
    pub marker_id: Option<String>,
    pub redacted_fingerprint: Option<String>,
    pub session_ref: Option<String>,
    pub source_ref: Option<String>,
}

impl ReconciliationArtifactDescriptor {
    fn validate(&self) -> Result<(), StoreError> {
        if self.artifact_id.is_empty()
            || self.artifact_id.len() > 512
            || self.redacted_fingerprint.as_ref().is_some_and(|value| {
                value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            || self
                .marker_id
                .as_ref()
                .is_some_and(|value| value.is_empty())
            || self
                .session_ref
                .as_ref()
                .is_some_and(|value| value.is_empty())
            || self
                .source_ref
                .as_ref()
                .is_some_and(|value| value.is_empty())
            || self.kind == ReconciliationArtifactKind::Outage
                && (self.marker_id.is_some() || self.redacted_fingerprint.is_some())
        {
            return Err(StoreError::InvalidInput);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconciliationArtifactOwnership {
    Owned,
    Unowned,
    Conflict,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciliationArtifactContext {
    pub descriptor: ReconciliationArtifactDescriptor,
    pub ownership: ReconciliationArtifactOwnership,
    pub dependencies: Vec<NamedCurrentDependency>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciliationArtifactFrontier {
    pub frontier: u64,
    pub contexts: Vec<ReconciliationArtifactContext>,
}

fn reconciliation_artifact_item(
    snapshot: &CurrentFacts,
    descriptor: ReconciliationArtifactDescriptor,
) -> Result<ReconciliationArtifactContext, StoreError> {
    let unowned_quarantine = descriptor.kind == ReconciliationArtifactKind::Quarantine
        && (descriptor.session_ref.is_none() || descriptor.source_ref.is_none());
    let mut dependencies = DependencyCollector::default();
    let mut identity = descriptor
        .session_ref
        .clone()
        .zip(descriptor.source_ref.clone());
    let mut conflict = false;
    let mut gap_count = 0usize;
    for row in matching_gap_rows(snapshot, &descriptor)? {
        gap_count += 1;
        if gap_count > 1 {
            conflict = true;
        }
        let dependency = current_payload(row)?;
        let JournalPayload::CaptureGapMarkerRecorded(gap) = &dependency.payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if descriptor
            .redacted_fingerprint
            .as_ref()
            .is_some_and(|value| value != &gap.redacted_fingerprint)
            || descriptor
                .session_ref
                .as_ref()
                .is_some_and(|value| value != &gap.session_ref)
            || descriptor
                .source_ref
                .as_ref()
                .is_some_and(|value| value != &gap.source_ref)
        {
            conflict = true;
        } else if !unowned_quarantine {
            identity = Some((gap.session_ref.clone(), gap.source_ref.clone()));
        }
        dependencies.insert(dependency)?;
    }
    if descriptor.kind == ReconciliationArtifactKind::Outage {
        let row_id = format!(
            "object:evidence:capture_outage_interval:{}",
            descriptor.artifact_id
        );
        if let Some(row) = snapshot.other_row(&row_id) {
            let dependency = current_payload(row)?;
            let JournalPayload::CaptureOutageIntervalRecorded(outage) = &dependency.payload else {
                return Err(StoreError::StoreCorrupt);
            };
            if descriptor
                .session_ref
                .as_ref()
                .is_some_and(|value| value != &outage.session_ref)
                || descriptor
                    .source_ref
                    .as_ref()
                    .is_some_and(|value| value != &outage.source_ref)
            {
                conflict = true;
            } else {
                identity = Some((outage.session_ref.clone(), outage.source_ref.clone()));
            }
            dependencies.insert(dependency)?;
        }
    }
    if unowned_quarantine {
        return Ok(ReconciliationArtifactContext {
            descriptor,
            ownership: if conflict {
                ReconciliationArtifactOwnership::Conflict
            } else {
                ReconciliationArtifactOwnership::Unowned
            },
            dependencies: dependencies.into_dependencies(),
        });
    }
    let Some((session_ref, source_ref)) = identity else {
        return Ok(ReconciliationArtifactContext {
            descriptor,
            ownership: if conflict {
                ReconciliationArtifactOwnership::Conflict
            } else {
                ReconciliationArtifactOwnership::Unowned
            },
            dependencies: dependencies.into_dependencies(),
        });
    };
    collect_artifact_outages(snapshot, &session_ref, &source_ref, &mut dependencies)?;
    let mut affected_cohort = false;
    let mut seen_cohorts = BTreeSet::new();
    for (receipt, _) in snapshot.source_receipts() {
        if receipt.source_session_ref != session_ref
            || receipt.source_ref != source_ref
                && source_revision_ref(&receipt.source_instance_id, &receipt.source_revision)
                    != source_ref
        {
            continue;
        }
        if let Some(lifecycle) = &receipt.lifecycle {
            let key = (
                &lifecycle.host_session_id,
                &lifecycle.agent_id,
                &lifecycle.host_lane_key,
                source_incarnation_ref(receipt),
            );
            if !seen_cohorts.insert(key) {
                continue;
            }
        }
        let (_, has_current_lane_receipt, _) =
            collect_capture_dependencies(snapshot, receipt, &mut dependencies)?;
        affected_cohort |= has_current_lane_receipt;
        dependencies.insert(source_receipt_dependency(
            snapshot,
            receipt.source_receipt_id,
        )?)?;
    }
    let ownership = if conflict {
        ReconciliationArtifactOwnership::Conflict
    } else if affected_cohort {
        ReconciliationArtifactOwnership::Owned
    } else {
        ReconciliationArtifactOwnership::Unowned
    };
    Ok(ReconciliationArtifactContext {
        descriptor,
        ownership,
        dependencies: dependencies.into_dependencies(),
    })
}

fn matching_gap_rows<'a>(
    snapshot: &'a CurrentFacts,
    descriptor: &ReconciliationArtifactDescriptor,
) -> Result<Box<dyn Iterator<Item = &'a ObjectRow> + 'a>, StoreError> {
    if let Some(marker_id) = descriptor.marker_id.as_ref().or_else(|| {
        (descriptor.kind == ReconciliationArtifactKind::Quarantine)
            .then_some(&descriptor.artifact_id)
    }) {
        let row_id = format!("object:evidence:capture_gap_marker:{marker_id}");
        return Ok(Box::new(snapshot.other_row(&row_id).into_iter()));
    }
    let Some(fingerprint) = &descriptor.redacted_fingerprint else {
        return Ok(Box::new(std::iter::empty()));
    };
    let needle = json_field_fragment("redacted_fingerprint", fingerprint)?;
    Ok(Box::new(snapshot.other_data_rows().filter(move |row| {
        row.object_kind.as_deref() == Some("capture_gap_marker")
            && row
                .payload_json
                .as_deref()
                .is_some_and(|json| json.contains(&needle))
    })))
}

fn collect_artifact_outages(
    snapshot: &CurrentFacts,
    session_ref: &str,
    source_ref: &str,
    dependencies: &mut DependencyCollector,
) -> Result<(), StoreError> {
    let needles = [
        json_field_fragment("session_ref", session_ref)?,
        json_field_fragment("source_ref", source_ref)?,
    ];
    for row in snapshot.other_data_rows().filter(|row| {
        row.object_kind.as_deref() == Some("capture_outage_interval")
            && row
                .payload_json
                .as_deref()
                .is_some_and(|json| needles.iter().all(|needle| json.contains(needle)))
    }) {
        let dependency = current_payload(row)?;
        let JournalPayload::CaptureOutageIntervalRecorded(outage) = &dependency.payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if outage.session_ref == session_ref && outage.source_ref == source_ref {
            dependencies.insert(dependency)?;
        }
    }
    Ok(())
}

fn reconciliation_item(
    snapshot: &CurrentFacts,
    dirty_row: NamedCurrentDependency,
    target: DirtyTarget,
    live_physical: bool,
) -> Result<Option<ReconciliationWorkItem>, StoreError> {
    let observation_id = target
        .target_id
        .parse()
        .map_err(|_| StoreError::StoreCorrupt)?;
    let observation = source_observation_dependency(snapshot, observation_id)?;
    let JournalPayload::SourceObservationRecorded(observation_value) = &observation.payload else {
        return Err(StoreError::StoreCorrupt);
    };
    let observation_value = observation_value.as_ref().clone();
    let receipt_id = observation_value.source_receipt_ref;
    let source_receipt = source_receipt_dependency(snapshot, receipt_id)?;
    let mut dependencies = DependencyCollector::default();
    dependencies.insert(observation)?;
    dependencies.insert(source_receipt.clone())?;
    let mut source_event_seq = dirty_row.source_event_seq;
    let active = match target.target_kind {
        crate::command::DirtyTargetKind::PhysicalNormalization => {
            let watermark = format!("runtime:watermark:normalization:{}", target.target_id);
            if !live_physical && snapshot.other_row(&watermark).is_some() {
                false
            } else {
                collect_normalization_dependencies(
                    snapshot,
                    &observation_value,
                    &mut dependencies,
                )?;
                true
            }
        }
        crate::command::DirtyTargetKind::CaptureReconciliation => {
            let (import_watermark, _, pending_operation) = collect_capture_dependencies(
                snapshot,
                match &source_receipt.payload {
                    JournalPayload::SourceReceiptRecorded(receipt) => receipt,
                    _ => return Err(StoreError::StoreCorrupt),
                },
                &mut dependencies,
            )?;
            if let Some(sequence) = pending_operation {
                source_event_seq = source_event_seq.max(sequence);
            }
            import_watermark < dirty_row.source_event_seq || pending_operation.is_some()
        }
        _ => false,
    };
    if !active {
        return Ok(None);
    }
    Ok(Some(ReconciliationWorkItem {
        row_id: dirty_row.row_id,
        target_kind: target.target_kind,
        target_id: target.target_id,
        source_event_seq,
        dependencies: dependencies.into_dependencies(),
    }))
}

fn current_payload(row: &ObjectRow) -> Result<NamedCurrentDependency, StoreError> {
    let payload_json = row
        .payload_json
        .as_deref()
        .ok_or(StoreError::StoreCorrupt)?;
    let payload: JournalPayload =
        serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
    payload.validate().map_err(|_| StoreError::StoreCorrupt)?;
    Ok(NamedCurrentDependency {
        row_id: row.row_id.clone(),
        source_event_seq: row.source_event_seq,
        payload,
    })
}

fn source_observation_dependency(
    current: &CurrentFacts,
    id: SourceObservationId,
) -> Result<NamedCurrentDependency, StoreError> {
    let (value, source_event_seq) = current
        .source_observation(id)
        .ok_or(StoreError::StoreCorrupt)?;
    Ok(NamedCurrentDependency {
        row_id: format!("object:evidence:source_observation:{id}"),
        source_event_seq,
        payload: JournalPayload::SourceObservationRecorded(Box::new((**value).clone())),
    })
}

fn source_receipt_dependency(
    current: &CurrentFacts,
    id: SourceReceiptId,
) -> Result<NamedCurrentDependency, StoreError> {
    let (value, source_event_seq) = current.source_receipt(id).ok_or(StoreError::StoreCorrupt)?;
    Ok(NamedCurrentDependency {
        row_id: format!("object:evidence:source_receipt:{id}"),
        source_event_seq,
        payload: JournalPayload::SourceReceiptRecorded(Box::new((**value).clone())),
    })
}

fn validate_source_local_relations(
    observations: &SourceObservationFacts,
    receipts: &SourceReceiptFacts,
    occurrences: &BTreeMap<HostOccurrenceId, (HostOccurrence, u64)>,
    operations: &BTreeMap<OperationId, (Operation, u64)>,
) -> Result<(), StoreError> {
    use evertrace_domain::evidence::{
        EvidenceSourceKind, ObservationRole, SourceLocalEvidence, SourceLocalPairingState,
    };
    let error = StoreError::StoreCorrupt;
    for (observation, _) in observations
        .values()
        .filter(|(value, _)| value.source_local_evidence.is_some())
    {
        let receipt = &receipts
            .get(&observation.source_receipt_ref)
            .ok_or(error)?
            .0;
        if receipt.source_kind != EvidenceSourceKind::CodexHook
            || receipt.identity_domain != "native-hook-delivery-v1"
        {
            return Err(error);
        }
        match observation.source_local_evidence.as_ref().ok_or(error)? {
            SourceLocalEvidence::NativeCall(call) => {
                if call.session_id != receipt.source_session_ref {
                    return Err(error);
                }
            }
            SourceLocalEvidence::NamespaceWitness {
                witness,
                supported_call,
                supported_observation_refs,
            } => {
                for id in supported_observation_refs {
                    let original = &observations.get(id).ok_or(error)?.0;
                    let receipt = &receipts.get(&original.source_receipt_ref).ok_or(error)?.0;
                    if receipt.source_kind != EvidenceSourceKind::CodexHook
                        || receipt.identity_domain != "native-hook-delivery-v1"
                        || receipt.source_session_ref != supported_call.session_id
                        || original.correlation.native_request_id.as_deref()
                            != Some(supported_call.request_id.as_str())
                        || !matches!(
                            original.observation_role,
                            ObservationRole::Intent | ObservationRole::Result
                        )
                        || !supported_call.accepts_witness(witness)
                    {
                        return Err(error);
                    }
                    if let Some(SourceLocalEvidence::NativeCall(call)) =
                        &original.source_local_evidence
                    {
                        let mut call = call.clone();
                        call.namespace_witness = None;
                        let mut supported = supported_call.clone();
                        supported.namespace_witness = None;
                        if call != supported {
                            return Err(error);
                        }
                    } else if original.source_local_evidence.is_some() {
                        return Err(error);
                    }
                }
            }
        }
    }
    // Only witnesses already present at this Operation revision's frontier
    // participate. Later evidence dirties normalization without retroactively
    // making the previously committed revision invalid.
    let mut qualified = BTreeMap::<_, Vec<_>>::new();
    for (proof_id, (proof, proof_seq)) in observations {
        let (call, witness, supported) = match &proof.source_local_evidence {
            Some(SourceLocalEvidence::NativeCall(call)) => {
                let Some(witness) = &call.namespace_witness else {
                    continue;
                };
                (call, witness, std::slice::from_ref(proof_id))
            }
            Some(SourceLocalEvidence::NamespaceWitness {
                witness,
                supported_call,
                supported_observation_refs,
            }) => (
                supported_call,
                witness,
                supported_observation_refs.as_slice(),
            ),
            None => continue,
        };
        for id in supported {
            let (observation, observed_seq) = observations.get(id).ok_or(error)?;
            if observation.correlation.exact_key().is_some() {
                return Err(error);
            }
            qualified
                .entry((witness.namespace.clone(), call.request_id.clone()))
                .or_default()
                .push((*id, *proof_id, (*observed_seq).max(*proof_seq)));
        }
    }
    let mut keys = BTreeSet::new();
    for (operation, seq) in operations.values() {
        let Some(pairing) = &operation.source_local_pairing else {
            continue;
        };
        if !keys.insert((pairing.namespace.clone(), pairing.request_id.clone())) {
            return Err(error);
        }
        let mut expected_intents = BTreeSet::new();
        let mut expected_results = BTreeSet::new();
        let mut expected_proofs = BTreeSet::new();
        for (id, proof, qualified_seq) in qualified
            .get(&(pairing.namespace.clone(), pairing.request_id.clone()))
            .ok_or(error)?
        {
            if qualified_seq > seq {
                continue;
            }
            match observations[id].0.observation_role {
                ObservationRole::Intent => {
                    expected_intents.insert(*id);
                }
                ObservationRole::Result => {
                    expected_results.insert(*id);
                }
                _ => return Err(error),
            }
            expected_proofs.insert(*proof);
        }
        if expected_intents != pairing.intent_observation_refs.iter().copied().collect()
            || expected_results != pairing.result_observation_refs.iter().copied().collect()
            || expected_proofs != pairing.namespace_witness_refs.iter().copied().collect()
        {
            return Err(error);
        }
        let occurrence = &occurrences
            .get(&operation.host_occurrence_id)
            .ok_or(error)?
            .0;
        if occurrence.source_observation_refs.len() != 1
            || !pairing
                .result_observation_refs
                .contains(&occurrence.source_observation_refs[0])
            || operation.pairing_state != occurrence.pairing_state
        {
            return Err(error);
        }
        let mut tools = BTreeSet::new();
        for (ids, role) in [
            (&pairing.intent_observation_refs, ObservationRole::Intent),
            (&pairing.result_observation_refs, ObservationRole::Result),
        ] {
            for id in ids {
                let (observation, observed_seq) = observations.get(id).ok_or(error)?;
                if observation.observation_role != role
                    || observed_seq > seq
                    || observation.correlation.exact_key().is_some()
                {
                    return Err(error);
                }
                let mut supported = false;
                for proof in &pairing.namespace_witness_refs {
                    let (proof_observation, proof_seq) = observations.get(proof).ok_or(error)?;
                    if proof_seq > seq {
                        return Err(error);
                    }
                    let (call, witness) = match proof_observation.source_local_evidence.as_ref() {
                        Some(SourceLocalEvidence::NativeCall(call)) if proof == id => {
                            (call, call.namespace_witness.as_ref().ok_or(error)?)
                        }
                        Some(SourceLocalEvidence::NamespaceWitness {
                            witness,
                            supported_call,
                            supported_observation_refs,
                        }) if supported_observation_refs.contains(id) => (supported_call, witness),
                        _ => continue,
                    };
                    if witness.namespace != pairing.namespace
                        || call.request_id != pairing.request_id
                        || !call.accepts_witness(witness)
                    {
                        return Err(error);
                    }
                    tools.insert(call.tool_name.as_str());
                    supported = true;
                }
                if !supported {
                    return Err(error);
                }
            }
        }
        let paired = pairing.intent_observation_refs.len() == 1
            && pairing.result_observation_refs.len() == 1
            && tools.len() == 1;
        if (pairing.state == SourceLocalPairingState::SourcePaired) != paired {
            return Err(error);
        }
        let first = pairing
            .result_observation_refs
            .iter()
            .min_by_key(|id| observations[id].1)
            .ok_or(error)?;
        // The first revision fixes the earliest result qualified at creation.
        // A later witness may qualify an older result, but cannot move that anchor.
        if operation.operation_revision == 1 && occurrence.source_observation_refs[0] != *first {
            return Err(error);
        }
    }
    Ok(())
}

fn collect_normalization_dependencies(
    snapshot: &CurrentFacts,
    selected: &SourceObservation,
    dependencies: &mut DependencyCollector,
) -> Result<(), StoreError> {
    use evertrace_domain::evidence::SourceLocalEvidence;
    if let Some(evidence) = &selected.source_local_evidence {
        let call = match evidence {
            SourceLocalEvidence::NativeCall(call) => call,
            SourceLocalEvidence::NamespaceWitness { supported_call, .. } => supported_call,
        };
        let mut ids = BTreeSet::from([selected.source_observation_id]);
        for (value, _) in snapshot.source_observations() {
            let (other, supported) = match &value.source_local_evidence {
                Some(SourceLocalEvidence::NativeCall(other)) => (other, &[][..]),
                Some(SourceLocalEvidence::NamespaceWitness {
                    supported_call,
                    supported_observation_refs,
                    ..
                }) => (supported_call, supported_observation_refs.as_slice()),
                None => continue,
            };
            if other.session_id == call.session_id && other.request_id == call.request_id {
                ids.insert(value.source_observation_id);
                ids.extend(supported.iter().copied());
            }
        }
        for id in &ids {
            dependencies.insert(source_observation_dependency(snapshot, *id)?)?;
        }
        // New dirty facts include already-watermarked predecessors. The new
        // fact's watermark ends this work; no periodic rescan or busy retry.
        collect_observation_relations(snapshot, &ids, dependencies)?;
    }
    let exact_key = selected.correlation.exact_key();
    let partial_ref = selected
        .correlation
        .partial_correlation_ref
        .as_deref()
        .filter(|value| !value.is_empty());
    let mut observation_ids = BTreeSet::from([selected.source_observation_id]);
    for (value, _) in snapshot.source_observations() {
        let matches = exact_key
            .as_ref()
            .is_some_and(|key| value.correlation.exact_key().as_ref() == Some(key))
            || partial_ref.is_some_and(|reference| {
                value.correlation.partial_correlation_ref.as_deref() == Some(reference)
            });
        if matches {
            observation_ids.insert(value.source_observation_id);
        }
    }
    for id in &observation_ids {
        dependencies.insert(source_observation_dependency(snapshot, *id)?)?;
    }
    collect_observation_relations(snapshot, &observation_ids, dependencies)
}

fn collect_observation_relations(
    snapshot: &CurrentFacts,
    observation_ids: &BTreeSet<SourceObservationId>,
    dependencies: &mut DependencyCollector,
) -> Result<(), StoreError> {
    for id in observation_ids {
        let (observation, _) = snapshot
            .source_observation(*id)
            .ok_or(StoreError::StoreCorrupt)?;
        dependencies.insert(source_receipt_dependency(
            snapshot,
            observation.source_receipt_ref,
        )?)?;
        if let Some(row) = snapshot.other_row(&format!("runtime:watermark:normalization:{id}")) {
            dependencies.insert(current_payload(row)?)?;
        }
    }
    let observation_needles = observation_ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let mut occurrence_ids = BTreeSet::new();
    for row in rows_referencing(snapshot, "host_occurrence", &observation_needles) {
        let dependency = current_payload(row)?;
        let JournalPayload::HostOccurrenceNormalized(value) = &dependency.payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if value
            .source_observation_refs
            .iter()
            .any(|id| observation_ids.contains(id))
        {
            occurrence_ids.insert(value.host_occurrence_id);
            dependencies.insert(dependency)?;
        }
    }
    let needles = occurrence_ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let operations = current_operation_dependencies(snapshot, &needles, |operation| {
        occurrence_ids.contains(&operation.host_occurrence_id)
    })?;
    let operation_needles = operations
        .keys()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let mut effect_ids = BTreeSet::new();
    for dependency in operations.into_values() {
        let JournalPayload::OperationDerived(value) = &dependency.payload else {
            unreachable!()
        };
        effect_ids.extend(value.scope_effect_ids.iter().copied());
        dependencies.insert(dependency)?;
    }
    for row in rows_referencing(snapshot, "scope_effect", &operation_needles) {
        let dependency = current_payload(row)?;
        let JournalPayload::ScopeEffectDerived(value) = &dependency.payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if effect_ids.contains(&value.scope_effect_id) {
            dependencies.insert(dependency)?;
        }
    }
    Ok(())
}

fn current_operation_dependencies(
    snapshot: &CurrentFacts,
    needles: &[String],
    mut selected: impl FnMut(&evertrace_domain::evidence::Operation) -> bool,
) -> Result<BTreeMap<OperationId, NamedCurrentDependency>, StoreError> {
    let mut operations = BTreeMap::<_, NamedCurrentDependency>::new();
    for row in rows_referencing(snapshot, "operation", needles) {
        let dependency = current_payload(row)?;
        let JournalPayload::OperationDerived(value) = &dependency.payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if !selected(value) {
            continue;
        }
        let replace = match operations.get(&value.operation_id) {
            None => true,
            Some(previous) => {
                let JournalPayload::OperationDerived(current) = &previous.payload else {
                    unreachable!()
                };
                if current.operation_revision == value.operation_revision && current != value {
                    return Err(StoreError::StoreCorrupt);
                }
                (current.operation_revision, previous.source_event_seq)
                    < (value.operation_revision, dependency.source_event_seq)
            }
        };
        if replace {
            operations.insert(value.operation_id, dependency);
        }
    }
    Ok(operations)
}

fn collect_capture_dependencies(
    snapshot: &CurrentFacts,
    selected: &SourceReceipt,
    dependencies: &mut DependencyCollector,
) -> Result<(u64, bool, Option<u64>), StoreError> {
    let Some(lifecycle) = selected.lifecycle.as_ref() else {
        return Ok((0, false, None));
    };
    let incarnation_ref = source_incarnation_ref(selected).ok_or(StoreError::StoreCorrupt)?;
    let mut cohort_observation_ids = BTreeSet::from([selected.source_observation_id]);
    let mut manifests = BTreeSet::new();
    let mut terminal_observed = false;
    for (value, _) in snapshot.source_receipts() {
        if value.lifecycle.as_ref().is_some_and(|candidate| {
            candidate.host_session_id == lifecycle.host_session_id
                && candidate.agent_id == lifecycle.agent_id
                && candidate.host_lane_key == lifecycle.host_lane_key
                && source_incarnation_ref(value).as_ref() == Some(&incarnation_ref)
        }) {
            cohort_observation_ids.insert(value.source_observation_id);
            if let Some(lifecycle) = &value.lifecycle {
                terminal_observed |= lifecycle.terminal_kind.is_some()
                    || lifecycle.source_close_ref.is_some()
                    || lifecycle.parent_session_end_ref.is_some()
                    || lifecycle.liveness_state == evertrace_domain::work::LivenessState::Absent;
            }
            if manifests.insert(value.adapter_manifest_ref.clone()) {
                dependencies.insert(source_receipt_dependency(
                    snapshot,
                    value.source_receipt_id,
                )?)?;
                if snapshot
                    .source_observation(value.source_observation_id)
                    .is_some()
                {
                    dependencies.insert(source_observation_dependency(
                        snapshot,
                        value.source_observation_id,
                    )?)?;
                }
            }
        }
    }
    let mut import_watermark = 0;
    let mut receipt_event_seq = 0;
    let mut has_current_lane_receipt = false;
    let mut current_lane = None;
    let lane_needles = [
        json_field_fragment("host_session_id", &lifecycle.host_session_id)?,
        json_field_fragment("agent_id", &lifecycle.agent_id)?,
        json_field_fragment("host_lane_key", &lifecycle.host_lane_key)?,
        json_field_fragment("incarnation_ref", &incarnation_ref)?,
    ];
    for row in snapshot.other_data_rows().filter(|row| {
        row.object_kind.as_deref() == Some("execution_lane")
            && row
                .payload_json
                .as_deref()
                .is_some_and(|json| lane_needles.iter().all(|needle| json.contains(needle)))
    }) {
        let lane_dependency = current_payload(row)?;
        let JournalPayload::ExecutionLaneRecorded(lane) = &lane_dependency.payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if lane.host_session_id != lifecycle.host_session_id
            || lane.agent_id != lifecycle.agent_id
            || lane.host_lane_key != lifecycle.host_lane_key
            || lane.incarnation_ref != incarnation_ref
        {
            continue;
        }
        if current_lane
            .as_ref()
            .is_none_or(|(_, revision, _)| *revision < lane.lane_revision)
        {
            current_lane = Some((
                lane.execution_lane_id,
                lane.lane_revision,
                lane.operation_ids.iter().copied().collect::<BTreeSet<_>>(),
            ));
        }
        let receipt_row_id = format!("object:evidence:capture_receipt:{}", lane.execution_lane_id);
        if let Some(row) = snapshot.other_row(&receipt_row_id) {
            let receipt_dependency = current_payload(row)?;
            let JournalPayload::CaptureReceiptRecorded(receipt) = &receipt_dependency.payload
            else {
                return Err(StoreError::StoreCorrupt);
            };
            import_watermark = import_watermark.max(receipt.import_watermark);
            has_current_lane_receipt = true;
            receipt_event_seq = receipt_event_seq.max(receipt_dependency.source_event_seq);
            collect_receipt_references(snapshot, receipt, dependencies)?;
            dependencies.insert(receipt_dependency)?;
        }
        dependencies.insert(lane_dependency)?;
    }
    if let Some((lane, _, _)) = &current_lane {
        if terminal_observed {
            collect_lane_attempt_dependencies(snapshot, *lane, dependencies)?;
        }
        collect_lane_episode_dependencies(snapshot, *lane, dependencies)?;
    }
    // Source import can precede physical normalization. Materialized or unlinked
    // operations must wake this target without another source event.
    let mut operations = BTreeMap::new();
    let needles = cohort_observation_ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    for dependency in current_operation_dependencies(snapshot, &needles, |operation| {
        operation
            .input_source_observation_refs
            .iter()
            .chain(&operation.result_source_observation_refs)
            .any(|id| cohort_observation_ids.contains(id))
    })?
    .into_values()
    {
        let JournalPayload::OperationDerived(operation) = &dependency.payload else {
            continue;
        };
        if !operation
            .input_source_observation_refs
            .iter()
            .chain(&operation.result_source_observation_refs)
            .all(|id| cohort_observation_ids.contains(id))
        {
            continue;
        }
        let candidate = (
            operation.operation_revision,
            dependency.source_event_seq,
            operation.execution_lane_id,
        );
        let current = operations
            .entry(operation.operation_id)
            .or_insert(candidate);
        if current.0 < candidate.0 {
            *current = candidate;
        }
    }
    let pending = operations
        .iter()
        .filter(|(id, (_, sequence, lane))| {
            *sequence > receipt_event_seq
                || current_lane.as_ref().is_none_or(|(current_id, _, ids)| {
                    *lane != Some(*current_id) || !ids.contains(id)
                })
        })
        .map(|(_, (_, sequence, _))| *sequence)
        .max();
    Ok((import_watermark, has_current_lane_receipt, pending))
}

fn collect_lane_episode_dependencies(
    snapshot: &CurrentFacts,
    lane: ExecutionLaneId,
    dependencies: &mut DependencyCollector,
) -> Result<(), StoreError> {
    let needle = serde_json::to_string(&lane.to_string()).map_err(|_| StoreError::InvalidInput)?;
    let mut episodes = BTreeMap::new();
    for row in snapshot.other_data_rows().filter(|row| {
        row.object_kind.as_deref() == Some("work_episode")
            && row
                .payload_json
                .as_deref()
                .is_some_and(|json| json.contains(&needle))
    }) {
        let id = row.object_id.as_deref().ok_or(StoreError::StoreCorrupt)?;
        if episodes
            .get(id)
            .is_none_or(|current: &&ObjectRow| current.source_event_seq < row.source_event_seq)
        {
            episodes.insert(id, row);
        }
    }
    for row in episodes.into_values() {
        let dependency = current_payload(row)?;
        let JournalPayload::WorkEpisodeRecorded(value) = &dependency.payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if !matches!(
            value.lifecycle_status,
            evertrace_domain::work::EpisodeLifecycle::Open
                | evertrace_domain::work::EpisodeLifecycle::Closed
        ) || !value.execution_lane_ids.contains(&lane)
        {
            continue;
        }
        for id in &value.segmentation_correction_refs {
            let row_id = format!("object:work:segmentation_correction:{id}");
            dependencies.insert(current_payload(
                snapshot
                    .other_row(&row_id)
                    .ok_or(StoreError::StoreCorrupt)?,
            )?)?;
        }
        for lane in &value.execution_lane_ids {
            let id = format!("object:evidence:capture_receipt:{lane}");
            dependencies.insert(current_payload(
                snapshot.other_row(&id).ok_or(StoreError::StoreCorrupt)?,
            )?)?;
        }
        dependencies.insert(dependency)?;
    }
    Ok(())
}

fn collect_lane_attempt_dependencies(
    snapshot: &CurrentFacts,
    lane: ExecutionLaneId,
    dependencies: &mut DependencyCollector,
) -> Result<(), StoreError> {
    let mut attempts = BTreeMap::new();
    for row in snapshot
        .other_data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("attempt"))
    {
        let dependency = current_payload(row)?;
        let JournalPayload::AttemptRecorded(value) = &dependency.payload else {
            return Err(StoreError::StoreCorrupt);
        };
        if attempts
            .get(&value.attempt_id)
            .is_none_or(|current: &NamedCurrentDependency| {
                current.source_event_seq < dependency.source_event_seq
            })
        {
            attempts.insert(value.attempt_id, dependency);
        }
    }
    let mut related = BTreeSet::new();
    for dependency in attempts.into_values() {
        let JournalPayload::AttemptRecorded(value) = &dependency.payload else {
            unreachable!()
        };
        if !matches!(
            value.execution_status,
            AttemptExecutionStatus::Active | AttemptExecutionStatus::Interrupted
        ) || !value.execution_lane_ids.contains(&lane)
        {
            continue;
        }
        related.extend(value.execution_lane_ids.iter().copied());
        dependencies.insert(dependency)?;
    }
    for row in snapshot
        .other_data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("execution_lane"))
    {
        let id = row
            .object_id
            .as_deref()
            .ok_or(StoreError::StoreCorrupt)?
            .parse::<ExecutionLaneId>()
            .map_err(|_| StoreError::StoreCorrupt)?;
        if related.contains(&id) {
            dependencies.insert(current_payload(row)?)?;
        }
    }
    Ok(())
}

fn source_incarnation_ref(receipt: &SourceReceipt) -> Option<String> {
    let lifecycle = receipt.lifecycle.as_ref()?;
    Some(lifecycle_incarnation_ref(
        lifecycle,
        receipt.source_observation_id,
    ))
}

fn lifecycle_incarnation_ref(
    lifecycle: &evertrace_domain::work::LaneLifecycleEvidence,
    source_observation_id: SourceObservationId,
) -> String {
    lifecycle
        .incarnation_ref
        .clone()
        .unwrap_or_else(|| format!("source-observation:{source_observation_id}"))
}

fn collect_receipt_references(
    snapshot: &CurrentFacts,
    receipt: &CaptureReceipt,
    dependencies: &mut DependencyCollector,
) -> Result<(), StoreError> {
    let rows = receipt
        .capture_gap_marker_refs
        .iter()
        .map(|reference| format!("object:evidence:capture_gap_marker:{reference}"))
        .chain(
            receipt
                .capture_outage_interval_refs
                .iter()
                .map(|id| format!("object:evidence:capture_outage_interval:{id}")),
        )
        .chain(
            receipt
                .source_close_reconciliation_refs
                .iter()
                .map(|reference| format!("runtime:reconciliation:{reference}")),
        );
    for row_id in rows {
        let row = snapshot
            .other_row(&row_id)
            .ok_or(StoreError::StoreCorrupt)?;
        dependencies.insert(current_payload(row)?)?;
    }
    Ok(())
}

fn rows_referencing<'a>(
    snapshot: &'a CurrentFacts,
    object_kind: &'static str,
    needles: &'a [String],
) -> impl Iterator<Item = &'a ObjectRow> {
    snapshot.other_data_rows().filter(move |row| {
        row.object_kind.as_deref() == Some(object_kind)
            && !needles.is_empty()
            && row
                .payload_json
                .as_deref()
                .is_some_and(|json| needles.iter().any(|needle| json.contains(needle)))
    })
}

fn json_field_fragment<T: serde::Serialize + ?Sized>(
    key: &str,
    value: &T,
) -> Result<String, StoreError> {
    Ok(format!(
        "\"{key}\":{}",
        serde_json::to_string(value).map_err(|_| StoreError::Serialization)?
    ))
}

pub(crate) type SourceReceiptFacts = BTreeMap<SourceReceiptId, (Arc<SourceReceipt>, u64)>;
pub(crate) type SourceObservationFacts =
    BTreeMap<SourceObservationId, (Arc<SourceObservation>, u64)>;
pub(crate) type EvidenceSurfaceFacts = BTreeMap<SourceObservationId, (Arc<EvidenceSurface>, u64)>;

/// The complete logical current objects view, with the three large source
/// families kept in their validated typed representation.
pub struct CurrentFacts {
    frontier: u64,
    other_rows: Vec<ObjectRow>,
    source_receipts: SourceReceiptFacts,
    source_observations: SourceObservationFacts,
    evidence_surfaces: EvidenceSurfaceFacts,
}

impl CurrentFacts {
    /// Compiler inputs from this exact read frontier, not a transaction's
    /// bounded physical-correlation dependencies. No raw observation history
    /// is copied merely because another operation shares an execution lane.
    pub fn capture_reconciliation_inputs(
        &self,
        observation_ids: Vec<SourceObservationId>,
    ) -> Result<impl Iterator<Item = Result<NamedCurrentDependency, StoreError>> + '_, StoreError>
    {
        let mut keys = BTreeSet::new();
        let mut selected = observation_ids.into_iter().collect::<BTreeSet<_>>();
        for id in &selected {
            let (observation, _) = self
                .source_observation(*id)
                .ok_or(StoreError::StoreCorrupt)?;
            let (receipt, _) = self
                .source_receipt(observation.source_receipt_ref)
                .ok_or(StoreError::StoreCorrupt)?;
            if let Some(lifecycle) = &receipt.lifecycle {
                keys.insert((
                    lifecycle.host_session_id.clone(),
                    lifecycle.agent_id.clone(),
                    lifecycle.host_lane_key.clone(),
                    source_incarnation_ref(receipt),
                ));
            }
        }
        for (receipt, _) in self.source_receipts() {
            if receipt.lifecycle.as_ref().is_some_and(|lifecycle| {
                keys.contains(&(
                    lifecycle.host_session_id.clone(),
                    lifecycle.agent_id.clone(),
                    lifecycle.host_lane_key.clone(),
                    source_incarnation_ref(receipt),
                ))
            }) {
                selected.insert(receipt.source_observation_id);
            }
        }
        let needles = selected.iter().map(ToString::to_string).collect::<Vec<_>>();
        let operations = current_operation_dependencies(self, &needles, |operation| {
            operation
                .input_source_observation_refs
                .iter()
                .chain(&operation.result_source_observation_refs)
                .any(|id| selected.contains(id))
        })?;
        let mut supports = BTreeMap::new();
        for dependency in operations.values() {
            let JournalPayload::OperationDerived(operation) = &dependency.payload else {
                unreachable!()
            };
            if operation.execution_lane_id.is_none() {
                let ids = operation
                    .input_source_observation_refs
                    .iter()
                    .chain(&operation.result_source_observation_refs)
                    .copied()
                    .collect();
                let mut physical = DependencyCollector::default();
                collect_observation_relations(self, &ids, &mut physical)?;
                supports.extend(physical.by_row_id);
            }
        }
        supports.extend(
            operations
                .into_values()
                .map(|dependency| (dependency.row_id.clone(), dependency)),
        );
        Ok(self
            .source_receipts()
            .filter(move |(receipt, _)| selected.contains(&receipt.source_observation_id))
            .map(|(receipt, _)| source_receipt_dependency(self, receipt.source_receipt_id))
            .chain(supports.into_values().map(Ok)))
    }

    pub fn other_data_rows(&self) -> impl Iterator<Item = &ObjectRow> {
        self.other_rows
            .iter()
            .filter(|row| row.row_kind == ObjectRowKind::Data)
    }

    pub fn other_row(&self, row_id: &str) -> Option<&ObjectRow> {
        self.other_rows.iter().find(|row| row.row_id == row_id)
    }

    pub fn reconciliation_frontier(
        &self,
        limit: usize,
    ) -> Result<ReconciliationFrontier, StoreError> {
        if limit == 0 {
            return Err(StoreError::InvalidInput);
        }
        let mut candidates = self
            .other_data_rows()
            .filter(|row| row.row_id.starts_with("runtime:dirty:"))
            .collect::<Vec<_>>();
        candidates.sort_by(|left, right| {
            left.source_event_seq
                .cmp(&right.source_event_seq)
                .then_with(|| left.row_id.cmp(&right.row_id))
        });
        let mut items = Vec::new();
        for row in candidates {
            let payload = current_payload(row)?;
            let JournalPayload::DirtyTarget(target) = &payload.payload else {
                return Err(StoreError::StoreCorrupt);
            };
            let target = target.clone();
            if !matches!(
                target.target_kind,
                crate::command::DirtyTargetKind::PhysicalNormalization
                    | crate::command::DirtyTargetKind::CaptureReconciliation
            ) {
                continue;
            }
            if let Some(item) = reconciliation_item(self, payload, target, false)? {
                items.push(item);
                if items.len() == limit {
                    break;
                }
            }
        }
        Ok(ReconciliationFrontier {
            frontier: self.frontier,
            items,
        })
    }

    pub fn reconciliation_frontier_for_observations(
        &self,
        observation_ids: &[SourceObservationId],
    ) -> Result<ReconciliationFrontier, StoreError> {
        self.selected_reconciliation_frontier(observation_ids, false)
    }

    /// Request-local live evidence may enrich an already normalized occurrence.
    /// This selector is never used by the background dirty/watermark scheduler.
    pub fn physical_normalization_context(
        &self,
        observation_id: SourceObservationId,
    ) -> Result<ReconciliationFrontier, StoreError> {
        self.selected_reconciliation_frontier(&[observation_id], true)
    }

    fn selected_reconciliation_frontier(
        &self,
        observation_ids: &[SourceObservationId],
        live_physical: bool,
    ) -> Result<ReconciliationFrontier, StoreError> {
        if observation_ids.is_empty()
            || observation_ids.len() > 16
            || observation_ids
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .len()
                != observation_ids.len()
        {
            return Err(StoreError::InvalidInput);
        }
        let selected = observation_ids
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>();
        let mut items = Vec::new();
        for row in self
            .other_data_rows()
            .filter(|row| row.row_id.starts_with("runtime:dirty:"))
        {
            let payload = current_payload(row)?;
            let JournalPayload::DirtyTarget(target) = &payload.payload else {
                return Err(StoreError::StoreCorrupt);
            };
            let target = target.clone();
            if selected.contains(&target.target_id)
                && (target.target_kind == crate::command::DirtyTargetKind::PhysicalNormalization
                    || !live_physical
                        && target.target_kind
                            == crate::command::DirtyTargetKind::CaptureReconciliation)
                && let Some(item) = reconciliation_item(self, payload, target, live_physical)?
            {
                items.push(item);
            }
        }
        items.sort_by(|left, right| {
            left.source_event_seq
                .cmp(&right.source_event_seq)
                .then_with(|| left.row_id.cmp(&right.row_id))
        });
        Ok(ReconciliationFrontier {
            frontier: self.frontier,
            items,
        })
    }

    pub fn reconciliation_artifact_context(
        &self,
        descriptors: &[ReconciliationArtifactDescriptor],
        limit: usize,
    ) -> Result<ReconciliationArtifactFrontier, StoreError> {
        if limit == 0 {
            return Err(StoreError::InvalidInput);
        }
        let mut ordered = descriptors.to_vec();
        ordered.sort();
        ordered.truncate(limit);
        let mut contexts = Vec::with_capacity(ordered.len());
        for descriptor in ordered {
            descriptor.validate()?;
            contexts.push(reconciliation_artifact_item(self, descriptor)?);
        }
        Ok(ReconciliationArtifactFrontier {
            frontier: self.frontier,
            contexts,
        })
    }

    pub fn frontier(&self) -> u64 {
        self.frontier
    }

    /// All current object rows except source receipts, observations, and
    /// evidence surfaces. This includes the complete objects checkpoint.
    pub fn other_rows(&self) -> &[ObjectRow] {
        &self.other_rows
    }

    pub fn source_receipts(&self) -> impl Iterator<Item = (&Arc<SourceReceipt>, u64)> + '_ {
        self.source_receipts
            .values()
            .map(|(value, seq)| (value, *seq))
    }

    pub fn source_observations(&self) -> impl Iterator<Item = (&Arc<SourceObservation>, u64)> + '_ {
        self.source_observations_after(None)
    }

    pub fn source_observations_after(
        &self,
        after: Option<SourceObservationId>,
    ) -> impl Iterator<Item = (&Arc<SourceObservation>, u64)> + '_ {
        use std::ops::Bound::{Excluded, Unbounded};
        self.source_observations
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .map(|(_, (value, seq))| (value, *seq))
    }

    pub fn evidence_surfaces(&self) -> impl Iterator<Item = (&Arc<EvidenceSurface>, u64)> + '_ {
        self.evidence_surfaces
            .values()
            .map(|(value, seq)| (value, *seq))
    }

    pub fn source_receipt(&self, id: SourceReceiptId) -> Option<(&Arc<SourceReceipt>, u64)> {
        self.source_receipts
            .get(&id)
            .map(|(value, seq)| (value, *seq))
    }

    pub fn source_observation(
        &self,
        id: SourceObservationId,
    ) -> Option<(&Arc<SourceObservation>, u64)> {
        self.source_observations
            .get(&id)
            .map(|(value, seq)| (value, *seq))
    }

    pub fn evidence_surface(
        &self,
        id: SourceObservationId,
    ) -> Option<(&Arc<EvidenceSurface>, u64)> {
        self.evidence_surfaces
            .get(&id)
            .map(|(value, seq)| (value, *seq))
    }

    /// Materialize one selected canonical source row for a bounded legacy
    /// reducer. This does not expose or construct a row view over all facts.
    pub fn selected_source_row(
        &self,
        kind: &str,
        id: &str,
    ) -> Result<Option<ObjectRow>, StoreError> {
        match kind {
            "source_receipt" => {
                let id = id
                    .parse::<SourceReceiptId>()
                    .map_err(|_| StoreError::InvalidInput)?;
                self.source_receipts
                    .get(&id)
                    .map(|(value, seq)| source_receipt_row(value, *seq))
                    .transpose()
            }
            "source_observation" => {
                let id = id
                    .parse::<SourceObservationId>()
                    .map_err(|_| StoreError::InvalidInput)?;
                self.source_observations
                    .get(&id)
                    .map(|(value, seq)| source_observation_row(value, *seq))
                    .transpose()
            }
            "evidence_surface" => {
                let id = id
                    .parse::<SourceObservationId>()
                    .map_err(|_| StoreError::InvalidInput)?;
                self.evidence_surfaces
                    .get(&id)
                    .map(|(value, seq)| surface_row(id, value, *seq))
                    .transpose()
            }
            _ => Err(StoreError::InvalidInput),
        }
    }

    /// Explicitly materialize the legacy complete canonical-row output.
    pub fn into_full_snapshot(self) -> Result<ProjectionSnapshot, StoreError> {
        SourceFactsRef {
            source_receipts: &self.source_receipts,
            source_observations: &self.source_observations,
            evidence_surfaces: &self.evidence_surfaces,
        }
        .snapshot_with_source_prefix(self.other_rows, self.frontier)
    }

    pub(crate) fn from_full_snapshot(snapshot: ProjectionSnapshot) -> Result<Self, StoreError> {
        let ProjectionSnapshot { frontier, rows } = snapshot;
        let mut other_rows = Vec::new();
        let mut source_receipts = SourceReceiptFacts::new();
        let mut source_observations = SourceObservationFacts::new();
        let mut evidence_surfaces = EvidenceSurfaceFacts::new();
        for row in rows {
            let Some(kind) = row.object_kind.as_deref() else {
                other_rows.push(row);
                continue;
            };
            if !matches!(
                kind,
                "source_receipt" | "source_observation" | "evidence_surface"
            ) {
                other_rows.push(row);
                continue;
            }
            let payload_json = row
                .payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?;
            let payload: JournalPayload =
                serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
            payload.validate().map_err(|_| StoreError::StoreCorrupt)?;
            if !payload
                .matches_canonical_json(payload_json)
                .map_err(|_| StoreError::StoreCorrupt)?
            {
                return Err(StoreError::StoreCorrupt);
            }
            match payload {
                JournalPayload::SourceReceiptRecorded(value) if kind == "source_receipt" => {
                    let expected = source_receipt_row(&value, row.source_event_seq)?;
                    if expected != row
                        || source_receipts
                            .insert(
                                value.source_receipt_id,
                                (Arc::new(*value), row.source_event_seq),
                            )
                            .is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                JournalPayload::SourceObservationRecorded(value)
                    if kind == "source_observation" =>
                {
                    let expected = source_observation_row(&value, row.source_event_seq)?;
                    if expected != row
                        || source_observations
                            .insert(
                                value.source_observation_id,
                                (Arc::new(*value), row.source_event_seq),
                            )
                            .is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                JournalPayload::EvidenceSurfaceRecorded(value) if kind == "evidence_surface" => {
                    let expected = surface_row(
                        value.source_observation_revision_ref,
                        &value,
                        row.source_event_seq,
                    )?;
                    if expected != row
                        || evidence_surfaces
                            .insert(
                                value.source_observation_revision_ref,
                                (Arc::new(*value), row.source_event_seq),
                            )
                            .is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                _ => return Err(StoreError::StoreCorrupt),
            }
        }
        let facts = Self {
            frontier,
            other_rows,
            source_receipts,
            source_observations,
            evidence_surfaces,
        };
        facts.validate_frontier()?;
        Ok(facts)
    }

    fn validate_frontier(&self) -> Result<(), StoreError> {
        let checkpoints = self
            .other_rows
            .iter()
            .filter(|row| row.row_kind == ObjectRowKind::Checkpoint)
            .collect::<Vec<_>>();
        if checkpoints.len() != 1
            || checkpoints[0].row_id != OBJECTS_CHECKPOINT_ID
            || checkpoints[0].source_event_seq != self.frontier
            || checkpoints[0].projection_generation != PROJECTION_GENERATION
            || self
                .other_rows
                .iter()
                .any(|row| row.source_event_seq > self.frontier)
            || self
                .source_receipts
                .values()
                .any(|(_, seq)| *seq > self.frontier)
            || self
                .source_observations
                .values()
                .any(|(_, seq)| *seq > self.frontier)
            || self
                .evidence_surfaces
                .values()
                .any(|(_, seq)| *seq > self.frontier)
        {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }

    fn source_rows_after(&self, checkpoint: u64) -> Result<Vec<ObjectRow>, StoreError> {
        let mut rows = Vec::new();
        for (value, seq) in self
            .source_receipts
            .values()
            .filter(|(_, seq)| *seq > checkpoint)
        {
            rows.push(source_receipt_row(value.as_ref(), *seq)?);
        }
        for (value, seq) in self
            .source_observations
            .values()
            .filter(|(_, seq)| *seq > checkpoint)
        {
            rows.push(source_observation_row(value.as_ref(), *seq)?);
        }
        for (id, (value, seq)) in self
            .evidence_surfaces
            .iter()
            .filter(|(_, (_, seq))| *seq > checkpoint)
        {
            rows.push(surface_row(*id, value.as_ref(), *seq)?);
        }
        rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
        Ok(rows)
    }
}

impl TryFrom<ProjectionSnapshot> for CurrentFacts {
    type Error = StoreError;

    fn try_from(snapshot: ProjectionSnapshot) -> Result<Self, Self::Error> {
        Self::from_full_snapshot(snapshot)
    }
}

#[derive(Clone, Default)]
struct ReducerState {
    inventory: inventory::InventoryState,
    session_imports: BTreeMap<String, crate::session_import::SessionImportCurrent>,
    migrations: BTreeMap<String, (JournalPayload, u64)>,
    dirty: BTreeMap<String, (DirtyTarget, u64)>,
    outbox: BTreeMap<String, (OutboxEntry, u64)>,
    jobs: BTreeMap<JobId, (DurableJob, u64)>,
    watermarks: BTreeMap<String, (WatermarkAdvanced, u64)>,
    config: Option<(JournalPayload, u64)>,
    config_attempt: Option<(JournalPayload, u64)>,
    stale_audits: BTreeMap<String, (JournalPayload, u64)>,
    source_revisions: BTreeMap<String, (SourceRevisionRecorded, u64)>,
    source_receipts: SourceReceiptFacts,
    source_observations: SourceObservationFacts,
    source_watermarks: BTreeMap<String, (SourceIngestWatermark, u64)>,
    evidence_surfaces: EvidenceSurfaceFacts,
    host_occurrences: BTreeMap<HostOccurrenceId, (HostOccurrence, u64)>,
    host_occurrence_revisions: BTreeMap<(HostOccurrenceId, u32), (HostOccurrence, u64)>,
    operations: BTreeMap<OperationId, (Operation, u64)>,
    operation_revisions: BTreeMap<(OperationId, u32), (Operation, u64)>,
    scope_effects: BTreeMap<ScopeEffectId, (ScopeEffect, u64)>,
    normalization_watermarks: BTreeMap<SourceObservationId, (NormalizationWatermark, u64)>,
    execution_lanes: BTreeMap<ExecutionLaneId, (ExecutionLane, u64)>,
    execution_lane_revisions: BTreeMap<(ExecutionLaneId, u32), (ExecutionLane, u64)>,
    capture_receipts: BTreeMap<ExecutionLaneId, (CaptureReceipt, u64)>,
    capture_receipt_revisions:
        BTreeMap<evertrace_domain::ids::CaptureReceiptId, (CaptureReceipt, u64)>,
    capture_gaps: BTreeMap<String, (CaptureGapMarkerEvidence, u64)>,
    capture_outages: BTreeMap<CaptureOutageIntervalId, (CaptureOutageInterval, u64)>,
    source_close_reconciliations: BTreeMap<String, (SourceCloseReconciliation, u64)>,
    repositories: BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
    worktrees: BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
    worktree_snapshots: BTreeMap<WorktreeSnapshotId, (WorktreeSnapshot, u64)>,
    worktree_transitions: BTreeMap<WorktreeTransitionId, (WorktreeTransition, u64)>,
    integration_events: BTreeMap<IntegrationEventId, (IntegrationEvent, u64)>,
    tasks: BTreeMap<TaskId, (Task, u64)>,
    workstreams: BTreeMap<WorkstreamId, (Workstream, u64)>,
    work_bindings: BTreeMap<WorkBindingRevisionId, (WorkBindingRevision, u64)>,
    attempts: BTreeMap<AttemptId, (Attempt, u64)>,
    competing_groups: BTreeMap<CompetingAttemptGroupId, (CompetingAttemptGroup, u64)>,
    attempt_revisions: BTreeMap<evertrace_domain::revision::RevisionId, (Attempt, u64)>,
    competing_group_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (CompetingAttemptGroup, u64)>,
    operation_bursts: BTreeMap<OperationBurstId, (OperationBurst, u64)>,
    operation_burst_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (OperationBurst, u64)>,
    episodes: BTreeMap<WorkEpisodeId, (WorkEpisode, u64)>,
    episode_revisions: BTreeMap<evertrace_domain::revision::RevisionId, (WorkEpisode, u64)>,
    checkpoints: BTreeMap<String, (WorkCheckpoint, u64)>,
    corrections: BTreeMap<evertrace_domain::revision::RevisionId, (SegmentationCorrection, u64)>,
    recovery_requests: BTreeMap<RecoveryCaptureRequestId, (RecoveryCaptureRequest, u64)>,
    recovery_request_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (RecoveryCaptureRequest, u64)>,
    recovery_bundles: BTreeMap<RecoveryBundleId, (RecoveryBundle, u64)>,
    recovery_applications: BTreeMap<RecoveryApplicationId, (RecoveryApplication, u64)>,
    recovery_application_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (RecoveryApplication, u64)>,
    experiment_runs: BTreeMap<ExperimentRunId, (ExperimentRun, u64)>,
    experiment_run_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (ExperimentRun, u64)>,
    result_evidence: BTreeMap<ResultEvidenceId, (ResultEvidence, u64)>,
    result_evidence_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (ResultEvidence, u64)>,
    work_artifacts: BTreeMap<WorkArtifactId, (WorkArtifact, u64)>,
    artifact_revisions: BTreeMap<evertrace_domain::revision::RevisionId, (WorkArtifact, u64)>,
    atoms: BTreeMap<AtomId, (Atom, u64)>,
    atom_revisions: BTreeMap<evertrace_domain::revision::RevisionId, (Atom, u64)>,
    proposals: BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    proposal_revisions: BTreeMap<evertrace_domain::revision::RevisionId, (RevisionProposal, u64)>,
    recall_ledger: recall_ledger::RecallLedgerState,
    scenario_core: scenario_core::ScenarioCoreState,
    procedure: procedure::ProcedureState,
    synthesis: synthesis::SynthesisState,
    deletions: Box<ObjectDeletionState>,
    scope_purges: Box<ScopePurgeState>,
    repository_closures: BTreeMap<RepositoryId, RepositoryClosureKeys>,
}

#[derive(Clone, Debug)]
struct KnownSourceRange {
    sequences: BTreeSet<u64>,
    receipt_ids: BTreeMap<u64, BTreeSet<SourceReceiptId>>,
    sequence_origin: Option<u64>,
    close_watermark: Option<u64>,
    eligible_event_manifest_refs: BTreeSet<String>,
}

impl KnownSourceRange {
    fn first_sequence(&self) -> Option<u64> {
        self.sequence_origin
            .or_else(|| self.sequences.first().copied())
    }

    fn last_sequence(&self) -> Option<u64> {
        self.sequences.last().copied()
    }

    fn contiguous_through(&self) -> Option<u64> {
        let first = self.first_sequence()?;
        let mut expected = first;
        for sequence in self.sequences.range(first..) {
            if *sequence != expected {
                break;
            }
            expected = expected.saturating_add(1);
        }
        Some(expected.saturating_sub(1))
    }

    fn covers(&self, first: u64, last: u64) -> bool {
        if first > last {
            return false;
        }
        let mut expected = first;
        for sequence in self.sequences.range(first..=last) {
            if *sequence != expected {
                return false;
            }
            if expected == last {
                return true;
            }
            expected = expected.saturating_add(1);
        }
        false
    }
}

#[derive(Clone, Default)]
pub(crate) struct JournalAdmissionState {
    inventory: inventory::InventoryState,
    repository_closures: BTreeMap<RepositoryId, RepositoryClosureKeys>,
    session_imports: BTreeMap<String, crate::session_import::SessionImportCurrent>,
    import_jobs: BTreeMap<String, BTreeSet<JobId>>,
    source_watermarks: BTreeMap<String, SourceWatermarks>,
    frontier: u64,
    source_ranges: BTreeMap<String, KnownSourceRange>,
    // Live command admission clones the state before append. Capture commands
    // still detach these maps at their existing mutation points, while small
    // unrelated commands keep their verified source state shared.
    source_observations: Arc<SourceObservationFacts>,
    source_receipts: Arc<SourceReceiptFacts>,
    evidence_surfaces: Arc<EvidenceSurfaceFacts>,
    host_occurrences: BTreeMap<HostOccurrenceId, (HostOccurrence, u64)>,
    host_occurrence_revisions: BTreeMap<(HostOccurrenceId, u32), (HostOccurrence, u64)>,
    operations: BTreeMap<OperationId, (Operation, u64)>,
    operation_revisions: BTreeMap<(OperationId, u32), (Operation, u64)>,
    scope_effects: BTreeMap<ScopeEffectId, (ScopeEffect, u64)>,
    execution_lanes: BTreeMap<ExecutionLaneId, (ExecutionLane, u64)>,
    execution_lane_revisions: BTreeMap<(ExecutionLaneId, u32), (ExecutionLane, u64)>,
    capture_receipts: BTreeMap<ExecutionLaneId, (CaptureReceipt, u64)>,
    capture_receipt_revisions:
        BTreeMap<evertrace_domain::ids::CaptureReceiptId, (CaptureReceipt, u64)>,
    capture_gaps: BTreeMap<String, (CaptureGapMarkerEvidence, u64)>,
    capture_outages: BTreeMap<CaptureOutageIntervalId, (CaptureOutageInterval, u64)>,
    source_close_reconciliations: BTreeMap<String, (SourceCloseReconciliation, u64)>,
    repositories: BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
    worktrees: BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
    worktree_snapshots: BTreeMap<WorktreeSnapshotId, (WorktreeSnapshot, u64)>,
    worktree_transitions: BTreeMap<WorktreeTransitionId, (WorktreeTransition, u64)>,
    integration_events: BTreeMap<IntegrationEventId, (IntegrationEvent, u64)>,
    tasks: BTreeMap<TaskId, (Task, u64)>,
    workstreams: BTreeMap<WorkstreamId, (Workstream, u64)>,
    work_bindings: BTreeMap<WorkBindingRevisionId, (WorkBindingRevision, u64)>,
    attempts: BTreeMap<AttemptId, (Attempt, u64)>,
    competing_groups: BTreeMap<CompetingAttemptGroupId, (CompetingAttemptGroup, u64)>,
    attempt_revisions: BTreeMap<evertrace_domain::revision::RevisionId, (Attempt, u64)>,
    competing_group_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (CompetingAttemptGroup, u64)>,
    operation_bursts: BTreeMap<OperationBurstId, (OperationBurst, u64)>,
    operation_burst_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (OperationBurst, u64)>,
    episodes: BTreeMap<WorkEpisodeId, (WorkEpisode, u64)>,
    episode_revisions: BTreeMap<evertrace_domain::revision::RevisionId, (WorkEpisode, u64)>,
    checkpoints: BTreeMap<String, (WorkCheckpoint, u64)>,
    corrections: BTreeMap<evertrace_domain::revision::RevisionId, (SegmentationCorrection, u64)>,
    recovery_requests: BTreeMap<RecoveryCaptureRequestId, (RecoveryCaptureRequest, u64)>,
    recovery_request_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (RecoveryCaptureRequest, u64)>,
    recovery_bundles: BTreeMap<RecoveryBundleId, (RecoveryBundle, u64)>,
    recovery_applications: BTreeMap<RecoveryApplicationId, (RecoveryApplication, u64)>,
    recovery_application_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (RecoveryApplication, u64)>,
    experiment_runs: BTreeMap<ExperimentRunId, (ExperimentRun, u64)>,
    experiment_run_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (ExperimentRun, u64)>,
    result_evidence: BTreeMap<ResultEvidenceId, (ResultEvidence, u64)>,
    result_evidence_revisions:
        BTreeMap<evertrace_domain::revision::RevisionId, (ResultEvidence, u64)>,
    work_artifacts: BTreeMap<WorkArtifactId, (WorkArtifact, u64)>,
    artifact_revisions: BTreeMap<evertrace_domain::revision::RevisionId, (WorkArtifact, u64)>,
    atoms: BTreeMap<AtomId, (Atom, u64)>,
    atom_revisions: BTreeMap<evertrace_domain::revision::RevisionId, (Atom, u64)>,
    proposals: BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    proposal_revisions: BTreeMap<evertrace_domain::revision::RevisionId, (RevisionProposal, u64)>,
    recall_ledger: recall_ledger::RecallLedgerState,
    scenario_core: scenario_core::ScenarioCoreState,
    procedure: procedure::ProcedureState,
    synthesis: synthesis::SynthesisState,
    jobs: BTreeMap<evertrace_domain::ids::JobId, DurableJob>,
    deletions: Box<ObjectDeletionState>,
    scope_purges: Box<ScopePurgeState>,
}

pub(crate) struct SourceFactsRef<'facts> {
    source_receipts: &'facts SourceReceiptFacts,
    source_observations: &'facts SourceObservationFacts,
    evidence_surfaces: &'facts EvidenceSurfaceFacts,
}

pub const READ_DEPENDENCY_LIMIT: usize = 4096;
pub const READ_DEPENDENCY_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct ReadDependencyBudget {
    references: usize,
    rows: usize,
    bytes: u64,
}

/// Request-local repository restrictions derived from already admitted source/Work facts.
pub type SourceRepositoryScopes = BTreeMap<String, BTreeSet<RepositoryId>>;
pub type ObservationRepositoryScopes = BTreeMap<SourceObservationId, BTreeSet<RepositoryId>>;

/// Exact immutable root plus its finite authority inputs; no UI model or whole-library snapshot.
#[derive(Debug, PartialEq)]
pub struct StoredFieldsContext {
    pub state: evertrace_domain::query::ObjectReadState,
    pub selected: Option<ObjectRow>,
    pub rows: Vec<ObjectRow>,
    pub source_suppressed: bool,
    pub(crate) analysis_entry: Option<autoresearch::AnalysisEntry>,
    pub support_contract_ref: Option<RevisionId>,
    pub current_support_validation: Option<RevisionId>,
}

impl StoredFieldsContext {
    pub fn analysis_entry(&self) -> Option<&evertrace_domain::query::ExactRecordRef> {
        self.analysis_entry.as_ref().map(|entry| &entry.result)
    }
}

/// A bounded current read, not a complete projection or a reusable reader.
#[derive(Debug)]
pub struct CaptureCurrentContext {
    pub frontier: u64,
    pub has_failed_job: bool,
    pub items: Vec<CaptureCurrentItem>,
    pub next_cursor: Option<String>,
}

#[derive(Debug)]
pub struct CaptureCurrentItem {
    pub selected: ObjectRow,
    pub source_rows: Vec<ObjectRow>,
    pub scope_rows: Vec<ObjectRow>,
    pub directory: Option<String>,
    pub suppressed: bool,
}

/// Facts for one Memories list page; never a complete projection snapshot.
#[derive(Debug)]
pub struct MemoriesCurrentContext {
    pub frontier: u64,
    pub has_failed_job: bool,
    pub items: Vec<ObjectRow>,
    pub current_proposal_revisions: BTreeSet<RevisionId>,
    pub next_cursor: Option<String>,
}

/// Request-local borrowed memories, shared by current browsing and history.
/// Neither a second metadata schema nor an incomplete projection snapshot.
#[derive(Clone, Copy)]
pub(crate) enum MemoriesCandidate<'a> {
    Atom(&'a Atom, u64),
    Membership(&'a CoreMembership, u64),
    Procedure(&'a ProcedureRevision, u64),
    Proposal(&'a RevisionProposal, u64),
    Digest(&'a evertrace_domain::semantic::SemanticDigest, u64),
}
pub(crate) struct ProductDeletionIds {
    pub(crate) revision_ids: BTreeSet<RevisionId>,
    pub(crate) atom_ids: BTreeSet<AtomId>,
    pub(crate) procedure_ids: BTreeSet<ProcedureId>,
    pub(crate) membership_ids: BTreeSet<evertrace_domain::ids::CoreMembershipId>,
}

pub(crate) fn product_deletion_ids(deletions: &ObjectDeletionState) -> ProductDeletionIds {
    let mut revision_ids = BTreeSet::new();
    let mut atom_ids = BTreeSet::new();
    let mut procedure_ids = BTreeSet::new();
    let mut membership_ids = BTreeSet::new();
    for event in deletions.events() {
        revision_ids.extend(event.exact_revision_ids.iter().copied());
        match event.target {
            ObjectDeletionTarget::Atom { atom_id } => {
                atom_ids.insert(atom_id);
            }
            ObjectDeletionTarget::Procedure { procedure_id } => {
                procedure_ids.insert(procedure_id);
            }
            ObjectDeletionTarget::CoreMembership { core_membership_id } => {
                membership_ids.insert(core_membership_id);
            }
        }
    }
    ProductDeletionIds {
        revision_ids,
        atom_ids,
        procedure_ids,
        membership_ids,
    }
}

/// One Inbox page and only the proof facts consumed by its negative summaries.
#[derive(Debug)]
pub struct InboxCurrentContext {
    pub frontier: u64,
    pub has_failed_job: bool,
    pub items: Vec<ObjectRow>,
    pub negative_reviews: BTreeMap<ProcedureNegativeEvidenceId, InboxNegativeReviewFacts>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Default)]
pub struct InboxNegativeReviewFacts {
    pub negatives: BTreeMap<
        ProcedureNegativeEvidenceId,
        evertrace_domain::procedure::ProcedureNegativeEvidence,
    >,
    pub negative_seqs: BTreeMap<ProcedureNegativeEvidenceId, u64>,
    pub negative_reviews: BTreeMap<
        ProcedureNegativeEvidenceId,
        evertrace_domain::procedure::ProcedureNegativeReviewEvent,
    >,
    pub negative_review_seqs: BTreeMap<ProcedureNegativeEvidenceId, u64>,
    pub usages: BTreeMap<ProcedureUsageId, ProcedureUsageRevision>,
    pub current_procedure: Option<RevisionId>,
    pub publication: Option<evertrace_domain::procedure::ProcedurePublicationState>,
    pub attempts: BTreeMap<AttemptId, Attempt>,
    pub runs: BTreeMap<ExperimentRunId, (ExperimentRun, u64)>,
    pub results: BTreeMap<RevisionId, ResultEvidence>,
    pub result_seqs: BTreeMap<RevisionId, u64>,
    pub current_result_ids: Vec<RevisionId>,
}

/// Shared by the complete negative-review selector and its bounded evidence read.
pub fn negative_review_result_matches(
    seq: u64,
    proof_after: u64,
    run_attempt: Option<AttemptId>,
    attempts: &[AttemptId],
) -> bool {
    seq > proof_after && run_attempt.is_some_and(|id| attempts.contains(&id))
}

pub fn negative_review_current_result_heads<'a>(
    results: impl Iterator<Item = &'a ResultEvidence> + Clone,
) -> Result<Vec<&'a ResultEvidence>, StoreError> {
    let predecessors = results
        .clone()
        .filter_map(|value| value.parent_revision_id)
        .collect::<BTreeSet<_>>();
    let mut heads = BTreeMap::new();
    for value in results.filter(|value| !predecessors.contains(&value.revision_id)) {
        if heads.insert(value.result_evidence_id, value).is_some() {
            return Err(StoreError::StoreCorrupt);
        }
    }
    Ok(heads.into_values().collect())
}

pub fn inbox_current_replaces(
    current: Option<(u64, &str)>,
    rank: u64,
    row_id: &str,
) -> Result<bool, StoreError> {
    match current {
        Some((current_rank, current_row)) if current_rank == rank && current_row != row_id => {
            Err(StoreError::StoreCorrupt)
        }
        Some((current_rank, _)) if current_rank > rank => Ok(false),
        _ => Ok(true),
    }
}

#[derive(Clone, Copy)]
enum InboxCandidate<'a> {
    Proposal(&'a RevisionProposal),
    Support(&'a evertrace_domain::semantic::GlobalSupportValidationEvent),
    Negative(&'a evertrace_domain::procedure::ProcedureNegativeReviewEvent),
    Publication(&'a evertrace_domain::procedure::ProcedureStateEvent),
    Episode(&'a WorkEpisode),
    Binding(&'a WorkBindingRevision),
    Competing(&'a CompetingAttemptGroup),
    Attempt(&'a Attempt),
    Lane(&'a ExecutionLane),
    Receipt(&'a CaptureReceipt),
    Transition(&'a WorktreeTransition),
    Recovery(&'a RecoveryCaptureRequest),
}

struct InboxDeletedProducts {
    ids: ProductDeletionIds,
    negatives: BTreeSet<ProcedureNegativeEvidenceId>,
    contracts: BTreeSet<RevisionId>,
    proposals: BTreeSet<RevisionProposalId>,
}

fn proposal_ids_for_deletion<'a>(
    proposals: impl Iterator<Item = &'a RevisionProposal>,
    ids: &ProductDeletionIds,
) -> BTreeSet<RevisionProposalId> {
    if ids.revision_ids.is_empty() {
        return BTreeSet::new();
    }
    proposals
        .filter(|value| {
            proposal_targets_deleted(
                value,
                &ids.atom_ids,
                &ids.procedure_ids,
                &ids.membership_ids,
            )
        })
        .map(|value| value.proposal_id)
        .collect()
}

fn procedure_repository(value: &ProcedureRevision) -> Option<RepositoryId> {
    match value.draft.scope {
        ProcedureScope::Repository { repository_id }
        | ProcedureScope::Worktree { repository_id, .. } => Some(repository_id),
        _ => None,
    }
}

pub fn inbox_payload_actionable(payload: &JournalPayload) -> bool {
    InboxCandidate::from_payload(payload).is_some_and(|value| value.actionable())
}

pub fn inbox_review_reason(
    payload: &JournalPayload,
) -> Option<evertrace_domain::query::InboxReviewReason> {
    use evertrace_domain::query::InboxReviewReason as Reason;
    let value = InboxCandidate::from_payload(payload)?;
    if !value.actionable() {
        return None;
    }
    Some(match value {
        InboxCandidate::Proposal(v) => Reason::Proposal {
            status: v.status,
            eligibility: v.eligibility,
        },
        InboxCandidate::Support(v) => Reason::Support { state: v.state },
        InboxCandidate::Negative(v) => Reason::Negative { status: v.status },
        InboxCandidate::Publication(_) => Reason::PublicationHold,
        InboxCandidate::Episode(_) => Reason::Segmentation,
        InboxCandidate::Binding(v) => Reason::Assignment {
            status: v.assignment_status,
        },
        InboxCandidate::Competing(v) => Reason::Competition {
            status: v.resolution_status,
        },
        InboxCandidate::Attempt(_) => Reason::AttemptResume,
        InboxCandidate::Lane(v) => Reason::Lane {
            status: v.status,
            liveness: v.liveness_state,
            coverage: v.coverage_level,
            source: v.source_coverage,
            pairing: v.pairing_integrity,
            payload: v.payload_integrity,
            ordering: v.ordering_integrity,
        },
        InboxCandidate::Receipt(v) => Reason::Capture {
            coverage: v.coverage_level,
            source: v.source_coverage,
            pairing: v.pairing_integrity,
            payload: v.payload_integrity,
            ordering: v.ordering_integrity,
            admission: v.admission_failure_observability,
        },
        InboxCandidate::Transition(v) => Reason::Lineage {
            assessment: v.lineage_assessment,
        },
        InboxCandidate::Recovery(v) => Reason::Recovery {
            status: v.request_status,
        },
    })
}

pub fn inbox_boundary_actionable(status: evertrace_domain::work::BoundaryStatus) -> bool {
    status == evertrace_domain::work::BoundaryStatus::Candidate
}

impl<'a> InboxCandidate<'a> {
    fn from_payload(payload: &'a JournalPayload) -> Option<Self> {
        Some(match payload {
            JournalPayload::RevisionProposalRecorded(v) => Self::Proposal(v),
            JournalPayload::GlobalSupportValidationRecorded(v) => Self::Support(v),
            JournalPayload::ProcedureNegativeReviewRecorded(v) => Self::Negative(v),
            JournalPayload::ProcedureStateRecorded(v) => Self::Publication(v),
            JournalPayload::WorkEpisodeRecorded(v) => Self::Episode(v),
            JournalPayload::WorkBindingRecorded(v) => Self::Binding(v),
            JournalPayload::CompetingAttemptGroupRecorded(v) => Self::Competing(v),
            JournalPayload::AttemptRecorded(v) => Self::Attempt(v),
            JournalPayload::ExecutionLaneRecorded(v) => Self::Lane(v),
            JournalPayload::CaptureReceiptRecorded(v) => Self::Receipt(v),
            JournalPayload::WorktreeTransitionRecorded(v) => Self::Transition(v),
            JournalPayload::RecoveryCaptureRequestRecorded(v) => Self::Recovery(v),
            _ => return None,
        })
    }

    fn actionable(self) -> bool {
        use evertrace_domain::{
            procedure::{ProcedureNegativeReviewStatus, ProcedurePublicationState},
            repository::RecoveryRequestStatus,
            semantic::GlobalSupportState,
            work::{
                AdmissionFailureObservability, CoverageLevel, LivenessState, OrderingIntegrity,
                PairingIntegrity, PayloadIntegrity,
            },
        };
        match self {
            Self::Proposal(v) => matches!(
                v.status,
                ProposalStatus::Pending | ProposalStatus::Validating | ProposalStatus::Deferred
            ),
            Self::Support(v) => matches!(
                v.state,
                GlobalSupportState::RevalidationPending
                    | GlobalSupportState::Insufficient
                    | GlobalSupportState::Invalidated
            ),
            Self::Negative(v) => matches!(
                v.status,
                ProcedureNegativeReviewStatus::Pending | ProcedureNegativeReviewStatus::Upheld
            ),
            Self::Publication(v) => v.to_state == ProcedurePublicationState::ReviewHold,
            Self::Episode(v) => inbox_boundary_actionable(v.boundary_status),
            Self::Binding(v) => v.assignment_status != AssignmentStatus::Resolved,
            Self::Competing(v) => matches!(
                v.resolution_status,
                CompetingResolutionStatus::Open | CompetingResolutionStatus::Unresolved
            ),
            Self::Attempt(v) => {
                v.lifecycle_status == AttemptLifecycleStatus::Active
                    && v.execution_status == AttemptExecutionStatus::Interrupted
            }
            Self::Lane(v) => {
                matches!(
                    v.status,
                    LaneStatus::Unresolved | LaneStatus::InterruptedUnconfirmed
                ) || v.liveness_state == LivenessState::Unknown
                    || v.coverage_level != CoverageLevel::Full
                    || matches!(
                        v.source_coverage,
                        SourceCoverage::Partial | SourceCoverage::Unavailable
                    )
                    || v.pairing_integrity != PairingIntegrity::Complete
                    || v.payload_integrity != PayloadIntegrity::Complete
                    || v.ordering_integrity != OrderingIntegrity::Complete
            }
            Self::Receipt(v) => {
                v.coverage_level != CoverageLevel::Full
                    || matches!(
                        v.source_coverage,
                        SourceCoverage::Partial | SourceCoverage::Unavailable
                    )
                    || v.pairing_integrity != PairingIntegrity::Complete
                    || v.payload_integrity != PayloadIntegrity::Complete
                    || v.ordering_integrity != OrderingIntegrity::Complete
                    || matches!(
                        v.admission_failure_observability,
                        AdmissionFailureObservability::BestEffort
                            | AdmissionFailureObservability::Unavailable
                    )
            }
            Self::Transition(v) => v.lineage_assessment != LineageAssessment::Proven,
            Self::Recovery(v) => matches!(
                v.request_status,
                RecoveryRequestStatus::Pending | RecoveryRequestStatus::Partial
            ),
        }
    }

    fn identity(self, seq: u64) -> (String, u64, String) {
        match self {
            Self::Proposal(v) => (
                format!("proposal:{}", v.proposal_id),
                seq,
                format!(
                    "object:revision_proposal:revision_proposal_revision:{}",
                    v.proposal_revision_id
                ),
            ),
            Self::Support(v) => (
                format!("support:{}", v.support_contract_ref),
                seq,
                format!(
                    "object:atom:global_support_validation:{}",
                    v.validation_revision_id
                ),
            ),
            Self::Negative(v) => (
                format!("negative:{}", v.negative_evidence_id),
                u64::from(v.review_generation),
                format!("object:procedure_negative_review:{}", v.review_event_id),
            ),
            Self::Publication(v) => (
                format!("publication:{}", v.procedure_revision_id),
                seq,
                format!("object:procedure_state:{}", v.state_event_id),
            ),
            Self::Episode(v) => (
                format!("episode:{}", v.episode_id),
                v.revision_generation,
                format!("object:work:work_episode:{}", v.revision_id),
            ),
            Self::Binding(v) => (
                format!("binding:{}", v.operation_id),
                v.revision_generation,
                format!("object:work:work_binding:{}", v.work_binding_revision_id),
            ),
            Self::Competing(v) => (
                format!("competing:{}", v.competing_group_id),
                v.revision_generation,
                format!("object:work:competing_attempt_group:{}", v.revision_id),
            ),
            Self::Attempt(v) => (
                format!("attempt:{}", v.attempt_id),
                v.revision_generation,
                format!("object:work:attempt:{}", v.revision_id),
            ),
            Self::Lane(v) => (
                format!("lane:{}", v.execution_lane_id),
                u64::from(v.lane_revision),
                format!("object:work:execution_lane:{}", v.execution_lane_id),
            ),
            Self::Receipt(v) => (
                format!("receipt:{}", v.execution_lane_id),
                seq,
                format!("object:evidence:capture_receipt:{}", v.execution_lane_id),
            ),
            Self::Transition(v) => (
                format!("worktree-transition:{}", v.worktree_transition_id),
                u64::from(v.transition_revision),
                format!(
                    "object:work:worktree_transition:{}",
                    v.worktree_transition_id
                ),
            ),
            Self::Recovery(v) => (
                format!("recovery:{}", v.recovery_capture_request_id),
                seq,
                format!(
                    "object:work:recovery_capture_request_revision:{}",
                    v.request_revision_id
                ),
            ),
        }
    }
}

/// The facts needed to resolve one caller's active chain and explicit shard.
/// This is request-local input, not a projection snapshot.
#[derive(Debug, Default)]
pub struct ScopeCurrentContext {
    pub facts: Vec<JournalPayload>,
    pub capture_context: Option<Box<evertrace_domain::query::QueryCaptureContext>>,
    pub related_scope_shards: Vec<evertrace_domain::query::QueryRelatedScopeShard>,
    pub experiment_source: Option<evertrace_domain::query::QueryExperimentSource>,
    pub verification_sources: Vec<evertrace_domain::query::QueryVerificationSource>,
}

/// One current directory metadata window, never a complete projection.
#[derive(Debug)]
pub struct ScopeDirectoryReadContext {
    pub frontier: u64,
    pub parent_available: bool,
    pub complete: bool,
    pub items: Vec<ScopeDirectoryCandidate>,
    pub next_cursor: Option<String>,
}

#[derive(Debug)]
pub struct ScopeDirectoryCandidate {
    pub row: ObjectRow,
    pub has_children: bool,
    pub repository: Option<evertrace_domain::repository::RepositoryInstance>,
    pub branch_ref: Option<String>,
    pub sources_complete: bool,
    pub source_rows: Vec<ObjectRow>,
    pub source_scope_rows: Vec<ObjectRow>,
    pub source_suppressed: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ScopeCurrentRequest {
    pub session: Option<String>,
    pub agent: Option<String>,
    pub paths: Vec<String>,
    pub repository: Option<RepositoryId>,
    pub worktree: Option<WorktreeId>,
}

#[derive(Debug)]
pub enum PassiveSourceSelection {
    Session(String),
    References(Vec<String>),
}

#[derive(Debug)]
pub struct PassiveSourceCurrentContext {
    pub items: Vec<PassiveSourceCurrentItem>,
    pub scope_rows: Vec<ObjectRow>,
    pub repositories: BTreeMap<RepositoryId, RepositoryInstance>,
    pub worktrees: BTreeMap<WorktreeId, WorktreeInstance>,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct PassiveSourceCurrentItem {
    pub selected: ObjectRow,
    pub sources: Vec<CaptureCurrentItem>,
}

#[derive(Clone, Default)]
struct SourceWatermarks {
    revisions: BTreeMap<SourceRevision, SourceIngestWatermark>,
    revision_admissions: BTreeMap<SourceRevision, u64>,
}

fn record_import_revision(
    watermarks: &mut BTreeMap<String, SourceWatermarks>,
    value: &SourceRevisionRecorded,
    seq: u64,
) {
    if value.mode != SourceRevisionMode::Replacement
        || !crate::session_import::is_session_import_source(value.source_instance_id.as_str())
    {
        return;
    }
    watermarks
        .entry(value.source_instance_id.as_str().to_owned())
        .or_default()
        .revision_admissions
        .entry(value.source_revision.clone())
        .and_modify(|first| *first = (*first).min(seq))
        .or_insert(seq);
}

fn record_source_watermark(
    watermarks: &mut BTreeMap<String, SourceWatermarks>,
    value: SourceIngestWatermark,
) {
    if !crate::session_import::is_session_import_source(value.source_instance_id.as_str()) {
        return;
    }
    watermarks
        .entry(value.source_instance_id.as_str().to_owned())
        .or_default()
        .revisions
        .insert(value.source_revision.clone(), value);
}

fn record_import_job(index: &mut BTreeMap<String, BTreeSet<JobId>>, job: &DurableJob) {
    if job.kind != "session_import_v1" {
        return;
    }
    let Some(source) = job.idempotency_key.strip_prefix("session_import:") else {
        return;
    };
    if matches!(job.state, JobStatus::Queued | JobStatus::Leased) {
        index
            .entry(source.to_owned())
            .or_default()
            .insert(job.job_id);
    } else if let Some(jobs) = index.get_mut(source) {
        jobs.remove(&job.job_id);
        if jobs.is_empty() {
            index.remove(source);
        }
    }
}

fn recall_scope_matches(
    scope: &evertrace_domain::semantic::AtomScope,
    episode: &WorkEpisode,
) -> bool {
    match scope {
        evertrace_domain::semantic::AtomScope::Task { task_id } => *task_id == episode.task_id,
        evertrace_domain::semantic::AtomScope::Repository {
            repository_instance_id,
        } => Some(*repository_instance_id) == episode.repository_instance_id,
        evertrace_domain::semantic::AtomScope::Worktree {
            repository_instance_id,
            worktree_instance_id,
        } => {
            Some(*repository_instance_id) == episode.repository_instance_id
                && Some(*worktree_instance_id) == episode.worktree_instance_id
        }
        evertrace_domain::semantic::AtomScope::Global => false,
    }
}

fn select_episode_checkpoints<'a>(
    episode_id: evertrace_domain::ids::WorkEpisodeId,
    episode_generation: u64,
    checkpoint_refs: &[String],
    episode_revisions: &'a BTreeMap<evertrace_domain::revision::RevisionId, (WorkEpisode, u64)>,
    checkpoints: &'a BTreeMap<String, (WorkCheckpoint, u64)>,
) -> Result<Option<(&'a WorkCheckpoint, Option<&'a WorkCheckpoint>)>, StoreError> {
    let mut candidates = Vec::with_capacity(checkpoint_refs.len());
    for reference in checkpoint_refs {
        let (checkpoint, source_event_seq) =
            checkpoints.get(reference).ok_or(StoreError::StoreCorrupt)?;
        let (source_episode, _) = episode_revisions
            .get(&checkpoint.episode_revision_id)
            .ok_or(StoreError::StoreCorrupt)?;
        if checkpoint.stable_key() != *reference
            || checkpoint.episode_id != episode_id
            || source_episode.episode_id != episode_id
            || source_episode.revision_generation > episode_generation
        {
            return Err(StoreError::StoreCorrupt);
        }
        candidates.push((checkpoint, *source_event_seq));
    }
    candidates.sort_by_key(|(checkpoint, source_event_seq)| {
        (checkpoint.source_watermark, *source_event_seq)
    });
    if candidates.windows(2).any(|pair| {
        pair[0].0.source_watermark == pair[1].0.source_watermark && pair[0].1 == pair[1].1
    }) {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(candidates.last().map(|(latest, _)| {
        (
            *latest,
            candidates.iter().rev().nth(1).map(|(value, _)| *value),
        )
    }))
}

fn select_recall_binding<'a>(
    bindings: impl Iterator<Item = (&'a WorkBindingRevision, u64)>,
    operation_ids: &[OperationId],
    task_id: TaskId,
    workstream_id: WorkstreamId,
    episode_id: evertrace_domain::ids::WorkEpisodeId,
) -> Result<Option<&'a WorkBindingRevision>, StoreError> {
    let mut selected = None;
    for (candidate, candidate_seq) in bindings.filter(|(binding, _)| {
        operation_ids.contains(&binding.operation_id)
            && binding.assignment_status == AssignmentStatus::Resolved
            && binding.primary_binding.task_id == Some(task_id)
            && binding.primary_binding.workstream_id == Some(workstream_id)
            && binding.primary_binding.episode_id == Some(episode_id)
    }) {
        if let Some((_, selected_seq)) = selected {
            if candidate_seq == selected_seq {
                return Err(StoreError::StoreCorrupt);
            }
            if candidate_seq < selected_seq {
                continue;
            }
        }
        selected = Some((candidate, candidate_seq));
    }
    Ok(selected.map(|(binding, _)| binding))
}

pub fn read_dependencies_for(row: &ObjectRow, payload: &JournalPayload) -> BTreeSet<String> {
    read_dependencies_with_support(row, payload, |_| true)
}

fn read_dependencies_with_support(
    row: &ObjectRow,
    payload: &JournalPayload,
    keep_support: impl Fn(&RevisionId) -> bool,
) -> BTreeSet<String> {
    let mut refs = [
        row.task_id.clone(),
        row.worktree_id.clone(),
        row.repository_id.clone(),
    ]
    .into_iter()
    .flatten()
    .collect::<BTreeSet<_>>();
    match payload {
        JournalPayload::HostOccurrenceNormalized(value) => {
            refs.extend(
                value
                    .source_observation_refs
                    .iter()
                    .map(ToString::to_string),
            );
        }
        JournalPayload::OperationDerived(value) => {
            refs.insert(value.host_occurrence_id.to_string());
            refs.extend(value.execution_lane_id.map(|id| id.to_string()));
            refs.extend(
                value
                    .input_source_observation_refs
                    .iter()
                    .chain(&value.result_source_observation_refs)
                    .map(ToString::to_string),
            );
            refs.extend(value.scope_effect_ids.iter().map(ToString::to_string));
            refs.extend(value.artifact_refs.iter().map(ToString::to_string));
            if let Some(pairing) = &value.source_local_pairing {
                refs.extend(
                    pairing
                        .intent_observation_refs
                        .iter()
                        .chain(&pairing.result_observation_refs)
                        .chain(&pairing.namespace_witness_refs)
                        .map(ToString::to_string),
                );
            }
        }
        JournalPayload::ScopeEffectDerived(value) => {
            refs.insert(value.operation_id.to_string());
            refs.extend(value.repository_instance_id.map(|id| id.to_string()));
            refs.extend(value.worktree_instance_id.map(|id| id.to_string()));
            refs.extend(
                value
                    .pre_snapshot_id
                    .into_iter()
                    .chain(value.post_snapshot_id)
                    .map(|id| id.to_string()),
            );
            refs.extend(value.experiment_run_ids.iter().map(ToString::to_string));
            refs.extend(value.artifact_refs.iter().map(ToString::to_string));
            refs.extend(value.evidence_refs.iter().map(ToString::to_string));
        }
        JournalPayload::RecoveryCaptureRequestRecorded(value) => {
            refs.insert(value.repository_instance_id.to_string());
            refs.insert(value.worktree_instance_id.to_string());
            refs.extend(value.pre_operation_snapshot_id.map(|id| id.to_string()));
            refs.extend(value.recovery_bundle_id.map(|id| id.to_string()));
        }
        JournalPayload::RecoveryBundleRecorded(value) => {
            refs.insert(value.source_worktree_instance_id.to_string());
            refs.insert(value.source_snapshot_id.to_string());
            refs.extend(value.trigger_request_ids.iter().map(ToString::to_string));
            refs.extend(
                value
                    .untracked_work_artifact_refs
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(
                value
                    .metadata_only_work_artifact_refs
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(value.config_and_run_refs.iter().cloned());
            refs.extend(value.attempt_anchor_ids.iter().map(ToString::to_string));
        }
        JournalPayload::RecoveryApplicationRecorded(value) => {
            refs.insert(value.recovery_bundle_id.to_string());
            refs.insert(value.target_worktree_instance_id.to_string());
            refs.insert(value.pre_application_snapshot_id.to_string());
            refs.extend(value.post_application_snapshot_id.map(|id| id.to_string()));
            if let Some((operation, revision)) = value.operation_id.zip(value.operation_revision) {
                refs.insert(format!("{operation}@{revision}"));
            }
            refs.extend(value.execution_lane_id.map(|id| id.to_string()));
            refs.extend(value.capture_receipt_revision_id.map(|id| id.to_string()));
            refs.extend(value.scope_effect_ids.iter().map(ToString::to_string));
            refs.extend(
                value
                    .input_source_observation_ids
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(
                value
                    .result_source_observation_ids
                    .iter()
                    .map(ToString::to_string),
            );
            for receipt in &value.verifier_receipts {
                refs.insert(receipt.result_source_observation_id.to_string());
                refs.insert(receipt.post_application_snapshot_id.to_string());
            }
            for receipt in &value.anchor_verifier_receipts {
                refs.insert(receipt.result_source_observation_id.to_string());
                refs.insert(receipt.source_attempt_revision_id.to_string());
                refs.insert(receipt.revalidated_attempt_revision_id.to_string());
                refs.insert(receipt.source_snapshot_id.to_string());
                refs.insert(receipt.post_application_snapshot_id.to_string());
            }
        }
        JournalPayload::WorktreeInstanceRecorded(value) => {
            refs.insert(value.repository_instance_id.to_string());
            refs.extend(value.current_snapshot_id.map(|id| id.to_string()));
        }
        JournalPayload::WorktreeSnapshotRecorded(value) => {
            refs.insert(value.worktree_instance_id.to_string());
            refs.extend(value.evidence_refs.iter().cloned());
        }
        JournalPayload::WorktreeTransitionRecorded(value) => {
            refs.insert(value.from_worktree_instance_id.to_string());
            refs.insert(value.to_worktree_instance_id.to_string());
            refs.extend(
                value
                    .from_snapshot_id
                    .into_iter()
                    .chain(value.to_snapshot_id)
                    .map(|id| id.to_string()),
            );
            refs.extend(value.evidence_refs.iter().cloned());
        }
        JournalPayload::IntegrationEventRecorded(value) => {
            refs.insert(value.repository_instance_id.to_string());
            refs.insert(value.source_worktree_instance_id.to_string());
            refs.insert(value.destination_worktree_instance_id.to_string());
            refs.insert(value.source_snapshot_id.to_string());
            refs.insert(value.destination_snapshot_id.to_string());
            refs.extend(value.integrated_attempt_ids.iter().map(ToString::to_string));
            refs.extend(value.revalidated_anchor_refs.iter().cloned());
            refs.extend(value.evidence_refs.iter().cloned());
        }
        JournalPayload::SegmentationCorrectionRecorded(value) => {
            refs.extend(value.predecessor_revision_id.map(|id| id.to_string()));
            refs.extend(
                value
                    .source_episode_ids
                    .iter()
                    .chain(&value.replacement_episode_ids)
                    .map(ToString::to_string),
            );
            refs.extend(value.evidence_refs.iter().cloned());
        }
        JournalPayload::SourceReceiptRecorded(value) => {
            refs.insert(value.source_observation_id.to_string());
        }
        JournalPayload::SourceObservationRecorded(value) => {
            refs.insert(value.source_receipt_ref.to_string());
        }
        JournalPayload::EvidenceSurfaceRecorded(value) => {
            refs.insert(value.source_observation_revision_ref.to_string());
        }
        JournalPayload::AtomRecorded(value) => {
            refs.extend(
                value
                    .source_observation_refs
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(value.evidence_refs.iter().cloned());
            refs.extend(
                value
                    .supports_revision_refs
                    .iter()
                    .filter(|id| keep_support(id))
                    .map(ToString::to_string),
            );
        }
        JournalPayload::ProcedureRevisionRecorded(value) => {
            refs.extend(value.draft.evidence_refs.iter().cloned());
            refs.extend(
                value
                    .draft
                    .support_revision_refs
                    .iter()
                    .map(ToString::to_string),
            );
        }
        JournalPayload::RevisionProposalRecorded(value) => {
            refs.extend(value.evidence_refs.iter().cloned());
            refs.extend(value.source_cohort_refs.iter().cloned());
            if let ProposalPayload::Procedure(method) = &value.payload {
                refs.extend(method.draft().evidence_refs.iter().cloned());
                refs.extend(
                    method
                        .draft()
                        .support_revision_refs
                        .iter()
                        .map(ToString::to_string),
                );
            } else if let Some(draft) = value
                .global_atom_creation_draft()
                .or_else(|| value.atom_support_replacement().map(|(_, draft)| draft))
            {
                refs.extend(draft.evidence_refs.iter().cloned());
                refs.extend(
                    draft
                        .source_observation_refs
                        .iter()
                        .map(ToString::to_string),
                );
                refs.extend(
                    draft
                        .supports_revision_refs
                        .iter()
                        .filter(|id| keep_support(id))
                        .map(ToString::to_string),
                );
            }
        }
        JournalPayload::CoreMembershipRecorded(value) => {
            refs.insert(value.atom_revision_id.to_string());
            refs.insert(value.support_contract_ref.to_string());
            refs.extend(
                value
                    .authorization_revision_refs
                    .iter()
                    .map(ToString::to_string),
            );
        }
        JournalPayload::GlobalSupportContractRecorded(value) => {
            refs.insert(value.successor_revision_or_membership_ref.clone());
            refs.insert(value.promotion_proposal_revision_id.to_string());
            refs.extend(
                value
                    .support_revision_refs
                    .iter()
                    .filter(|id| keep_support(id))
                    .map(ToString::to_string),
            );
            refs.extend(
                value
                    .authorization_revision_refs
                    .iter()
                    .map(ToString::to_string),
            );
        }
        JournalPayload::GlobalSupportValidationRecorded(value) => {
            refs.insert(value.support_contract_ref.to_string());
            refs.insert(value.successor_ref.clone());
            // Invalid/missing and trigger refs explain the event, not promised readable dependencies.
        }
        JournalPayload::SemanticDigestRecorded(value) => {
            refs.extend(value.selected_direct_refs.iter().cloned());
            refs.extend(value.episode_revision_id.map(|id| id.to_string()));
        }
        JournalPayload::TaskRecorded(value) => {
            refs.extend(value.request_root_refs.iter().cloned());
        }
        JournalPayload::WorkBindingRecorded(value) => {
            refs.insert(value.operation_id.to_string());
            refs.extend(value.evidence_refs.iter().cloned());
            refs.extend(value.scope_effect_refs.iter().map(ToString::to_string));
            let primary = &value.primary_binding;
            refs.extend(primary.task_id.map(|id| id.to_string()));
            refs.extend(primary.workstream_id.map(|id| id.to_string()));
            refs.extend(primary.episode_id.map(|id| id.to_string()));
            refs.extend(primary.attempt_id.map(|id| id.to_string()));
            refs.extend(primary.experiment_run_id.map(|id| id.to_string()));
            refs.extend(primary.competing_group_id.map(|id| id.to_string()));
            use evertrace_domain::work::SecondaryBindingTarget as Target;
            refs.extend(
                value
                    .secondary_bindings
                    .iter()
                    .map(|binding| match binding.target_ref {
                        Target::Task(id) => id.to_string(),
                        Target::Workstream(id) => id.to_string(),
                        Target::Episode(id) => id.to_string(),
                        Target::Attempt(id) => id.to_string(),
                        Target::ExperimentRun(id) => id.to_string(),
                        Target::CompetingGroup(id) => id.to_string(),
                        Target::Artifact(id) => id.to_string(),
                    }),
            );
        }
        JournalPayload::OperationBurstRecorded(value) => {
            refs.extend(
                value
                    .members
                    .iter()
                    .map(|member| member.work_binding_revision_id.to_string()),
            );
            refs.extend(value.primary_binding.task_id.map(|id| id.to_string()));
            refs.extend(value.primary_binding.workstream_id.map(|id| id.to_string()));
            refs.extend(
                value
                    .members
                    .iter()
                    .flat_map(|member| member.source_observation_refs.iter())
                    .map(ToString::to_string),
            );
        }
        JournalPayload::WorkstreamRecorded(value) => {
            refs.extend(value.worktree_lineage_refs.iter().cloned());
            refs.extend(
                value
                    .parent_workstream_id
                    .iter()
                    .chain(&value.dependency_workstream_ids)
                    .map(ToString::to_string),
            );
        }
        JournalPayload::WorkEpisodeRecorded(value) => {
            refs.insert(value.workstream_id.to_string());
            if value.lifecycle_status == evertrace_domain::work::EpisodeLifecycle::Closed {
                refs.extend(
                    value
                        .exit_worktree_snapshot_id
                        .or(value.entry_worktree_snapshot_id)
                        .map(|id| id.to_string()),
                );
            }
            if value.phase_contract.phase_kind == evertrace_domain::work::PhaseKind::Analyze {
                refs.extend(
                    value
                        .phase_contract
                        .entry_conditions
                        .iter()
                        .filter(|reference| {
                            reference
                                .parse::<evertrace_domain::ids::ResultEvidenceId>()
                                .is_ok()
                        })
                        .cloned(),
                );
            }
            refs.extend(
                value
                    .capture_receipt_revision_ids
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(value.operation_burst_refs.iter().map(ToString::to_string));
            refs.extend(value.experiment_run_refs.iter().map(ToString::to_string));
            refs.extend(value.semantic_digest_refs.iter().cloned());
            refs.extend(value.verification_refs.iter().cloned());
            refs.extend(value.failure_refs.iter().cloned());
            refs.extend(
                value
                    .boundary_candidate
                    .iter()
                    .flat_map(|candidate| candidate.evidence_refs.iter())
                    .map(ToString::to_string),
            );
        }
        JournalPayload::WorkCheckpointRecorded(value) => {
            refs.insert(value.episode_revision_id.to_string());
            refs.extend(
                value
                    .attempt_revision_refs
                    .iter()
                    .map(|reference| reference.revision_id.to_string()),
            );
            refs.extend(value.current_worktree_snapshot_id.map(|id| id.to_string()));
            refs.extend(
                value
                    .capture_receipt_revision_ids
                    .iter()
                    .map(ToString::to_string),
            );
        }
        JournalPayload::CompetingAttemptGroupRecorded(value) => {
            refs.extend(value.origin_workstream_id.map(|id| id.to_string()));
            refs.extend(value.member_workstream_ids.iter().map(ToString::to_string));
            refs.extend(value.member_attempt_ids.iter().map(ToString::to_string));
            refs.extend(
                value
                    .candidate_snapshot_refs
                    .iter()
                    .map(|member| member.snapshot_id.to_string()),
            );
            refs.insert(value.decision_boundary_ref.clone());
            refs.extend(value.comparison_contract_ref.iter().cloned());
            refs.extend(value.resolution_evidence_refs.iter().cloned());
        }
        JournalPayload::AttemptRecorded(value) => {
            refs.insert(value.workstream_id.to_string());
            refs.extend(
                value
                    .local_outcome_refs
                    .iter()
                    .chain(&value.parent_verification_refs)
                    .chain(&value.outcome_refs)
                    .chain(&value.interruption_refs)
                    .chain(&value.explicit_abandon_refs)
                    .chain(&value.supersede_evidence_refs)
                    .cloned(),
            );
        }
        JournalPayload::ExperimentRunRecorded(value) => {
            refs.insert(value.workstream_id.to_string());
            refs.insert(value.code_snapshot_id.to_string());
            refs.extend(value.attempt_id.map(|id| id.to_string()));
            refs.extend(value.source_receipt_refs.iter().map(ToString::to_string));
            refs.extend(value.terminal_evidence_refs.iter().map(ToString::to_string));
            refs.extend(value.work_artifact_refs.iter().map(ToString::to_string));
        }
        JournalPayload::ProcedureUsageRecorded(value) => {
            refs.insert(value.procedure_revision_id.to_string());
            refs.insert(value.exposure_episode_revision_id.to_string());
            refs.insert(value.task_id.to_string());
            refs.insert(value.workstream_id.to_string());
            refs.extend(value.attempt_ids.iter().map(ToString::to_string));
            refs.extend(
                value
                    .action_episode_revision_ids
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(
                value
                    .verification_episode_revision_ids
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(value.action_operation_refs.iter().map(ToString::to_string));
            refs.extend(
                value
                    .verification_operation_refs
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(
                value
                    .work_binding_revision_refs
                    .iter()
                    .map(ToString::to_string),
            );
            refs.extend(value.scope_effect_refs.iter().map(ToString::to_string));
            refs.extend(value.evidence_refs.iter().cloned());
        }
        JournalPayload::ProcedureNegativeEvidenceRecorded(value) => {
            refs.insert(value.procedure_revision_id.to_string());
            refs.insert(value.procedure_usage_id.to_string());
            refs.insert(value.task_id.to_string());
            refs.extend(value.evidence_refs.iter().cloned());
        }
        JournalPayload::ProcedureNegativeReviewRecorded(value) => {
            refs.insert(value.negative_evidence_id.to_string());
            refs.extend(value.successor_usage_revision_id.map(|id| id.to_string()));
            refs.extend(value.evidence_refs.iter().cloned());
        }
        JournalPayload::RecallLedgerRecorded(event) => {
            if let evertrace_domain::recall::RecallLedgerEvent::NeedRecorded { need } =
                event.as_ref()
            {
                refs.extend(need.source_revision_ids.iter().map(ToString::to_string));
                refs.insert(need.task_id.to_string());
                refs.insert(need.workstream_id.to_string());
                refs.insert(need.episode_revision_id.to_string());
                refs.extend(
                    need.trigger_state
                        .attempt_ids
                        .iter()
                        .map(ToString::to_string),
                );
                refs.extend(
                    need.trigger_state
                        .binding_revision_id
                        .map(|id| id.to_string()),
                );
                refs.extend(
                    need.trigger_state
                        .scope_effect_refs
                        .iter()
                        .map(ToString::to_string),
                );
                refs.extend(need.recall_plan.normative_constraint_refs.iter().cloned());
                refs.extend(
                    need.trigger_state
                        .worktree_snapshot_id
                        .map(|id| id.to_string()),
                );
                refs.extend(
                    need.recall_plan
                        .relevant_episode_revision
                        .map(|id| id.to_string()),
                );
                refs.extend(need.recall_plan.stale_delivered_objects.iter().cloned());
                refs.extend(
                    need.recall_plan
                        .applicable_procedure_revision
                        .map(|id| id.to_string()),
                );
                refs.extend(need.recall_plan.supporting_evidence_refs.iter().cloned());
            }
        }
        JournalPayload::ResultEvidenceRecorded(value) => {
            refs.insert(value.experiment_run_revision_id.to_string());
            refs.extend(value.raw_artifact_refs.iter().map(ToString::to_string));
        }
        JournalPayload::WorkArtifactRecorded(value) => {
            for actor in value
                .revision
                .produced_by_refs
                .iter()
                .chain(&value.revision.consumed_by_refs)
            {
                use evertrace_domain::work::ArtifactActor as A;
                refs.insert(match actor {
                    A::Operation(id) => id.to_string(),
                    A::ExperimentRun(id) => id.to_string(),
                    A::WorkEpisode(id) => id.to_string(),
                });
            }
            refs.extend(
                value
                    .revision
                    .source_observation_refs
                    .iter()
                    .map(ToString::to_string),
            );
        }
        _ => {}
    }
    refs
}

fn atom_deletion_refs(atom: &Atom) -> Vec<String> {
    atom.source_observation_refs
        .iter()
        .map(ToString::to_string)
        .chain(atom.evidence_refs.iter().cloned())
        .chain(
            atom.supersedes_revision_refs
                .iter()
                .map(ToString::to_string),
        )
        .chain(atom.supports_revision_refs.iter().map(ToString::to_string))
        .chain(
            atom.contradicts_revision_refs
                .iter()
                .map(ToString::to_string),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn atom_guard_source_refs(
    atom: &Atom,
    proposals: &BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
) -> Result<Vec<String>, StoreError> {
    match (
        atom.accepted_proposal_id,
        atom.accepted_proposal_revision_id,
    ) {
        (Some(proposal_id), Some(proposal_revision_id)) => {
            let proposal = exact_accepted_proposal_for_target(
                proposals,
                ObjectDeletionTarget::Atom {
                    atom_id: atom.atom_id,
                },
                atom.revision_id,
            )?;
            let acceptance = proposal
                .acceptance
                .as_ref()
                .ok_or(StoreError::StoreCorrupt)?;
            let (_, _, structure_hash) =
                acceptance.accepted_atom().ok_or(StoreError::StoreCorrupt)?;
            if proposal.proposal_id != proposal_id
                || proposal.proposal_revision_id != proposal_revision_id
                || structure_hash
                    != atom
                        .semantic_structure_hash()
                        .map_err(|_| StoreError::StoreCorrupt)?
            {
                return Err(StoreError::StoreCorrupt);
            }
            Ok(proposal.source_cohort_refs.clone())
        }
        (None, None) => {
            if atom
                .user_authorization_provenance
                .as_ref()
                .is_some_and(|value| value.mode == UserAuthorizationMode::TuiAcceptance)
            {
                return Err(StoreError::StoreCorrupt);
            }
            Ok(atom
                .source_observation_refs
                .iter()
                .map(ToString::to_string)
                .chain(atom.evidence_refs.iter().cloned())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect())
        }
        _ => Err(StoreError::StoreCorrupt),
    }
}

fn exact_accepted_proposal_for_target(
    proposals: &BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    target: ObjectDeletionTarget,
    revision_id: RevisionId,
) -> Result<&RevisionProposal, StoreError> {
    let candidates = proposals
        .values()
        .filter_map(|(proposal, _)| {
            let acceptance = proposal.acceptance.as_ref()?;
            let matches = match (&acceptance.accepted_target, target) {
                (
                    AcceptedProposalTarget::Atom {
                        atom_id,
                        atom_revision_id,
                        ..
                    },
                    ObjectDeletionTarget::Atom { atom_id: target_id },
                ) => *atom_id == target_id && *atom_revision_id == revision_id,
                (
                    AcceptedProposalTarget::Procedure {
                        procedure_id,
                        procedure_revision_id,
                        ..
                    },
                    ObjectDeletionTarget::Procedure {
                        procedure_id: target_id,
                    },
                ) => *procedure_id == target_id && *procedure_revision_id == revision_id,
                (
                    AcceptedProposalTarget::CoreMembership {
                        core_membership_id,
                        membership_revision_id,
                    },
                    ObjectDeletionTarget::CoreMembership {
                        core_membership_id: target_id,
                    },
                ) => *core_membership_id == target_id && *membership_revision_id == revision_id,
                _ => false,
            };
            matches.then_some(proposal)
        })
        .collect::<Vec<_>>();
    let [proposal] = candidates.as_slice() else {
        return Err(StoreError::StoreCorrupt);
    };
    if proposal.status != ProposalStatus::Accepted {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(proposal)
}

fn procedure_deletion_refs(revision: &ProcedureRevision) -> Vec<String> {
    revision
        .draft
        .evidence_refs
        .iter()
        .cloned()
        .chain(
            revision
                .draft
                .support_revision_refs
                .iter()
                .map(ToString::to_string),
        )
        .chain(revision.parent_revision_id.iter().map(ToString::to_string))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn core_membership_deletion_refs(
    membership: &evertrace_domain::semantic::CoreMembership,
) -> Vec<String> {
    std::iter::once(membership.atom_revision_id.to_string())
        .chain(std::iter::once(membership.support_contract_ref.to_string()))
        .chain(
            membership
                .authorization_revision_refs
                .iter()
                .map(ToString::to_string),
        )
        .chain(
            membership
                .supersedes_membership_revision_id
                .iter()
                .map(ToString::to_string),
        )
        .chain(std::iter::once(
            membership.created_by_acceptance_ref.to_string(),
        ))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

struct ObjectDeletionPreviewInputs<'a> {
    source_observations: &'a SourceObservationFacts,
    source_receipts: &'a SourceReceiptFacts,
    evidence_surfaces: &'a EvidenceSurfaceFacts,
    host_occurrences: &'a BTreeMap<HostOccurrenceId, (HostOccurrence, u64)>,
    operations: &'a BTreeMap<OperationId, (Operation, u64)>,
    scope_effects: &'a BTreeMap<ScopeEffectId, (ScopeEffect, u64)>,
    repositories: &'a BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
    worktrees: &'a BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
    worktree_snapshots: &'a BTreeMap<WorktreeSnapshotId, (WorktreeSnapshot, u64)>,
    worktree_transitions: &'a BTreeMap<WorktreeTransitionId, (WorktreeTransition, u64)>,
    integration_events: &'a BTreeMap<IntegrationEventId, (IntegrationEvent, u64)>,
    tasks: &'a BTreeMap<TaskId, (Task, u64)>,
    workstreams: &'a BTreeMap<WorkstreamId, (Workstream, u64)>,
    work_bindings: &'a BTreeMap<WorkBindingRevisionId, (WorkBindingRevision, u64)>,
    attempts: &'a BTreeMap<AttemptId, (Attempt, u64)>,
    competing_groups: &'a BTreeMap<CompetingAttemptGroupId, (CompetingAttemptGroup, u64)>,
    operation_bursts: &'a BTreeMap<OperationBurstId, (OperationBurst, u64)>,
    episodes: &'a BTreeMap<WorkEpisodeId, (WorkEpisode, u64)>,
    checkpoints: &'a BTreeMap<String, (WorkCheckpoint, u64)>,
    corrections: &'a BTreeMap<RevisionId, (SegmentationCorrection, u64)>,
    recovery_applications: &'a BTreeMap<RecoveryApplicationId, (RecoveryApplication, u64)>,
    experiment_runs: &'a BTreeMap<ExperimentRunId, (ExperimentRun, u64)>,
    work_artifacts: &'a BTreeMap<WorkArtifactId, (WorkArtifact, u64)>,
    atoms: &'a BTreeMap<AtomId, (Atom, u64)>,
    atom_revisions: &'a BTreeMap<RevisionId, (Atom, u64)>,
    proposals: &'a BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    procedure: &'a procedure::ProcedureState,
    scenario_core: &'a scenario_core::ScenarioCoreState,
    synthesis: &'a synthesis::SynthesisState,
    deletions: &'a ObjectDeletionState,
}

struct RepositoryScopePreviewInputs<'a> {
    work_bindings: &'a BTreeMap<WorkBindingRevisionId, (WorkBindingRevision, u64)>,
    source_observations: &'a SourceObservationFacts,
    inventory: &'a inventory::InventoryState,
    session_imports: &'a BTreeMap<String, crate::session_import::SessionImportCurrent>,
    jobs: Vec<&'a DurableJob>,
    host_occurrences: &'a BTreeMap<HostOccurrenceId, (HostOccurrence, u64)>,
    operations: &'a BTreeMap<OperationId, (Operation, u64)>,
    scope_effects: &'a BTreeMap<ScopeEffectId, (ScopeEffect, u64)>,
    execution_lanes: &'a BTreeMap<ExecutionLaneId, (ExecutionLane, u64)>,
    repositories: &'a BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
    worktrees: &'a BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
    worktree_snapshots: &'a BTreeMap<WorktreeSnapshotId, (WorktreeSnapshot, u64)>,
    source_receipts: &'a SourceReceiptFacts,
    evidence_surfaces: &'a EvidenceSurfaceFacts,
    capture_receipt_revisions:
        &'a BTreeMap<evertrace_domain::ids::CaptureReceiptId, (CaptureReceipt, u64)>,
    atom_revisions: &'a BTreeMap<RevisionId, (Atom, u64)>,
    proposal_revisions: &'a BTreeMap<RevisionId, (RevisionProposal, u64)>,
    tasks: &'a BTreeMap<TaskId, (Task, u64)>,
    workstreams: &'a BTreeMap<WorkstreamId, (Workstream, u64)>,
    attempts: &'a BTreeMap<AttemptId, (Attempt, u64)>,
    competing_groups: &'a BTreeMap<CompetingAttemptGroupId, (CompetingAttemptGroup, u64)>,
    operation_bursts: &'a BTreeMap<OperationBurstId, (OperationBurst, u64)>,
    episodes: &'a BTreeMap<WorkEpisodeId, (WorkEpisode, u64)>,
    episode_revisions: &'a BTreeMap<RevisionId, (WorkEpisode, u64)>,
    checkpoints: &'a BTreeMap<String, (WorkCheckpoint, u64)>,
    corrections: &'a BTreeMap<RevisionId, (SegmentationCorrection, u64)>,
    recovery_request_revisions: &'a BTreeMap<RevisionId, (RecoveryCaptureRequest, u64)>,
    recovery_bundles: &'a BTreeMap<RecoveryBundleId, (RecoveryBundle, u64)>,
    recovery_application_revisions: &'a BTreeMap<RevisionId, (RecoveryApplication, u64)>,
    experiment_run_revisions: &'a BTreeMap<RevisionId, (ExperimentRun, u64)>,
    result_evidence_revisions: &'a BTreeMap<RevisionId, (ResultEvidence, u64)>,
    artifact_revisions: &'a BTreeMap<RevisionId, (WorkArtifact, u64)>,
    recall_ledger: &'a recall_ledger::RecallLedgerState,
    synthesis: &'a synthesis::SynthesisState,
    procedure: &'a procedure::ProcedureState,
    scenario_core: &'a scenario_core::ScenarioCoreState,
    scope_purges: &'a crate::purge::ScopePurgeState,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RepositoryClosureKeys {
    repository_id: Option<RepositoryId>,
    session_ids: BTreeSet<String>,
    target_repository_job_ids: BTreeSet<evertrace_domain::ids::JobId>,
    worktree_ids: BTreeSet<WorktreeId>,
    snapshot_ids: BTreeSet<WorktreeSnapshotId>,
    source_observation_ids: BTreeSet<SourceObservationId>,
    source_receipt_ids: BTreeSet<SourceReceiptId>,
    source_revisions: BTreeSet<(SourceInstanceId, SourceRevision)>,
    bound_process_controllers: BTreeSet<String>,
    host_occurrence_ids: BTreeSet<HostOccurrenceId>,
    operation_ids: BTreeSet<OperationId>,
    scope_effect_ids: BTreeSet<ScopeEffectId>,
    execution_lane_ids: BTreeSet<ExecutionLaneId>,
    task_ids: BTreeSet<TaskId>,
    workstream_ids: BTreeSet<WorkstreamId>,
    attempt_ids: BTreeSet<AttemptId>,
    competing_group_ids: BTreeSet<CompetingAttemptGroupId>,
    episode_ids: BTreeSet<WorkEpisodeId>,
    episode_revision_ids: BTreeSet<RevisionId>,
    run_ids: BTreeSet<ExperimentRunId>,
    result_ids: BTreeSet<ResultEvidenceId>,
    artifact_ids: BTreeSet<WorkArtifactId>,
    recovery_request_ids: BTreeSet<RecoveryCaptureRequestId>,
    recovery_bundle_ids: BTreeSet<RecoveryBundleId>,
    recovery_application_ids: BTreeSet<RecoveryApplicationId>,
    revision_ids: BTreeSet<RevisionId>,
    atom_ids: BTreeSet<AtomId>,
    procedure_ids: BTreeSet<ProcedureId>,
    membership_ids: BTreeSet<evertrace_domain::ids::CoreMembershipId>,
    proposal_ids: BTreeSet<RevisionProposalId>,
    proposal_revision_ids: BTreeSet<RevisionId>,
}

pub struct ObjectDeletionCandidateAdmissionView {
    deletions: Vec<ObjectDeletionLedgerEvent>,
    source_observation_receipts: BTreeMap<SourceObservationId, SourceReceiptId>,
    source_receipts: BTreeMap<SourceReceiptId, Arc<SourceReceipt>>,
    source_suppression_refs: BTreeMap<SourceObservationId, BTreeSet<String>>,
}

fn validate_source_admission_refs(refs: &[String]) -> Result<(), StoreError> {
    if refs.is_empty()
        || refs.len() > 64
        || !refs.windows(2).all(|pair| pair[0] < pair[1])
        || refs
            .iter()
            .any(|reference| reference.parse::<SourceObservationId>().is_err())
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

impl ObjectDeletionCandidateAdmissionView {
    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        Self::from_rows(&snapshot.rows)
    }

    /// Apply the existing deletion reduction to an explicitly selected
    /// request-local row set.  This retains the same payload and suppression
    /// checks as the projection wrapper without presenting the selection as a
    /// complete `ProjectionSnapshot`.
    pub fn from_rows(rows: &[ObjectRow]) -> Result<Self, StoreError> {
        Self::from_selected_rows(rows, None)
    }

    /// The same deletion reduction, restricted before body decoding to the
    /// frozen source input's observation/receipt/surface join.
    pub fn for_source_refs(
        snapshot: &ProjectionSnapshot,
        refs: &[String],
    ) -> Result<Self, StoreError> {
        Self::for_source_refs_rows(&snapshot.rows, refs)
    }

    pub fn for_source_refs_rows(rows: &[ObjectRow], refs: &[String]) -> Result<Self, StoreError> {
        validate_source_admission_refs(refs)?;
        Self::from_selected_rows(rows, Some(refs))
    }

    /// The same bounded source join over typed current facts. Only selected
    /// observations, their receipts, and their surfaces are retained.
    pub fn for_source_refs_current(
        current: &CurrentFacts,
        refs: &[String],
    ) -> Result<Self, StoreError> {
        validate_source_admission_refs(refs)?;
        let deletions =
            crate::purge::ObjectDeletionCurrentView::from_rows(0, current.other_rows().iter())?
                .events
                .into_values()
                .collect::<Vec<_>>();
        if deletions.is_empty() {
            return Ok(Self::empty(deletions));
        }

        let mut source_observation_receipts = BTreeMap::new();
        let mut selected_receipts = BTreeSet::new();
        for reference in refs {
            let observation_id = reference
                .parse::<SourceObservationId>()
                .map_err(|_| StoreError::InvalidInput)?;
            let Some((observation, _)) = current.source_observation(observation_id) else {
                continue;
            };
            if source_observation_receipts
                .insert(observation_id, observation.source_receipt_ref)
                .is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
            selected_receipts.insert(observation.source_receipt_ref);
        }
        let mut source_receipts = BTreeMap::new();
        for receipt_id in selected_receipts {
            if let Some((receipt, _)) = current.source_receipt(receipt_id)
                && source_receipts
                    .insert(receipt_id, Arc::clone(receipt))
                    .is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        let mut surfaces = BTreeMap::new();
        for reference in refs {
            let observation_id = reference
                .parse::<SourceObservationId>()
                .map_err(|_| StoreError::InvalidInput)?;
            if let Some((surface, _)) = current.evidence_surface(observation_id)
                && surfaces
                    .insert(observation_id, Arc::clone(surface))
                    .is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Self::from_source_inputs(
            deletions,
            source_observation_receipts,
            source_receipts,
            surfaces,
        )
    }

    /// Build the same suppression closure for a bounded candidate cohort that
    /// may also contain non-source references.
    pub fn for_candidate_refs_current(
        current: &CurrentFacts,
        refs: &[String],
    ) -> Result<Self, StoreError> {
        if refs.is_empty() || refs.len() > 256 || !refs.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(StoreError::InvalidInput);
        }
        let deletions =
            crate::purge::ObjectDeletionCurrentView::from_rows(0, current.other_rows().iter())?
                .events
                .into_values()
                .collect::<Vec<_>>();
        if deletions.is_empty() {
            return Ok(Self::empty(deletions));
        }

        let mut source_observation_receipts = BTreeMap::new();
        let mut selected_receipts = BTreeSet::new();
        for reference in refs {
            if let Ok(observation_id) = reference.parse::<SourceObservationId>()
                && let Some((observation, _)) = current.source_observation(observation_id)
            {
                source_observation_receipts.insert(observation_id, observation.source_receipt_ref);
                selected_receipts.insert(observation.source_receipt_ref);
            }
            if let Ok(receipt_id) = reference.parse::<SourceReceiptId>()
                && let Some((receipt, _)) = current.source_receipt(receipt_id)
            {
                source_observation_receipts.insert(receipt.source_observation_id, receipt_id);
                selected_receipts.insert(receipt_id);
            }
        }
        let source_receipts = selected_receipts
            .into_iter()
            .filter_map(|id| {
                current
                    .source_receipt(id)
                    .map(|(receipt, _)| (id, Arc::clone(receipt)))
            })
            .collect::<BTreeMap<_, _>>();
        let surfaces = source_observation_receipts
            .keys()
            .filter_map(|id| {
                current
                    .evidence_surface(*id)
                    .map(|(surface, _)| (*id, Arc::clone(surface)))
            })
            .collect::<BTreeMap<_, _>>();
        Self::from_source_inputs(
            deletions,
            source_observation_receipts,
            source_receipts,
            surfaces,
        )
    }

    fn from_selected_rows(
        rows: &[ObjectRow],
        selected: Option<&[String]>,
    ) -> Result<Self, StoreError> {
        let ledger = crate::purge::ObjectDeletionCurrentView::from_rows(0, rows.iter())?;
        let deletions = ledger.events.into_values().collect::<Vec<_>>();
        if deletions.is_empty() {
            return Ok(Self::empty(deletions));
        }
        let mut source_observation_receipts = BTreeMap::new();
        let mut source_receipts = BTreeMap::new();
        let mut selected_receipts = BTreeSet::new();
        for kind in ["source_observation", "source_receipt"] {
            for row in rows.iter().filter(|row| {
                row.object_kind.as_deref() == Some(kind)
                    && selected.is_none_or(|refs| {
                        row.object_id.as_ref().is_some_and(|id| {
                            if kind == "source_observation" {
                                refs.binary_search(id).is_ok()
                            } else {
                                selected_receipts.contains(id)
                            }
                        })
                    })
            }) {
                let payload: JournalPayload = serde_json::from_str(
                    row.payload_json
                        .as_deref()
                        .ok_or(StoreError::StoreCorrupt)?,
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
                match payload {
                    JournalPayload::SourceObservationRecorded(value) => {
                        value.validate().map_err(|_| StoreError::StoreCorrupt)?;
                        if source_observation_receipts
                            .insert(value.source_observation_id, value.source_receipt_ref)
                            .is_some()
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                    }
                    JournalPayload::SourceReceiptRecorded(value) => {
                        value.validate().map_err(|_| StoreError::StoreCorrupt)?;
                        if source_receipts
                            .insert(value.source_receipt_id, Arc::new(*value))
                            .is_some()
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                    }
                    _ => return Err(StoreError::StoreCorrupt),
                }
            }
            if selected.is_some() && kind == "source_observation" {
                selected_receipts.extend(
                    source_observation_receipts
                        .values()
                        .map(ToString::to_string),
                );
            }
        }
        let mut surfaces = BTreeMap::new();
        let mut seen_surfaces = BTreeSet::new();
        for row in rows.iter().filter(|row| {
            row.object_kind.as_deref() == Some("evidence_surface")
                && selected.is_none_or(|refs| {
                    row.current_revision_id
                        .as_ref()
                        .is_some_and(|id| refs.binary_search(id).is_ok())
                })
        }) {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            let JournalPayload::EvidenceSurfaceRecorded(surface) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            surface.validate().map_err(|_| StoreError::StoreCorrupt)?;
            let observation_id = surface.source_observation_revision_ref;
            if !seen_surfaces.insert(observation_id) {
                return Err(StoreError::StoreCorrupt);
            }
            surfaces.insert(observation_id, Arc::new(*surface));
        }
        Self::from_source_inputs(
            deletions,
            source_observation_receipts,
            source_receipts,
            surfaces,
        )
    }

    fn empty(deletions: Vec<ObjectDeletionLedgerEvent>) -> Self {
        Self {
            deletions,
            source_observation_receipts: BTreeMap::new(),
            source_receipts: BTreeMap::new(),
            source_suppression_refs: BTreeMap::new(),
        }
    }

    fn from_source_inputs(
        deletions: Vec<ObjectDeletionLedgerEvent>,
        source_observation_receipts: BTreeMap<SourceObservationId, SourceReceiptId>,
        source_receipts: BTreeMap<SourceReceiptId, Arc<SourceReceipt>>,
        surfaces: BTreeMap<SourceObservationId, Arc<EvidenceSurface>>,
    ) -> Result<Self, StoreError> {
        let mut source_suppression_refs = BTreeMap::new();
        for (observation_id, surface) in surfaces {
            let Some(receipt) = source_observation_receipts
                .get(&observation_id)
                .and_then(|receipt_id| source_receipts.get(receipt_id))
                .filter(|receipt| receipt.source_observation_id == observation_id)
            else {
                continue;
            };
            let references = [
                crate::DefaultRetrievalSuppressionGeneration::ObservationSpanV1,
                crate::DefaultRetrievalSuppressionGeneration::ContentSpanV2,
            ]
            .into_iter()
            .map(|generation| {
                crate::default_retrieval_suppression_ref_hash(&surface, receipt, generation)
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
            source_suppression_refs.insert(observation_id, references);
        }
        Ok(Self {
            deletions,
            source_observation_receipts,
            source_receipts,
            source_suppression_refs,
        })
    }

    pub fn classify_proposal(
        &self,
        proposal: &RevisionProposal,
        atom_base: Option<&Atom>,
    ) -> Result<ObjectDeletionCandidateAdmission, StoreError> {
        if semantic::proposal_introduces_forgotten_predecessor(proposal, atom_base, |id| {
            semantic::is_forgotten_atom(self.deletions.iter(), id)
        }) {
            return Ok(ObjectDeletionCandidateAdmission::FixedSuppression);
        }
        let Some(candidate) = deletion_candidate_from_proposal(proposal)? else {
            return Ok(ObjectDeletionCandidateAdmission::Clear);
        };
        classify_deletion_candidate(
            self.deletions.iter(),
            &candidate,
            CandidateSourceLookup::Compact {
                observation_receipts: &self.source_observation_receipts,
                receipts: &self.source_receipts,
                suppression_refs: &self.source_suppression_refs,
            },
        )
    }

    /// Source-summary inputs use the same retained-source suppression hashes as
    /// ordinary retrieval and proposal admission, without creating an asset.
    pub fn source_refs_suppressed(&self, refs: &[String]) -> Result<bool, StoreError> {
        if self.deletions.is_empty() {
            return Ok(false);
        }
        for reference in refs {
            let id = reference
                .parse::<SourceObservationId>()
                .map_err(|_| StoreError::InvalidInput)?;
            if source_suppressed(self.deletions.iter(), self.source_suppression_refs.get(&id)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[derive(Clone, Copy)]
enum CandidateSourceLookup<'a> {
    Current {
        observations: &'a SourceObservationFacts,
        receipts: &'a SourceReceiptFacts,
        surfaces: &'a EvidenceSurfaceFacts,
    },
    Compact {
        observation_receipts: &'a BTreeMap<SourceObservationId, SourceReceiptId>,
        receipts: &'a BTreeMap<SourceReceiptId, Arc<SourceReceipt>>,
        suppression_refs: &'a BTreeMap<SourceObservationId, BTreeSet<String>>,
    },
}

fn source_suppressed<'a>(
    mut deletions: impl Iterator<Item = &'a ObjectDeletionLedgerEvent>,
    hashes: Option<&BTreeSet<String>>,
) -> bool {
    hashes.is_some_and(|hashes| {
        deletions.any(|event| {
            event
                .default_retrieval_suppression_ref_hashes
                .iter()
                .any(|hash| hashes.contains(hash))
        })
    })
}

impl CandidateSourceLookup<'_> {
    fn observation_for_ref(self, reference: &str) -> Option<SourceObservationId> {
        let direct_observation =
            reference
                .parse::<SourceObservationId>()
                .ok()
                .filter(|id| match self {
                    Self::Current { observations, .. } => observations.contains_key(id),
                    Self::Compact {
                        observation_receipts,
                        ..
                    } => observation_receipts.contains_key(id),
                });
        let receipt_observation =
            reference
                .parse::<SourceReceiptId>()
                .ok()
                .and_then(|id| match self {
                    Self::Current { receipts, .. } => receipts
                        .get(&id)
                        .map(|(receipt, _)| receipt.source_observation_id),
                    Self::Compact { receipts, .. } => receipts
                        .get(&id)
                        .map(|receipt| receipt.source_observation_id),
                });
        match (direct_observation, receipt_observation) {
            (Some(id), None) | (None, Some(id)) => Some(id),
            (Some(left), Some(right)) if left == right => Some(left),
            (None, None) | (Some(_), Some(_)) => None,
        }
    }

    fn suppression_refs(
        self,
        observation_id: SourceObservationId,
    ) -> Result<Option<BTreeSet<String>>, StoreError> {
        match self {
            Self::Current {
                observations,
                receipts,
                surfaces,
            } => {
                let Some(observation) = observations.get(&observation_id).map(|(value, _)| value)
                else {
                    return Ok(None);
                };
                let Some(receipt) = receipts
                    .get(&observation.source_receipt_ref)
                    .map(|(value, _)| value)
                    .filter(|receipt| receipt.source_observation_id == observation_id)
                else {
                    return Ok(None);
                };
                let Some(surface) = surfaces.get(&observation_id).map(|(value, _)| value) else {
                    return Ok(None);
                };
                let references = [
                    crate::DefaultRetrievalSuppressionGeneration::ObservationSpanV1,
                    crate::DefaultRetrievalSuppressionGeneration::ContentSpanV2,
                ]
                .into_iter()
                .map(|generation| {
                    crate::default_retrieval_suppression_ref_hash(surface, receipt, generation)
                })
                .collect::<Result<_, _>>()?;
                Ok(Some(references))
            }
            Self::Compact {
                observation_receipts,
                receipts,
                suppression_refs,
            } => {
                let Some(_) = observation_receipts
                    .get(&observation_id)
                    .and_then(|receipt_id| receipts.get(receipt_id))
                    .filter(|receipt| receipt.source_observation_id == observation_id)
                else {
                    return Ok(None);
                };
                Ok(suppression_refs.get(&observation_id).cloned())
            }
        }
    }
}

struct ObjectDeletionCandidate {
    family: &'static str,
    canonical_payload: String,
    semantic_kind: String,
    scope_identity: String,
    source_derivation_refs: Vec<String>,
}

fn deletion_candidate_from_proposal(
    proposal: &RevisionProposal,
) -> Result<Option<ObjectDeletionCandidate>, StoreError> {
    if proposal.operation != ProposalOperation::Create
        || proposal.target_id.is_some()
        || proposal.base_revision_id.is_some()
    {
        return Ok(None);
    }
    let candidate = match &proposal.payload {
        ProposalPayload::Atom(payload) => {
            let AtomProposalPayload::Create { draft } = payload.as_ref() else {
                return Ok(None);
            };
            ObjectDeletionCandidate {
                family: "atom",
                canonical_payload: hex(&draft
                    .semantic_digest()
                    .map_err(|_| StoreError::StoreCorrupt)?),
                semantic_kind: serde_json::to_string(&draft.kind)
                    .map_err(|_| StoreError::Serialization)?,
                scope_identity: serde_json::to_string(&draft.scope)
                    .map_err(|_| StoreError::Serialization)?,
                source_derivation_refs: proposal.source_cohort_refs.clone(),
            }
        }
        ProposalPayload::Procedure(payload) => {
            let ProcedureProposalPayload::Create { draft } = payload.as_ref() else {
                return Ok(None);
            };
            ObjectDeletionCandidate {
                family: "procedure",
                canonical_payload: serde_json::to_string(draft)
                    .map_err(|_| StoreError::Serialization)?,
                semantic_kind: serde_json::to_string(&draft.kind)
                    .map_err(|_| StoreError::Serialization)?,
                scope_identity: serde_json::to_string(&draft.scope)
                    .map_err(|_| StoreError::Serialization)?,
                source_derivation_refs: proposal.source_cohort_refs.clone(),
            }
        }
        ProposalPayload::CoreMembership(payload) => {
            let CoreMembershipProposalPayload::Create { scope_identity, .. } = payload.as_ref()
            else {
                return Ok(None);
            };
            ObjectDeletionCandidate {
                family: "core_membership",
                canonical_payload: serde_json::to_string(payload.as_ref())
                    .map_err(|_| StoreError::Serialization)?,
                semantic_kind: "core_membership".into(),
                scope_identity: serde_json::to_string(scope_identity)
                    .map_err(|_| StoreError::Serialization)?,
                source_derivation_refs: proposal.source_cohort_refs.clone(),
            }
        }
        ProposalPayload::ReservedTarget { .. } => return Ok(None),
    };
    Ok(Some(candidate))
}

fn accepted_root_create_matches_procedure(
    proposal: &RevisionProposal,
    procedure: &ProcedureRevision,
) -> bool {
    proposal.status == ProposalStatus::Accepted
        && proposal.operation == ProposalOperation::Create
        && proposal.target_id.is_none()
        && proposal.base_revision_id.is_none()
        && matches!(
            proposal.payload,
            ProposalPayload::Procedure(ref payload)
                if matches!(payload.as_ref(), ProcedureProposalPayload::Create { .. })
        )
        && proposal.acceptance.as_ref().is_some_and(|acceptance| {
            matches!(
                acceptance.accepted_target,
                AcceptedProposalTarget::Procedure {
                    procedure_id,
                    procedure_revision_id,
                    ..
                } if procedure_id == procedure.procedure_id
                    && procedure_revision_id == procedure.revision_id
            )
        })
}

fn accepted_root_create_matches_membership(
    proposal: &RevisionProposal,
    membership: &CoreMembership,
) -> bool {
    proposal.status == ProposalStatus::Accepted
        && proposal.operation == ProposalOperation::Create
        && proposal.target_id.is_none()
        && proposal.base_revision_id.is_none()
        && matches!(
            proposal.payload,
            ProposalPayload::CoreMembership(ref payload)
                if matches!(payload.as_ref(), CoreMembershipProposalPayload::Create { .. })
        )
        && proposal.acceptance.as_ref().is_some_and(|acceptance| {
            matches!(
                acceptance.accepted_target,
                AcceptedProposalTarget::CoreMembership {
                    core_membership_id,
                    membership_revision_id,
                } if core_membership_id == membership.core_membership_id
                    && membership_revision_id == membership.membership_revision_id
            )
        })
}

fn classify_deletion_candidate<'a>(
    deletions: impl IntoIterator<Item = &'a ObjectDeletionLedgerEvent>,
    candidate: &ObjectDeletionCandidate,
    source: CandidateSourceLookup<'_>,
) -> Result<ObjectDeletionCandidateAdmission, StoreError> {
    let stable_refs = candidate_suppression_refs(&candidate.source_derivation_refs, source)?;
    let mut family_deletions = deletions
        .into_iter()
        .filter(|deletion| deletion.target.kind_name() == candidate.family);
    let Some(first_deletion) = family_deletions.next() else {
        return Ok(ObjectDeletionCandidateAdmission::Clear);
    };
    let guards = ObjectDeletionGuards::derive(
        first_deletion.target,
        &candidate.semantic_kind,
        std::slice::from_ref(&candidate.canonical_payload),
        &candidate.scope_identity,
        &candidate.source_derivation_refs,
    )
    .ok_or(StoreError::StoreCorrupt)?;
    let mut conflicts = Vec::new();
    for deletion in std::iter::once(first_deletion).chain(family_deletions) {
        let same_kind_scope = guards.semantic_kind_hash == deletion.semantic_kind_hash
            && guards.scope_identity_hash == deletion.scope_identity_hash;
        if !same_kind_scope {
            continue;
        }
        let exact_payload_scope = guards.canonical_payload_hash == deletion.canonical_payload_hash;
        let same_source_guard =
            guards.source_derivation_guard_hash == deletion.source_derivation_guard_hash;
        let stable_suppressed = stable_refs.as_ref().is_some_and(|stable_refs| {
            !stable_refs.is_empty()
                && stable_refs.iter().all(|references| {
                    references.iter().any(|reference| {
                        deletion
                            .default_retrieval_suppression_ref_hashes
                            .binary_search(reference)
                            .is_ok()
                    })
                })
        });
        if exact_payload_scope || same_source_guard || stable_suppressed {
            return Ok(ObjectDeletionCandidateAdmission::FixedSuppression);
        }
        conflicts.push(deletion.clone());
    }
    if conflicts.is_empty() {
        Ok(ObjectDeletionCandidateAdmission::Clear)
    } else {
        conflicts.sort_by_key(|event| {
            (
                event.recorded_at_us,
                event.deletion_generation,
                event.target,
            )
        });
        Ok(ObjectDeletionCandidateAdmission::HistoricalConflict {
            deletions: conflicts,
        })
    }
}

fn candidate_suppression_refs(
    source_refs: &[String],
    source: CandidateSourceLookup<'_>,
) -> Result<Option<Vec<BTreeSet<String>>>, StoreError> {
    if source_refs.is_empty() {
        return Ok(None);
    }
    let mut observations = Vec::with_capacity(source_refs.len());
    for reference in source_refs {
        let Some(observation_id) = source.observation_for_ref(reference) else {
            return Ok(None);
        };
        observations.push(observation_id);
    }
    let mut hashes = Vec::new();
    for observation_id in observations {
        let Some(observation_hashes) = source.suppression_refs(observation_id)? else {
            return Ok(None);
        };
        hashes.push(observation_hashes);
    }
    Ok(Some(hashes))
}

impl ReducerState {
    fn object_deletion_inputs(&self) -> ObjectDeletionPreviewInputs<'_> {
        ObjectDeletionPreviewInputs {
            source_observations: &self.source_observations,
            source_receipts: &self.source_receipts,
            evidence_surfaces: &self.evidence_surfaces,
            host_occurrences: &self.host_occurrences,
            operations: &self.operations,
            scope_effects: &self.scope_effects,
            repositories: &self.repositories,
            worktrees: &self.worktrees,
            worktree_snapshots: &self.worktree_snapshots,
            worktree_transitions: &self.worktree_transitions,
            integration_events: &self.integration_events,
            tasks: &self.tasks,
            workstreams: &self.workstreams,
            work_bindings: &self.work_bindings,
            attempts: &self.attempts,
            competing_groups: &self.competing_groups,
            operation_bursts: &self.operation_bursts,
            episodes: &self.episodes,
            checkpoints: &self.checkpoints,
            corrections: &self.corrections,
            recovery_applications: &self.recovery_applications,
            experiment_runs: &self.experiment_runs,
            work_artifacts: &self.work_artifacts,
            atoms: &self.atoms,
            atom_revisions: &self.atom_revisions,
            proposals: &self.proposals,
            procedure: &self.procedure,
            scenario_core: &self.scenario_core,
            synthesis: &self.synthesis,
            deletions: &self.deletions,
        }
    }

    fn repository_scope_preview_inputs(&self) -> RepositoryScopePreviewInputs<'_> {
        RepositoryScopePreviewInputs {
            inventory: &self.inventory,
            session_imports: &self.session_imports,
            jobs: self.jobs.values().map(|(job, _)| job).collect(),
            work_bindings: &self.work_bindings,
            source_observations: &self.source_observations,
            host_occurrences: &self.host_occurrences,
            operations: &self.operations,
            scope_effects: &self.scope_effects,
            execution_lanes: &self.execution_lanes,
            repositories: &self.repositories,
            worktrees: &self.worktrees,
            worktree_snapshots: &self.worktree_snapshots,
            source_receipts: &self.source_receipts,
            evidence_surfaces: &self.evidence_surfaces,
            capture_receipt_revisions: &self.capture_receipt_revisions,
            atom_revisions: &self.atom_revisions,
            proposal_revisions: &self.proposal_revisions,
            tasks: &self.tasks,
            workstreams: &self.workstreams,
            attempts: &self.attempts,
            competing_groups: &self.competing_groups,
            operation_bursts: &self.operation_bursts,
            episodes: &self.episodes,
            episode_revisions: &self.episode_revisions,
            checkpoints: &self.checkpoints,
            corrections: &self.corrections,
            recovery_request_revisions: &self.recovery_request_revisions,
            recovery_bundles: &self.recovery_bundles,
            recovery_application_revisions: &self.recovery_application_revisions,
            experiment_run_revisions: &self.experiment_run_revisions,
            result_evidence_revisions: &self.result_evidence_revisions,
            artifact_revisions: &self.artifact_revisions,
            recall_ledger: &self.recall_ledger,
            synthesis: &self.synthesis,
            procedure: &self.procedure,
            scenario_core: &self.scenario_core,
            scope_purges: &self.scope_purges,
        }
    }
}

fn normal_search_row_matches(row: &ObjectRow, references: &BTreeSet<String>) -> bool {
    references.contains(row.row_id.as_str())
        || row
            .object_id
            .as_deref()
            .is_some_and(|value| references.contains(value))
        || row
            .current_revision_id
            .as_deref()
            .is_some_and(|value| references.contains(value))
}

impl crate::session_import::SourceObservationS11Facts {
    pub fn select(
        view: &crate::repository::RepositoryCurrentView,
        selector: &crate::session_import::SourceObservationS11Selector,
    ) -> Self {
        let identity_repositories = view
            .repositories
            .values()
            .filter(|repository| {
                repository.common_dir_filesystem == Some(selector.repository.identity)
            })
            .map(|repository| repository.repository_id)
            .collect::<BTreeSet<_>>();
        let mut repository_ids = identity_repositories.clone();
        if identity_repositories.is_empty() {
            repository_ids.extend(
                view.repositories
                    .values()
                    .filter(|repository| repository.current_path == selector.repository.root_path)
                    .map(|repository| repository.repository_id),
            );
        }
        repository_ids.extend(selector.repository.retained_repository_ids.iter().copied());
        repository_ids.extend(view.repositories.values().filter_map(|repository| {
            source_observation_repository_path_candidate(repository, &selector.repository)
                .then_some(repository.repository_id)
        }));
        repository_ids.extend(view.worktrees.values().filter_map(|worktree| {
            source_observation_worktree_path_candidate(worktree, &selector.repository)
                .then_some(worktree.repository_instance_id)
        }));

        let terminal_worktrees = view
            .worktrees
            .values()
            .filter(|worktree| {
                worktree.lifecycle.is_terminal()
                    && worktree
                        .path_history
                        .last()
                        .is_some_and(|path| selector.worktree_entry_paths.contains(&path.path))
            })
            .map(|worktree| worktree.worktree_instance_id)
            .collect::<BTreeSet<_>>();
        let mut worktree_ids = terminal_worktrees;
        worktree_ids.extend(view.worktrees.values().filter_map(|worktree| {
            repository_ids
                .contains(&worktree.repository_instance_id)
                .then_some(worktree.worktree_instance_id)
        }));
        repository_ids.extend(worktree_ids.iter().filter_map(|id| {
            view.worktrees
                .get(id)
                .map(|worktree| worktree.repository_instance_id)
        }));

        let mut snapshot_ids = view
            .snapshots
            .values()
            .filter(|snapshot| {
                worktree_ids.contains(&snapshot.worktree_instance_id)
                    && (view
                        .worktrees
                        .get(&snapshot.worktree_instance_id)
                        .is_some_and(|worktree| {
                            repository_ids.contains(&worktree.repository_instance_id)
                        })
                        || snapshot
                            .evidence_refs
                            .iter()
                            .any(|reference| reference == &selector.source_reference))
            })
            .map(|snapshot| snapshot.worktree_snapshot_id)
            .collect::<BTreeSet<_>>();
        for id in &worktree_ids {
            if let Some(snapshot_id) = view
                .worktrees
                .get(id)
                .filter(|worktree| worktree.lifecycle.is_terminal())
                .and_then(|worktree| worktree.current_snapshot_id)
            {
                snapshot_ids.insert(snapshot_id);
            }
        }
        Self {
            repositories: repository_ids
                .into_iter()
                .filter_map(|id| view.repositories.get(&id).cloned().map(|value| (id, value)))
                .collect(),
            worktrees: worktree_ids
                .into_iter()
                .filter_map(|id| view.worktrees.get(&id).cloned().map(|value| (id, value)))
                .collect(),
            snapshots: snapshot_ids
                .into_iter()
                .filter_map(|id| view.snapshots.get(&id).cloned().map(|value| (id, value)))
                .collect(),
        }
    }
}

fn source_observation_path_candidate(
    selector: &crate::session_import::SourceObservationRepositorySelector,
    path: &str,
) -> bool {
    path == selector.root_path
        || selector.workspace_hints.iter().any(|workspace| {
            crate::session_import::SessionMetadata::workspace_hint_matches_path(
                Some(workspace),
                path,
            )
        })
}

fn source_observation_repository_path_candidate(
    repository: &RepositoryInstance,
    selector: &crate::session_import::SourceObservationRepositorySelector,
) -> bool {
    source_observation_path_candidate(selector, &repository.current_path)
        || repository
            .path_history
            .iter()
            .any(|path| source_observation_path_candidate(selector, &path.path))
}

fn source_observation_worktree_path_candidate(
    worktree: &WorktreeInstance,
    selector: &crate::session_import::SourceObservationRepositorySelector,
) -> bool {
    worktree
        .current_path
        .as_deref()
        .is_some_and(|path| source_observation_path_candidate(selector, path))
        || worktree
            .path_history
            .iter()
            .any(|path| source_observation_path_candidate(selector, &path.path))
}

fn source_observation_raw_repository_ids(
    repositories: &BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
    worktrees: &BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
    selector: &crate::session_import::SourceObservationRepositorySelector,
) -> Result<BTreeSet<RepositoryId>, StoreError> {
    let mut ids = selector.retained_repository_ids.clone();
    ids.extend(repositories.iter().filter_map(|(id, (repository, _))| {
        (repository.common_dir_filesystem == Some(selector.identity)
            || source_observation_repository_path_candidate(repository, selector))
        .then_some(*id)
    }));
    ids.extend(worktrees.values().filter_map(|(worktree, _)| {
        source_observation_worktree_path_candidate(worktree, selector)
            .then_some(worktree.repository_instance_id)
    }));
    if ids.len() > 64 {
        return Err(StoreError::InvalidInput);
    }
    Ok(ids)
}

fn source_observation_s11_candidate_ids(
    repositories: &BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
    worktrees: &BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
    snapshots: &BTreeMap<WorktreeSnapshotId, (WorktreeSnapshot, u64)>,
    selector: &crate::session_import::SourceObservationS11Selector,
) -> (
    BTreeSet<RepositoryId>,
    BTreeSet<WorktreeId>,
    BTreeSet<WorktreeSnapshotId>,
) {
    let mut repository_ids = repositories
        .iter()
        .filter_map(|(id, (repository, _))| {
            (repository.common_dir_filesystem == Some(selector.repository.identity)
                || repository.current_path == selector.repository.root_path
                || source_observation_repository_path_candidate(repository, &selector.repository))
            .then_some(*id)
        })
        .collect::<BTreeSet<_>>();
    repository_ids.extend(selector.repository.retained_repository_ids.iter().copied());
    repository_ids.extend(worktrees.values().filter_map(|(worktree, _)| {
        source_observation_worktree_path_candidate(worktree, &selector.repository)
            .then_some(worktree.repository_instance_id)
    }));

    let mut worktree_ids = worktrees
        .iter()
        .filter_map(|(id, (worktree, _))| {
            (repository_ids.contains(&worktree.repository_instance_id)
                || worktree.lifecycle.is_terminal()
                    && worktree
                        .path_history
                        .last()
                        .is_some_and(|path| selector.worktree_entry_paths.contains(&path.path)))
            .then_some(*id)
        })
        .collect::<BTreeSet<_>>();
    repository_ids.extend(worktree_ids.iter().filter_map(|id| {
        worktrees
            .get(id)
            .map(|(worktree, _)| worktree.repository_instance_id)
    }));

    let mut snapshot_ids =
        snapshots
            .iter()
            .filter_map(|(id, (snapshot, _))| {
                (worktree_ids.contains(&snapshot.worktree_instance_id)
                    && (worktrees.get(&snapshot.worktree_instance_id).is_some_and(
                        |(worktree, _)| repository_ids.contains(&worktree.repository_instance_id),
                    ) || snapshot
                        .evidence_refs
                        .iter()
                        .any(|reference| reference == &selector.source_reference)))
                .then_some(*id)
            })
            .collect::<BTreeSet<_>>();
    for id in &worktree_ids {
        if let Some(snapshot_id) = worktrees
            .get(id)
            .filter(|(worktree, _)| worktree.lifecycle.is_terminal())
            .and_then(|(worktree, _)| worktree.current_snapshot_id)
        {
            snapshot_ids.insert(snapshot_id);
        }
    }
    worktree_ids.retain(|id| worktrees.contains_key(id));
    (repository_ids, worktree_ids, snapshot_ids)
}

impl JournalAdmissionState {
    pub(crate) fn read_jobs(
        &self,
        query: &evertrace_domain::query::JobsReadQuery,
        state: evertrace_domain::query::ObjectReadState,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ObjectReadJobs>,
        StoreError,
    > {
        use evertrace_domain::query::{METADATA_REPLY_BYTES, MetadataReadOutcome, ObjectReadJobs};
        use std::sync::atomic::Ordering;
        if !query.validate() {
            return Err(StoreError::InvalidInput);
        }
        if query
            .expected_frontier
            .is_some_and(|frontier| frontier != state.frontier)
            || query
                .expected_data_identity
                .as_ref()
                .is_some_and(|identity| *identity != state.data_identity)
        {
            return Ok(MetadataReadOutcome::Conflict(state.frontier));
        }
        let mut page = ObjectReadJobs {
            state,
            record_count: query.job_id.map_or(self.jobs.len() as u64, |id| {
                u64::from(self.jobs.contains_key(&id))
            }),
            records: Vec::new(),
            next_cursor: None,
        };
        let mut last = None;
        let mut bytes = 0;
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let lower = query
            .job_id
            .map(Included)
            .unwrap_or_else(|| query.after.map(Excluded).unwrap_or(Unbounded));
        let upper = query.job_id.map(Included).unwrap_or(Unbounded);
        for (id, job) in self.jobs.range((lower, upper)) {
            if cancelled.load(Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            if page.records.len() == usize::from(query.limit) {
                page.next_cursor = last;
                break;
            }
            let record = serde_json::to_value(job).map_err(|_| StoreError::Serialization)?;
            bytes += serde_json::to_vec(&record)
                .map_err(|_| StoreError::Serialization)?
                .len();
            if bytes > METADATA_REPLY_BYTES {
                return Ok(MetadataReadOutcome::TooLarge);
            }
            page.records.push(record);
            last = Some(*id);
        }
        if cancelled.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        if !page.validate() {
            return Ok(MetadataReadOutcome::TooLarge);
        }
        Ok(MetadataReadOutcome::Page(Box::new(page)))
    }

    pub(crate) fn committed_frontier(&self) -> u64 {
        self.frontier
    }

    pub(crate) fn source_prefix_matches_rows(
        &self,
        rows: &[ObjectRow],
        checkpoint: u64,
    ) -> Result<bool, StoreError> {
        let expected_receipts = self
            .source_receipts
            .values()
            .filter(|(_, seq)| *seq <= checkpoint)
            .count();
        let expected_observations = self
            .source_observations
            .values()
            .filter(|(_, seq)| *seq <= checkpoint)
            .count();
        let expected_surfaces = self
            .evidence_surfaces
            .values()
            .filter(|(_, seq)| *seq <= checkpoint)
            .count();
        if rows
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("source_receipt"))
            .count()
            != expected_receipts
            || rows
                .iter()
                .filter(|row| row.object_kind.as_deref() == Some("source_observation"))
                .count()
                != expected_observations
            || rows
                .iter()
                .filter(|row| row.object_kind.as_deref() == Some("evidence_surface"))
                .count()
                != expected_surfaces
        {
            return Ok(false);
        }
        for (value, seq) in self
            .source_receipts
            .values()
            .filter(|(_, seq)| *seq <= checkpoint)
        {
            let expected = source_receipt_row(value.as_ref(), *seq)?;
            let index = rows
                .binary_search_by(|row| row.row_id.cmp(&expected.row_id))
                .ok();
            if index.is_none_or(|index| rows[index] != expected) {
                return Ok(false);
            }
        }
        for (value, seq) in self
            .source_observations
            .values()
            .filter(|(_, seq)| *seq <= checkpoint)
        {
            let expected = source_observation_row(value.as_ref(), *seq)?;
            let index = rows
                .binary_search_by(|row| row.row_id.cmp(&expected.row_id))
                .ok();
            if index.is_none_or(|index| rows[index] != expected) {
                return Ok(false);
            }
        }
        for (value, seq) in self
            .evidence_surfaces
            .values()
            .filter(|(_, seq)| *seq <= checkpoint)
        {
            let expected =
                surface_row(value.source_observation_revision_ref, value.as_ref(), *seq)?;
            let index = rows
                .binary_search_by(|row| row.row_id.cmp(&expected.row_id))
                .ok();
            if index.is_none_or(|index| rows[index] != expected) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn passive_source_current_context(
        &self,
        selection: &PassiveSourceSelection,
    ) -> Result<PassiveSourceCurrentContext, StoreError> {
        let mut refs = Vec::new();
        let mut truncated = false;
        match selection {
            PassiveSourceSelection::References(requested) => {
                if requested.len() > 32 {
                    return Err(StoreError::InvalidInput);
                }
                refs.extend(requested.iter().cloned());
            }
            PassiveSourceSelection::Session(session) => {
                let mut recent = BTreeMap::new();
                for (id, (receipt, seq)) in self.source_receipts.iter() {
                    if receipt.source_session_ref != *session
                        || !(receipt.source_kind
                            == evertrace_domain::evidence::EvidenceSourceKind::CodexSessionJsonl
                            || (receipt.source_kind
                                == evertrace_domain::evidence::EvidenceSourceKind::CodexHook
                                && receipt.observation_role
                                    == evertrace_domain::evidence::ObservationRole::Message))
                        || self
                            .repository_closures
                            .values()
                            .any(|closure| closure.references_source_receipt(receipt))
                    {
                        continue;
                    }
                    recent.insert(
                        (*seq, format!("object:evidence:source_receipt:{id}")),
                        id.to_string(),
                    );
                    if recent.len() > 32 {
                        recent.pop_first();
                        truncated = true;
                    }
                }
                let sources = self
                    .session_imports
                    .values()
                    .filter(|current| current.session_id == *session)
                    .map(|current| current.source_instance())
                    .collect::<BTreeSet<_>>();
                for (id, (digest, seq)) in &self.synthesis.digests {
                    if digest.task_id.is_some()
                        || digest.repository_id.is_none()
                        || digest.worktree_id.is_none()
                        || !digest.source_target.as_ref().is_some_and(|source| {
                            sources.contains(source.source_instance_id.as_str())
                        })
                        || self
                            .repository_closures
                            .values()
                            .any(|closure| closure.references_digest(digest))
                        || digest
                            .selected_direct_refs
                            .iter()
                            .filter_map(|reference| reference.parse::<RevisionId>().ok())
                            .any(|revision| {
                                self.deletions
                                    .events()
                                    .any(|event| event.exact_revision_ids.contains(&revision))
                            })
                    {
                        continue;
                    }
                    recent.insert(
                        (*seq, format!("object:work:semantic_digest:{id}")),
                        id.to_string(),
                    );
                    if recent.len() > 32 {
                        recent.pop_first();
                        truncated = true;
                    }
                }
                refs.extend(recent.into_values().rev());
            }
        }
        let mut items = Vec::new();
        for reference in refs {
            // MCP object/revision refs deliberately do not accept Capture row aliases.
            let selected = if let Ok(id) = reference.parse::<SourceReceiptId>() {
                self.source_receipts
                    .get(&id)
                    .map(|(v, seq)| source_receipt_row(v.as_ref(), *seq))
                    .transpose()?
            } else if let Ok(id) = reference.parse::<SourceObservationId>() {
                self.source_observations
                    .get(&id)
                    .map(|(v, seq)| source_observation_row(v.as_ref(), *seq))
                    .transpose()?
            } else if let Ok(id) = reference.parse::<evertrace_domain::ids::SemanticDigestId>() {
                self.synthesis
                    .digests
                    .get(&id)
                    .filter(|(v, _)| v.source_target.is_some())
                    .map(|(v, seq)| synthesis::digest_row(id, v.clone(), *seq))
                    .transpose()?
            } else {
                None
            };
            let Some(selected) = selected else {
                continue;
            };
            let Some(selected) = self.capture_product_rows(vec![selected])?.pop() else {
                continue;
            };
            let payload: JournalPayload = serde_json::from_str(
                selected
                    .payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            let mut paired = Vec::new();
            let ids = match payload {
                JournalPayload::SourceReceiptRecorded(v) => {
                    paired.push((selected.clone(), v.source_observation_id));
                    Vec::new()
                }
                JournalPayload::SourceObservationRecorded(v) => {
                    paired.push((selected.clone(), v.source_observation_id));
                    Vec::new()
                }
                JournalPayload::SemanticDigestRecorded(v) => v
                    .selected_direct_refs
                    .iter()
                    .filter_map(|reference| reference.parse().ok())
                    .collect(),
                _ => return Err(StoreError::StoreCorrupt),
            };
            for id in ids {
                if let Some((value, seq)) = self.source_observations.get(&id) {
                    let rows = self.capture_product_rows(vec![source_observation_row(
                        value.as_ref(),
                        *seq,
                    )?])?;
                    paired.extend(rows.into_iter().map(|row| (row, id)));
                }
            }
            let sources = self.capture_selected_items(paired, false)?;
            items.push(PassiveSourceCurrentItem { selected, sources });
        }
        let mut scope_rows = BTreeMap::new();
        let mut repository_ids = BTreeSet::new();
        let mut worktree_ids = BTreeSet::new();
        for item in &items {
            for row in std::iter::once(&item.selected)
                .chain(item.sources.iter().flat_map(|source| &source.source_rows))
            {
                repository_ids.extend(
                    row.repository_id
                        .as_deref()
                        .and_then(|id| id.parse::<RepositoryId>().ok()),
                );
                worktree_ids.extend(
                    row.worktree_id
                        .as_deref()
                        .and_then(|id| id.parse::<WorktreeId>().ok()),
                );
            }
            for row in item.sources.iter().flat_map(|source| &source.scope_rows) {
                scope_rows.insert(row.row_id.clone(), row.clone());
            }
        }
        let mut repositories = BTreeMap::new();
        let mut worktrees = BTreeMap::new();
        for id in &worktree_ids {
            if let Some((tree, _)) = self.worktrees.get(id) {
                repository_ids.insert(tree.repository_instance_id);
            }
        }
        for id in repository_ids {
            if let Some((repo, seq)) = self.repositories.get(&id)
                && self.scope_fact_visible(
                    &JournalPayload::RepositoryInstanceRecorded(Box::new(repo.clone())),
                    *seq,
                )?
            {
                // Two matching roots preserve the repository-only ambiguity gate.
                let mut roots = 0;
                for (tree, seq) in self.worktrees.values().filter(|(tree, _)| {
                    tree.repository_instance_id == id
                        && tree.current_path.as_deref() == Some(repo.current_path.as_str())
                }) {
                    if self.scope_fact_visible(
                        &JournalPayload::WorktreeInstanceRecorded(Box::new(tree.clone())),
                        *seq,
                    )? {
                        worktree_ids.insert(tree.worktree_instance_id);
                        roots += 1;
                        if roots == 2 {
                            break;
                        }
                    }
                }
                repositories.insert(id, repo.clone());
            }
        }
        for id in worktree_ids {
            if let Some((tree, seq)) = self.worktrees.get(&id)
                && self.scope_fact_visible(
                    &JournalPayload::WorktreeInstanceRecorded(Box::new(tree.clone())),
                    *seq,
                )?
            {
                let row = physical_object_row(
                    ObjectFamily::Work,
                    "worktree",
                    id.to_string(),
                    format!("{id}@{}", tree.worktree_revision),
                    &JournalPayload::WorktreeInstanceRecorded(Box::new(tree.clone())),
                    *seq,
                )?;
                scope_rows.entry(row.row_id.clone()).or_insert(row);
                worktrees.insert(id, tree.clone());
            }
        }
        Ok(PassiveSourceCurrentContext {
            items,
            scope_rows: scope_rows.into_values().collect(),
            repositories,
            worktrees,
            truncated,
        })
    }

    pub(crate) fn scope_current_context(
        &self,
        request: &ScopeCurrentRequest,
    ) -> Result<ScopeCurrentContext, StoreError> {
        if request.paths.len() > 2 {
            return Err(StoreError::InvalidInput);
        }
        let mut facts = Vec::new();
        let mut repositories = BTreeSet::new();
        let mut worktrees = BTreeSet::new();
        repositories.extend(request.repository);
        worktrees.extend(request.worktree);
        let mut primary_worktree = None;
        let mut capture_context = None;
        let mut related_scope_shards = Vec::new();
        let mut experiment_source = None;
        let mut verification_sources = Vec::new();
        if let Some(session) = request.session.as_deref() {
            let mut lanes = Vec::new();
            for (lane, seq) in self.execution_lanes.values().filter(|(lane, _)| {
                lane.host_session_id == session
                    && request
                        .agent
                        .as_deref()
                        .is_none_or(|agent| lane.agent_id == agent)
                    && lane.status == LaneStatus::Active
            }) {
                let payload = JournalPayload::ExecutionLaneRecorded(Box::new(lane.clone()));
                if self.scope_fact_visible(&payload, *seq)? {
                    lanes.push(lane);
                    facts.push(payload);
                    if lanes.len() == 2 {
                        break;
                    }
                }
            }
            if let [lane] = lanes.as_slice() {
                let mut streams = Vec::new();
                for (stream, seq) in self.workstreams.values().filter(|(stream, _)| {
                    stream.status == evertrace_domain::work::WorkstreamStatus::Active
                        && stream.execution_lane_ids.contains(&lane.execution_lane_id)
                }) {
                    let payload = JournalPayload::WorkstreamRecorded(Box::new(stream.clone()));
                    if self.scope_fact_visible(&payload, *seq)? {
                        streams.push(stream);
                        facts.push(payload);
                        if streams.len() == 2 {
                            break;
                        }
                    }
                }
                if let [stream] = streams.as_slice() {
                    // Point-read declared references, never merge dependency
                    // records into primary facts or follow their state closures.
                    for id in &stream.dependency_workstream_ids {
                        let target = if let Some((target, seq)) = self.workstreams.get(id) {
                            let payload =
                                JournalPayload::WorkstreamRecorded(Box::new(target.clone()));
                            self.scope_fact_visible(&payload, *seq)?.then_some(
                                evertrace_domain::query::QueryRelatedScopeTarget {
                                    workstream_revision_id: target.revision_id,
                                    task_id: target.task_id,
                                    repository_instance_id: target.repository_instance_id,
                                    worktree_instance_id: target.active_worktree_instance_id,
                                },
                            )
                        } else {
                            None
                        };
                        related_scope_shards.push(
                            evertrace_domain::query::QueryRelatedScopeShard {
                                workstream_id: *id,
                                declared_by_revision_id: stream.revision_id,
                                target,
                            },
                        );
                    }
                    if let Some((task, seq)) = self.tasks.get(&stream.task_id) {
                        let payload = JournalPayload::TaskRecorded(Box::new(task.clone()));
                        if self.scope_fact_visible(&payload, *seq)? {
                            facts.push(payload);
                        }
                    }
                    if let Some((episode, seq)) = stream
                        .active_episode_id
                        .and_then(|id| self.episodes.get(&id))
                    {
                        let payload =
                            JournalPayload::WorkEpisodeRecorded(Box::new(episode.clone()));
                        if self.scope_fact_visible(&payload, *seq)? {
                            primary_worktree = episode.worktree_instance_id;
                            worktrees.extend(primary_worktree);
                            facts.push(payload);
                            capture_context =
                                Some(Box::new(self.scope_capture_context(lane, episode)?));
                            for id in &episode.attempt_ids {
                                if let Some((attempt, seq)) = self.attempts.get(id) {
                                    let payload =
                                        JournalPayload::AttemptRecorded(Box::new(attempt.clone()));
                                    if self.scope_fact_visible(&payload, *seq)? {
                                        facts.push(payload);
                                    }
                                }
                            }
                            let checkpoint = episode
                                .checkpoint_refs
                                .iter()
                                .filter_map(|key| self.checkpoints.get(key))
                                .filter(|(value, _)| {
                                    value.source_watermark == episode.source_watermark
                                        && value.phase_contract == episode.phase_contract
                                })
                                .max_by_key(|(_, seq)| *seq);
                            if let Some((checkpoint, seq)) = checkpoint {
                                let payload = JournalPayload::WorkCheckpointRecorded(Box::new(
                                    checkpoint.clone(),
                                ));
                                if self.scope_fact_visible(&payload, *seq)? {
                                    facts.push(payload);
                                }
                            }
                            let child_operations =
                                lane.operation_ids.iter().copied().collect::<BTreeSet<_>>();
                            let mut parent_operations = BTreeSet::new();
                            let mut parent = None;
                            if let Some((value, seq)) = lane
                                .parent_lane_id
                                .and_then(|id| self.execution_lanes.get(&id))
                            {
                                let payload =
                                    JournalPayload::ExecutionLaneRecorded(Box::new(value.clone()));
                                if self.scope_fact_visible(&payload, *seq)? {
                                    parent_operations.extend(value.operation_ids.iter().copied());
                                    parent = Some(value);
                                }
                            }
                            let mut bindings = BTreeMap::new();
                            if !child_operations.is_empty() || !parent_operations.is_empty() {
                                for (binding, seq) in
                                    self.work_bindings.values().filter(|(binding, _)| {
                                        child_operations.contains(&binding.operation_id)
                                            || parent_operations.contains(&binding.operation_id)
                                    })
                                {
                                    let entry = bindings
                                        .entry(binding.operation_id)
                                        .or_insert((binding, seq));
                                    if entry.0.revision_generation < binding.revision_generation {
                                        *entry = (binding, seq);
                                    }
                                }
                            }
                            let mut current_bindings = Vec::new();
                            for (binding, seq) in bindings.values().filter(|(binding, _)| {
                                child_operations.contains(&binding.operation_id)
                                    && binding.primary_binding.task_id == Some(episode.task_id)
                                    && binding.primary_binding.workstream_id
                                        == Some(episode.workstream_id)
                                    && binding.primary_binding.episode_id
                                        == Some(episode.episode_id)
                            }) {
                                let payload = JournalPayload::WorkBindingRecorded(Box::new(
                                    (*binding).clone(),
                                ));
                                if self.scope_fact_visible(&payload, **seq)? {
                                    if current_bindings.len() < 2 {
                                        current_bindings.push(*binding);
                                    }
                                    facts.push(payload);
                                }
                            }
                            // As in execution materialization: ambiguity is unknown,
                            // not a reason to load every Run or select a compatible old binding.
                            if let [binding] = current_bindings.as_slice()
                                && binding.assignment_status == AssignmentStatus::Resolved
                                && let Some((run, seq)) = binding
                                    .primary_binding
                                    .experiment_run_id
                                    .and_then(|id| self.experiment_runs.get(&id))
                            {
                                let payload =
                                    JournalPayload::ExperimentRunRecorded(Box::new(run.clone()));
                                if self.scope_fact_visible(&payload, *seq)? {
                                    experiment_source =
                                        Some(self.scope_experiment_source(lane, binding, run)?);
                                    facts.push(payload);
                                }
                            }
                            if let [current] = current_bindings.as_slice()
                                && current.assignment_status == AssignmentStatus::Resolved
                            {
                                for payload in &facts {
                                    if let JournalPayload::AttemptRecorded(attempt) = payload
                                        && current
                                            .primary_binding
                                            .attempt_id
                                            .is_none_or(|id| id == attempt.attempt_id)
                                    {
                                        for evidence_lane in std::iter::once(*lane).chain(parent) {
                                            if let Some(source) = self.scope_verification_source(
                                                lane,
                                                evidence_lane,
                                                attempt,
                                                &bindings,
                                            )? {
                                                verification_sources.push(source);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    repositories.extend(stream.repository_instance_id);
                    worktrees.extend(stream.active_worktree_instance_id);
                }
            }
        }
        for path in &request.paths {
            let path = std::path::Path::new(path);
            let mut matched = 0;
            for (tree, seq) in self.worktrees.values().filter(|(tree, _)| {
                tree.lifecycle == evertrace_domain::repository::WorktreeLifecycle::Active
                    && tree
                        .current_path
                        .as_deref()
                        .is_some_and(|root| path.starts_with(root))
            }) {
                let payload = JournalPayload::WorktreeInstanceRecorded(Box::new(tree.clone()));
                if self.scope_fact_visible(&payload, *seq)? {
                    worktrees.insert(tree.worktree_instance_id);
                    matched += 1;
                    if matched == 2 {
                        break;
                    }
                }
            }
            if matched == 0 {
                for (repo, seq) in self
                    .repositories
                    .values()
                    .filter(|(repo, _)| path.starts_with(&repo.current_path))
                {
                    let payload =
                        JournalPayload::RepositoryInstanceRecorded(Box::new(repo.clone()));
                    if self.scope_fact_visible(&payload, *seq)? {
                        repositories.insert(repo.repository_id);
                        matched += 1;
                        if matched == 2 {
                            break;
                        }
                    }
                }
            }
        }
        for id in worktrees {
            if let Some((tree, seq)) = self.worktrees.get(&id) {
                let payload = JournalPayload::WorktreeInstanceRecorded(Box::new(tree.clone()));
                if self.scope_fact_visible(&payload, *seq)? {
                    repositories.insert(tree.repository_instance_id);
                    facts.push(payload);
                    if Some(id) == primary_worktree
                        && let Some(snapshot_id) = tree.current_snapshot_id
                        && let Some((snapshot, seq)) = self.worktree_snapshots.get(&snapshot_id)
                        && snapshot.worktree_instance_id == id
                    {
                        let payload =
                            JournalPayload::WorktreeSnapshotRecorded(Box::new(snapshot.clone()));
                        if self.scope_fact_visible(&payload, *seq)? {
                            facts.push(payload);
                        }
                    }
                }
            }
        }
        for id in repositories {
            if let Some((repo, seq)) = self.repositories.get(&id) {
                let payload = JournalPayload::RepositoryInstanceRecorded(Box::new(repo.clone()));
                if self.scope_fact_visible(&payload, *seq)? {
                    facts.push(payload);
                }
            }
        }
        Ok(ScopeCurrentContext {
            facts,
            capture_context,
            related_scope_shards,
            experiment_source,
            verification_sources,
        })
    }

    /// Materialize only the stable control families ordinary Search consumes
    /// from the already validated admission state. This is neither a complete
    /// projection snapshot nor a retained cache; candidate bodies still have
    /// their own current read at the writer boundary.
    pub(crate) fn normal_search_control_rows(&self) -> Result<Vec<ObjectRow>, StoreError> {
        let repository_closures = self
            .repository_closures
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let mut rows = self
            .procedure
            .rows(PROJECTION_GENERATION, &self.scenario_core)?;
        for (value, seq) in self.proposal_revisions.values() {
            rows.push(semantic_proposal_row(
                value,
                &JournalPayload::RevisionProposalRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        rows.extend(self.deletions.rows()?);
        rows.extend(self.scope_purges.rows()?);
        filter_product_rows(
            rows,
            &self.deletions,
            &self.scope_purges,
            repository_closures.iter(),
        )
    }

    /// Construct only the concrete current rows named by ordinary Search's
    /// candidates or their resolver closure. The admitted journal state is
    /// authoritative under the held single-writer lock; this avoids turning a
    /// selected read into a native scan of every captured payload.
    pub(crate) fn normal_search_reference_rows(
        &self,
        references: &BTreeSet<String>,
        include_derived_candidate_rows: bool,
    ) -> Result<Vec<ObjectRow>, StoreError> {
        filter_product_rows(
            self.reference_rows_unfiltered(references, include_derived_candidate_rows)?,
            &self.deletions,
            &self.scope_purges,
            self.repository_closures.values(),
        )
    }

    fn physical_binding_reference_row(
        &self,
        reference: &str,
    ) -> Result<Option<ObjectRow>, StoreError> {
        if let Ok(id) = reference.parse::<WorkBindingRevisionId>()
            && let Some((value, seq)) = self.work_bindings.get(&id)
        {
            return inbox_work_row(
                &JournalPayload::WorkBindingRecorded(Box::new(value.clone())),
                *seq,
            )
            .map(Some);
        }
        if let Ok(id) = reference.parse::<ScopeEffectId>()
            && let Some((value, seq)) = self.scope_effects.get(&id)
        {
            return physical_object_row(
                ObjectFamily::Work,
                "scope_effect",
                reference.into(),
                reference.into(),
                &JournalPayload::ScopeEffectDerived(Box::new(value.clone())),
                *seq,
            )
            .map(Some);
        }
        let operation =
            if let Some(key) = evertrace_domain::query::parse_operation_revision(reference) {
                self.operation_revisions.get(&key)
            } else {
                reference
                    .parse::<OperationId>()
                    .ok()
                    .and_then(|id| self.operations.get(&id))
            };
        let Some((value, seq)) = operation else {
            return Ok(None);
        };
        let id = value.operation_id.to_string();
        let revision = format!("{id}@{}", value.operation_revision);
        let mut row = physical_object_row(
            ObjectFamily::Work,
            "operation",
            id,
            revision.clone(),
            &JournalPayload::OperationDerived(Box::new(value.clone())),
            *seq,
        )?;
        row.row_id = format!("object:work:operation:{revision}");
        Ok(Some(row))
    }

    fn reference_rows_unfiltered(
        &self,
        references: &BTreeSet<String>,
        include_derived_candidate_rows: bool,
    ) -> Result<Vec<ObjectRow>, StoreError> {
        if references.is_empty() {
            return Ok(Vec::new());
        }
        let matches = |id: &str| references.contains(id);
        let mut rows = Vec::new();

        // Seek high-cardinality source and Episode references by typed key; reading the current
        // alias alongside an offered revision also lets the return gate reject a stale body.
        let mut episode_revisions = BTreeSet::new();
        for reference in references {
            if matches!(
                reference.split_once(':').map(|(kind, _)| kind),
                Some("op" | "se" | "wb")
            ) {
                rows.extend(self.physical_binding_reference_row(reference)?);
                continue;
            }
            let episode = reference
                .parse::<WorkEpisodeId>()
                .ok()
                .and_then(|id| self.episodes.get(&id))
                .or_else(|| {
                    reference
                        .parse::<RevisionId>()
                        .ok()
                        .and_then(|id| self.episode_revisions.get(&id))
                });
            if let Some((episode, seq)) = episode
                && episode_revisions.insert(episode.revision_id)
            {
                rows.push(inbox_work_row(
                    &JournalPayload::WorkEpisodeRecorded(Box::new(episode.clone())),
                    *seq,
                )?);
            }
            if let Ok(id) = reference.parse::<SourceReceiptId>()
                && let Some((value, seq)) = self.source_receipts.get(&id)
            {
                rows.push(source_receipt_row(value.as_ref(), *seq)?);
            }
            if let Ok(id) = reference.parse::<SourceObservationId>() {
                if let Some((value, seq)) = self.source_observations.get(&id) {
                    rows.push(source_observation_row(value.as_ref(), *seq)?);
                }
                if let Some((value, seq)) = self.evidence_surfaces.get(&id) {
                    rows.push(surface_row(id, value.as_ref(), *seq)?);
                }
            }
        }
        for (id, (value, seq)) in &self.repositories {
            let id = id.to_string();
            let revision = format!("{id}@{}", value.repository_revision);
            if matches(&id) || matches(&revision) {
                rows.push(physical_object_row(
                    ObjectFamily::Work,
                    "repository",
                    id,
                    revision,
                    &JournalPayload::RepositoryInstanceRecorded(Box::new(value.clone())),
                    *seq,
                )?);
            }
        }
        for (id, (value, seq)) in &self.worktrees {
            let id = id.to_string();
            let revision = format!("{id}@{}", value.worktree_revision);
            if matches(&id) || matches(&revision) {
                rows.push(physical_object_row(
                    ObjectFamily::Work,
                    "worktree",
                    id,
                    revision,
                    &JournalPayload::WorktreeInstanceRecorded(Box::new(value.clone())),
                    *seq,
                )?);
            }
        }
        for (id, (value, seq)) in &self.tasks {
            let id = id.to_string();
            let revision = value.revision_id.to_string();
            if matches(&id) || matches(&revision) {
                rows.push(work_identity_row(
                    "task",
                    id,
                    revision,
                    value.lifecycle.as_str(),
                    Some(value.task_id.to_string()),
                    None,
                    None,
                    None,
                    &JournalPayload::TaskRecorded(Box::new(value.clone())),
                    *seq,
                )?);
            }
        }
        for (id, (value, seq)) in &self.workstreams {
            let id = id.to_string();
            let revision = value.revision_id.to_string();
            if matches(&id) || matches(&revision) {
                rows.push(work_identity_row(
                    "workstream",
                    id,
                    revision,
                    value.status.as_str(),
                    Some(value.task_id.to_string()),
                    Some(value.workstream_id.to_string()),
                    value.repository_instance_id.map(|id| id.to_string()),
                    value.active_worktree_instance_id.map(|id| id.to_string()),
                    &JournalPayload::WorkstreamRecorded(Box::new(value.clone())),
                    *seq,
                )?);
            }
        }
        for (revision, (value, seq)) in &self.attempt_revisions {
            if matches(&revision.to_string()) || matches(&value.attempt_id.to_string()) {
                rows.push(inbox_work_row(
                    &JournalPayload::AttemptRecorded(Box::new(value.clone())),
                    *seq,
                )?);
            }
        }
        for (revision, (value, seq)) in &self.experiment_run_revisions {
            if matches(&revision.to_string()) || matches(&value.run_id.to_string()) {
                rows.push(experiment_run_row(value.clone(), *seq)?);
            }
        }
        for (revision, (value, seq)) in &self.result_evidence_revisions {
            if matches(&revision.to_string()) || matches(&value.result_evidence_id.to_string()) {
                rows.push(result_evidence_row(value.clone(), *seq)?);
            }
        }
        for (revision, (value, seq)) in &self.artifact_revisions {
            if matches(&revision.to_string()) || matches(&value.work_artifact_id.to_string()) {
                rows.push(work_artifact_row(value, *seq)?);
            }
        }
        for (revision, (value, seq)) in &self.atom_revisions {
            if matches(&revision.to_string()) || matches(&value.atom_id.to_string()) {
                let mut row = semantic_atom_row(
                    value,
                    &JournalPayload::AtomRecorded(Box::new(value.clone())),
                    *seq,
                )?;
                row.support_state = self
                    .scenario_core
                    .atom_support_state(value.revision_id)
                    .map(str::to_owned);
                rows.push(row);
            }
        }

        for (id, (value, seq)) in self.synthesis.digests() {
            if matches(&id.to_string()) {
                rows.push(synthesis::digest_row(*id, value.clone(), *seq)?);
            }
        }

        if include_derived_candidate_rows {
            // A small set of legal normal-Search object families are rendered
            // only by their owning reducers. Keep that existing reduction for
            // an explicitly selected candidate, but never execute it for
            // ordinary evidence/source dependencies.
            // Preserve the full projection's deletion closure before choosing
            // the candidate. In particular, a support validation can only be
            // suppressed after its CoreMembership/contract inputs establish
            // the owned-support closure; selecting it first would hide those
            // inputs from `filter_product_rows`.
            let mut derived = self
                .scenario_core
                .rows(&self.atom_revisions, PROJECTION_GENERATION)?;
            derived.extend(self.synthesis.clone().rows()?);
            derived.extend(synthesis::wiki_rows(
                &self.atoms,
                &self.proposals,
                &self.episodes,
                &self.synthesis,
                &self.scenario_core,
            )?);
            for row in filter_product_rows(
                derived,
                &self.deletions,
                &self.scope_purges,
                self.repository_closures.values(),
            )? {
                if normal_search_row_matches(&row, references) {
                    rows.push(row);
                }
            }
        }

        Ok(rows)
    }

    /// Exact typed facts in the existing authority graph, without building derived views or a global row index.
    fn stored_reference_rows(&self, reference: &str) -> Result<Vec<ObjectRow>, StoreError> {
        if let Ok(id) = reference.parse::<WorkstreamId>() {
            let Some((work, seq)) = self.workstreams.get(&id) else {
                return Ok(Vec::new());
            };
            return self
                .scope_fact_row(
                    &JournalPayload::WorkstreamRecorded(Box::new(work.clone())),
                    *seq,
                )
                .map(|row| row.into_iter().collect());
        }
        // Source coordinates are typed map keys, never a reason to walk unrelated Work/Semantic families.
        if let Ok(id) = reference.parse::<SourceReceiptId>() {
            return self
                .source_receipts
                .get(&id)
                .map(|(value, seq)| source_receipt_row(value, *seq))
                .transpose()
                .map(|row| row.into_iter().collect());
        }
        if let Ok(id) = reference.parse::<SourceObservationId>() {
            let mut rows = Vec::new();
            if let Some((value, seq)) = self.source_observations.get(&id) {
                rows.push(source_observation_row(value, *seq)?);
            }
            if let Some((value, seq)) = self.evidence_surfaces.get(&id) {
                rows.push(surface_row(id, value, *seq)?);
            }
            return Ok(rows);
        }
        if let Ok(id) = reference.parse::<evertrace_domain::ids::SemanticDigestId>() {
            return self
                .synthesis
                .digests()
                .get(&id)
                .map(|(value, seq)| synthesis::digest_row(id, value.clone(), *seq))
                .transpose()
                .map(|row| row.into_iter().collect());
        }
        if let Ok(revision) = reference.parse::<RevisionId>()
            && let Some((value, seq)) = self.attempt_revisions.get(&revision)
        {
            return Ok(vec![inbox_work_row(
                &JournalPayload::AttemptRecorded(Box::new(value.clone())),
                *seq,
            )?]);
        }
        let artifact = reference
            .parse::<RevisionId>()
            .ok()
            .and_then(|id| self.artifact_revisions.get(&id))
            .or_else(|| {
                reference
                    .parse::<WorkArtifactId>()
                    .ok()
                    .and_then(|id| self.work_artifacts.get(&id))
            });
        if let Some((value, seq)) = artifact {
            return Ok(vec![work_artifact_row(value, *seq)?]);
        }
        let run = reference
            .parse::<RevisionId>()
            .ok()
            .and_then(|id| self.experiment_run_revisions.get(&id))
            .or_else(|| {
                reference
                    .parse::<ExperimentRunId>()
                    .ok()
                    .and_then(|id| self.experiment_runs.get(&id))
            });
        if let Some((value, seq)) = run {
            return Ok(vec![experiment_run_row(value.clone(), *seq)?]);
        }
        let result = reference
            .parse::<RevisionId>()
            .ok()
            .and_then(|id| self.result_evidence_revisions.get(&id))
            .or_else(|| {
                reference
                    .parse::<ResultEvidenceId>()
                    .ok()
                    .and_then(|id| self.result_evidence.get(&id))
            });
        if let Some((value, seq)) = result {
            return Ok(vec![result_evidence_row(value.clone(), *seq)?]);
        }
        let refs = BTreeSet::from([reference.to_owned()]);
        let mut rows = self.reference_rows_unfiltered(&refs, false)?;
        let burst_row = |value: &OperationBurst, seq| -> Result<ObjectRow, StoreError> {
            let mut row = work_identity_row(
                "operation_burst",
                value.operation_burst_id.to_string(),
                value.revision_id.to_string(),
                value.lifecycle.as_str(),
                None,
                None,
                None,
                None,
                &JournalPayload::OperationBurstRecorded(Box::new(value.clone())),
                seq,
            )?;
            row.row_id = format!("object:work:operation_burst:{}", value.revision_id);
            Ok(row)
        };
        let deleted = product_deletion_ids(&self.deletions);
        let contracts = self
            .scenario_core
            .deletion_owned_contracts(&deleted.revision_ids, &deleted.membership_ids);
        if let Ok(id) = reference.parse::<evertrace_domain::ids::CoreMembershipId>()
            && let Some(value) = self.scenario_core.current_membership(id)
            && let Some((value, seq)) = self
                .scenario_core
                .membership_revision_entry(value.membership_revision_id)
        {
            rows.push(
                self.memory_candidate_row(MemoriesCandidate::Membership(value, seq), &contracts)?,
            );
        }
        if let Ok(id) = reference.parse::<ProcedureId>()
            && let Some(value) = self.procedure.current_revision(id)
            && let Some((value, seq)) = self.procedure.revision_entry(value.revision_id)
        {
            rows.push(
                self.memory_candidate_row(MemoriesCandidate::Procedure(value, seq), &contracts)?,
            );
        }
        if let Ok(id) = reference.parse::<RevisionProposalId>()
            && let Some((value, seq)) = self.proposals.get(&id)
        {
            rows.push(semantic_proposal_row(
                value,
                &JournalPayload::RevisionProposalRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        if let Ok(id) = reference.parse::<evertrace_domain::ids::ProcedureUsageId>()
            && let Some(value) = self.procedure.usage(id)
            && let Some(row) = self
                .procedure
                .usage_row(value.usage_revision_id, PROJECTION_GENERATION)?
        {
            rows.push(row);
        }
        if let Ok(id) = reference.parse::<evertrace_domain::ids::ProcedureNegativeEvidenceId>()
            && let Some(row) = self.procedure.negative_row(id, PROJECTION_GENERATION)?
        {
            rows.push(row);
        }
        if let Ok(revision) = reference.parse::<RevisionId>() {
            if let Some(row) = self.procedure.usage_row(revision, PROJECTION_GENERATION)? {
                rows.push(row);
            }
            if let Some(row) = self
                .procedure
                .negative_review_row(revision, PROJECTION_GENERATION)?
            {
                rows.push(row);
            }
            if let Some((value, seq)) = self.procedure.revision_entry(revision) {
                rows.push(
                    self.memory_candidate_row(
                        MemoriesCandidate::Procedure(value, seq),
                        &contracts,
                    )?,
                );
            }
            if let Some((value, seq)) = self.proposal_revisions.get(&revision) {
                rows.push(
                    self.memory_candidate_row(
                        MemoriesCandidate::Proposal(value, *seq),
                        &contracts,
                    )?,
                );
            }
            if let Some((value, seq)) = self.scenario_core.membership_revision_entry(revision) {
                rows.push(
                    self.memory_candidate_row(
                        MemoriesCandidate::Membership(value, seq),
                        &contracts,
                    )?,
                );
            }
            if let Some(row) = self
                .scenario_core
                .contract_row(revision, PROJECTION_GENERATION)?
            {
                rows.push(row);
            }
            if self.scenario_core.validation(revision).is_some() {
                rows.push(
                    self.scenario_core
                        .validation_row(revision, PROJECTION_GENERATION)?,
                );
            }
            if let Some((value, seq)) = self.operation_burst_revisions.get(&revision) {
                rows.push(burst_row(value, *seq)?);
            }
            if let Some((value, seq)) = self.competing_group_revisions.get(&revision) {
                rows.push(inbox_work_row(
                    &JournalPayload::CompetingAttemptGroupRecorded(Box::new(value.clone())),
                    *seq,
                )?);
            }
            if let Some((value, seq)) = self.corrections.get(&revision) {
                rows.push(physical_object_row(
                    ObjectFamily::Work,
                    "segmentation_correction",
                    reference.into(),
                    reference.into(),
                    &JournalPayload::SegmentationCorrectionRecorded(Box::new(value.clone())),
                    *seq,
                )?);
            }
        }
        macro_rules! exact_fact {
            ($id:ty, $map:ident, $variant:ident, $family:expr, $kind:literal) => {
                if let Ok(id) = reference.parse::<$id>() {
                    if let Some((value, seq)) = self.$map.get(&id) {
                        rows.push(physical_object_row(
                            $family,
                            $kind,
                            reference.into(),
                            reference.into(),
                            &JournalPayload::$variant(Box::new(value.clone())),
                            *seq,
                        )?);
                    }
                }
            };
        }
        exact_fact!(
            WorktreeSnapshotId,
            worktree_snapshots,
            WorktreeSnapshotRecorded,
            ObjectFamily::Work,
            "worktree_snapshot"
        );
        let transition = evertrace_domain::query::parse_transition_revision(reference)
            .and_then(|(id, revision)| {
                self.worktree_transitions
                    .get(&id)
                    .filter(|(value, _)| value.transition_revision == revision)
            })
            .or_else(|| {
                reference
                    .parse::<WorktreeTransitionId>()
                    .ok()
                    .and_then(|id| self.worktree_transitions.get(&id))
            });
        if let Some((value, seq)) = transition {
            let id = value.worktree_transition_id;
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "worktree_transition",
                id.to_string(),
                format!("{}@{}", id, value.transition_revision),
                &JournalPayload::WorktreeTransitionRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        exact_fact!(
            IntegrationEventId,
            integration_events,
            IntegrationEventRecorded,
            ObjectFamily::Work,
            "integration_event"
        );
        let occurrence =
            if let Some(key) = evertrace_domain::query::parse_host_occurrence_revision(reference) {
                self.host_occurrence_revisions.get(&key)
            } else {
                reference
                    .parse::<HostOccurrenceId>()
                    .ok()
                    .and_then(|id| self.host_occurrences.get(&id))
            };
        if let Some((value, seq)) = occurrence {
            rows.push(physical_object_row(
                ObjectFamily::Evidence,
                "host_occurrence",
                value.host_occurrence_id.to_string(),
                format!(
                    "{}@{}",
                    value.host_occurrence_id, value.normalization_revision
                ),
                &JournalPayload::HostOccurrenceNormalized(Box::new(value.clone())),
                *seq,
            )?);
        }
        if let Ok(id) = reference.parse::<evertrace_domain::ids::CaptureReceiptId>()
            && let Some((value, seq)) = self.capture_receipt_revisions.get(&id)
        {
            rows.push(inbox_work_row(
                &JournalPayload::CaptureReceiptRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        let lane = evertrace_domain::query::parse_lane_revision(reference)
            .and_then(|key| self.execution_lane_revisions.get(&key))
            .or_else(|| {
                reference
                    .parse::<ExecutionLaneId>()
                    .ok()
                    .and_then(|id| self.execution_lanes.get(&id))
            });
        if let Some((value, seq)) = lane {
            rows.push(inbox_work_row(
                &JournalPayload::ExecutionLaneRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        let request = reference
            .parse::<evertrace_domain::revision::RevisionId>()
            .ok()
            .and_then(|id| self.recovery_request_revisions.get(&id))
            .or_else(|| {
                reference
                    .parse::<RecoveryCaptureRequestId>()
                    .ok()
                    .and_then(|id| self.recovery_requests.get(&id))
            });
        if let Some((value, seq)) = request {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "recovery_capture_request",
                value.recovery_capture_request_id.to_string(),
                value.request_revision_id.to_string(),
                &JournalPayload::RecoveryCaptureRequestRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        let application = reference
            .parse::<RevisionId>()
            .ok()
            .and_then(|id| self.recovery_application_revisions.get(&id))
            .or_else(|| {
                reference
                    .parse::<RecoveryApplicationId>()
                    .ok()
                    .and_then(|id| self.recovery_applications.get(&id))
            });
        if let Some((value, seq)) = application {
            rows.push(recovery::application_row(value.clone(), *seq)?);
        }
        if let Ok(id) = reference.parse::<RecoveryBundleId>()
            && let Some((value, seq)) = self.recovery_bundles.get(&id)
        {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "recovery_bundle",
                id.to_string(),
                id.to_string(),
                &JournalPayload::RecoveryBundleRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        if let Ok(id) = reference.parse::<OperationBurstId>()
            && let Some((value, seq)) = self.operation_bursts.get(&id)
        {
            rows.push(burst_row(value, *seq)?);
        }
        if let Some((value, seq)) = self.checkpoints.get(reference) {
            if let Some(row) = self.scope_fact_row(
                &JournalPayload::WorkCheckpointRecorded(Box::new(value.clone())),
                *seq,
            )? {
                rows.push(row);
            }
        }
        // Immutable HostOccurrence facts use the revision as their canonical row key.
        for row in &mut rows {
            if row.object_kind.as_deref() == Some("host_occurrence") {
                row.row_id = format!(
                    "object:{}:{}:{}",
                    row.object_family.ok_or(StoreError::StoreCorrupt)?.as_str(),
                    row.object_kind.as_deref().ok_or(StoreError::StoreCorrupt)?,
                    row.current_revision_id
                        .as_deref()
                        .ok_or(StoreError::StoreCorrupt)?
                );
            }
        }
        Ok(rows)
    }

    pub(crate) fn checkpoint_by_reference(&self, key: &str) -> Option<&(WorkCheckpoint, u64)> {
        self.checkpoints.get(
            key.strip_prefix("object:work:work_checkpoint:")
                .unwrap_or(key),
        )
    }

    pub(crate) fn stored_fields_context(
        &self,
        query: &evertrace_domain::query::ExactReadQuery,
        state: evertrace_domain::query::ObjectReadState,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
        budget: &mut ReadDependencyBudget,
    ) -> Result<evertrace_domain::query::MetadataReadOutcome<StoredFieldsContext>, StoreError> {
        if !query.validate() {
            return Err(StoreError::InvalidInput);
        }
        if let evertrace_domain::query::ExactReadQuery::Record(record) = query {
            let key = record.reference.stable_key.as_str();
            // A checkpoint shares its frozen Episode revision. Resolve its own row key on refresh/back too.
            if let Some((checkpoint, seq)) = self.checkpoint_by_reference(key) {
                if record
                    .reference
                    .revision_ref
                    .as_ref()
                    .is_some_and(|revision| *revision != checkpoint.episode_revision_id.to_string())
                {
                    return Ok(evertrace_domain::query::MetadataReadOutcome::Conflict(
                        state.frontier,
                    ));
                }
                let row = self.scope_fact_row(
                    &JournalPayload::WorkCheckpointRecorded(Box::new(checkpoint.clone())),
                    *seq,
                )?;
                return self
                    .stored_fields_context_for_row(row, state, cancelled, deadline, budget, false);
            }
            let recall_key = key.strip_prefix("runtime:recall_need:").unwrap_or(key);
            if let Ok(id) = recall_key.parse::<evertrace_domain::ids::RecallNeedId>() {
                let row = self.recall_ledger.current_row(id, PROJECTION_GENERATION)?;
                if row.as_ref().is_some_and(|row| {
                    record
                        .reference
                        .revision_ref
                        .as_ref()
                        .is_some_and(|revision| Some(revision) != row.current_revision_id.as_ref())
                }) {
                    return Ok(evertrace_domain::query::MetadataReadOutcome::Conflict(
                        state.frontier,
                    ));
                }
                return self
                    .stored_fields_context_for_row(row, state, cancelled, deadline, budget, false);
            }
        }
        // Bind a typed public ID using its existing canonical-current owner, then read that immutable revision.
        let reference = query.lookup_ref();
        let current = if matches!(query, evertrace_domain::query::ExactReadQuery::Record(record)
            if record.reference.revision_ref.is_none())
        {
            if let Ok(id) = reference.parse::<AtomId>() {
                self.atoms
                    .get(&id)
                    .map(|(value, _)| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<ProcedureId>() {
                self.procedure
                    .current_revision(id)
                    .map(|value| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<evertrace_domain::ids::ProcedureUsageId>() {
                self.procedure
                    .usage(id)
                    .map(|value| value.usage_revision_id.to_string())
            } else if let Ok(id) = reference.parse::<evertrace_domain::ids::CoreMembershipId>() {
                self.scenario_core
                    .current_membership(id)
                    .map(|value| value.membership_revision_id.to_string())
            } else if let Ok(id) = reference.parse::<RevisionProposalId>() {
                self.proposals
                    .get(&id)
                    .map(|(value, _)| value.proposal_revision_id.to_string())
            } else if let Ok(id) = reference.parse::<TaskId>() {
                self.tasks
                    .get(&id)
                    .map(|(value, _)| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<WorkstreamId>() {
                self.workstreams
                    .get(&id)
                    .map(|(value, _)| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<WorkEpisodeId>() {
                self.episodes
                    .get(&id)
                    .map(|(value, _)| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<AttemptId>() {
                self.attempts
                    .get(&id)
                    .map(|(value, _)| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<CompetingAttemptGroupId>() {
                self.competing_groups
                    .get(&id)
                    .map(|(value, _)| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<OperationBurstId>() {
                self.operation_bursts
                    .get(&id)
                    .map(|(value, _)| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<OperationId>() {
                self.operations
                    .get(&id)
                    .map(|(value, _)| format!("{id}@{}", value.operation_revision))
            } else if let Ok(id) = reference.parse::<ExecutionLaneId>() {
                self.execution_lanes
                    .get(&id)
                    .map(|(value, _)| format!("{id}@{}", value.lane_revision))
            } else if let Ok(id) = reference.parse::<HostOccurrenceId>() {
                self.host_occurrences
                    .get(&id)
                    .map(|(value, _)| format!("{id}@{}", value.normalization_revision))
            } else if let Ok(id) = reference.parse::<ExperimentRunId>() {
                self.experiment_runs
                    .get(&id)
                    .map(|(value, _)| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<ResultEvidenceId>() {
                self.result_evidence
                    .get(&id)
                    .map(|(value, _)| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<WorkArtifactId>() {
                self.work_artifacts
                    .get(&id)
                    .map(|(value, _)| value.revision.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<WorktreeTransitionId>() {
                self.worktree_transitions
                    .get(&id)
                    .map(|(value, _)| format!("{id}@{}", value.transition_revision))
            } else if let Ok(id) = reference.parse::<RecoveryApplicationId>() {
                self.recovery_applications
                    .get(&id)
                    .map(|(value, _)| value.revision_id.to_string())
            } else if let Ok(id) = reference.parse::<RecoveryCaptureRequestId>() {
                self.recovery_requests
                    .get(&id)
                    .map(|(value, _)| value.request_revision_id.to_string())
            } else if let Ok(id) = reference.parse::<WorktreeId>() {
                self.worktrees
                    .get(&id)
                    .map(|(value, _)| format!("{id}@{}", value.worktree_revision))
            } else {
                None
            }
        } else {
            None
        };
        self.stored_fields_context_with_budget(
            current.as_deref().unwrap_or(reference),
            state,
            cancelled,
            deadline,
            budget,
            matches!(query, evertrace_domain::query::ExactReadQuery::Record(record) if record.field.is_none()),
        )
    }

    /// Same-object historical metadata; borrow candidates and retain only limit+1 selected references.
    pub(crate) fn revision_metadata(
        &self,
        reference: &evertrace_domain::query::HumanRevisionRef,
        after: Option<&evertrace_domain::query::RevisionMetadataKey>,
        limit: u16,
        state: evertrace_domain::query::ObjectReadState,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::RevisionMetadataPage>,
        StoreError,
    > {
        use evertrace_domain::query::{
            ExactFieldsQuery, ExactReadQuery, HumanContentState as S, MetadataReadOutcome as O,
            RevisionMetadataKey, RevisionMetadataPage,
        };
        let context = self.stored_fields_context(
            &ExactReadQuery::Fields(ExactFieldsQuery {
                revision_ref: reference.revision_ref.clone(),
            }),
            state,
            cancelled,
            deadline,
            &mut ReadDependencyBudget::default(),
        )?;
        let context = match context {
            O::Page(context) => context,
            O::TooLarge => return Ok(O::TooLarge),
            O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
        };
        let mut page = RevisionMetadataPage {
            reference: reference.clone(),
            content_state: S::Missing,
            records: Vec::new(),
            matching_count: None,
            next: None,
        };
        let Some(root) = context.selected.as_ref() else {
            return Ok(O::Page(Box::new(page)));
        };
        if root.row_id != reference.stable_key
            || root.current_revision_id.as_deref() != Some(&reference.revision_ref)
        {
            page.content_state = S::Unavailable;
            return Ok(O::Page(Box::new(page)));
        }
        let id = root.object_id.as_deref().ok_or(StoreError::StoreCorrupt)?;
        let candidates: Box<
            dyn Iterator<Item = (bool, Result<MemoriesCandidate<'_>, StoreError>)> + '_,
        > =
            match root.object_kind.as_deref() {
                Some("atom_revision") => {
                    let id = id.parse::<AtomId>().map_err(|_| StoreError::StoreCorrupt)?;
                    Box::new(self.atom_revisions.values().map(move |(v, seq)| {
                        (v.atom_id == id, Ok(MemoriesCandidate::Atom(v, *seq)))
                    }))
                }
                Some("revision_proposal_revision") => {
                    let id = id
                        .parse::<RevisionProposalId>()
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    Box::new(self.proposal_revisions.values().map(move |(v, seq)| {
                        (
                            v.proposal_id == id,
                            Ok(MemoriesCandidate::Proposal(v, *seq)),
                        )
                    }))
                }
                Some("procedure_revision") => {
                    let id = id
                        .parse::<ProcedureId>()
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    Box::new(self.procedure.all_revisions().map(move |v| {
                        (
                            v.procedure_id == id,
                            self.procedure
                                .revision_entry(v.revision_id)
                                .map(|(_, seq)| MemoriesCandidate::Procedure(v, seq))
                                .ok_or(StoreError::StoreCorrupt),
                        )
                    }))
                }
                Some("core_membership") => {
                    let id = id
                        .parse::<evertrace_domain::ids::CoreMembershipId>()
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    Box::new(self.scenario_core.all_membership_revisions().map(move |v| {
                        (
                            v.core_membership_id == id,
                            self.scenario_core
                                .membership_revision_entry(v.membership_revision_id)
                                .map(|(_, seq)| MemoriesCandidate::Membership(v, seq))
                                .ok_or(StoreError::StoreCorrupt),
                        )
                    }))
                }
                Some("semantic_digest") => {
                    let id = id
                        .parse::<evertrace_domain::ids::SemanticDigestId>()
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    Box::new(
                        self.synthesis
                            .digests()
                            .get(&id)
                            .into_iter()
                            .map(|(v, seq)| (true, Ok(MemoriesCandidate::Digest(v, *seq)))),
                    )
                }
                _ => {
                    page.content_state = S::Unsupported;
                    return Ok(O::Page(Box::new(page)));
                }
            };
        let deleted = product_deletion_ids(&self.deletions);
        let contracts = self
            .scenario_core
            .deletion_owned_contracts(&deleted.revision_ids, &deleted.membership_ids);
        let purged = self
            .scope_purges
            .events()
            .map(|v| v.target.repository_id())
            .collect::<BTreeSet<_>>();
        let rank = |seq, key| (std::cmp::Reverse(seq), key);
        let after_rank = after.map(|v| rank(v.source_event_seq, v.row_id.clone()));
        let mut found_after = after.is_none();
        let mut selected = BTreeMap::new();
        let mut count = 0_u64;
        for (belongs, candidate) in candidates {
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            if !belongs {
                continue;
            }
            let candidate = candidate?;
            if candidate.product_deleted(
                &deleted.revision_ids,
                &deleted.atom_ids,
                &deleted.procedure_ids,
                &deleted.membership_ids,
            ) || (!purged.is_empty()
                && (candidate
                    .repository_id()
                    .is_some_and(|id| purged.contains(&id))
                    || self
                        .repository_closures
                        .values()
                        .any(|closure| closure.references_memory(candidate))))
            {
                continue;
            }
            count = count.checked_add(1).ok_or(StoreError::StoreCorrupt)?;
            let position = rank(candidate.source_event_seq(), candidate.row_id());
            found_after |= after_rank.as_ref() == Some(&position);
            if after_rank.as_ref().is_some_and(|after| position <= *after) {
                continue;
            }
            selected.insert(position, candidate);
            if selected.len() > usize::from(limit) + 1 {
                selected.pop_last();
            }
        }
        if !found_after {
            return Err(StoreError::InvalidInput);
        }
        if selected.len() > usize::from(limit) {
            let ((seq, key), _) = selected
                .iter()
                .nth(usize::from(limit) - 1)
                .ok_or(StoreError::StoreCorrupt)?;
            page.next = Some(RevisionMetadataKey {
                source_event_seq: seq.0,
                row_id: key.clone(),
            });
            selected.pop_last();
        }
        for candidate in selected.into_values() {
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(O::TooLarge);
            }
            // Only canonical scalar/status columns leave this scope; no selected payload survives in the page.
            let row = self.memory_candidate_row(candidate, &contracts)?;
            page.records
                .push(crate::JournalWriter::metadata_record(&row, None));
        }
        page.content_state = S::Ready;
        page.matching_count = Some(count);
        Ok(O::Page(Box::new(page)))
    }

    pub(crate) fn stored_fields_pair_context(
        &self,
        query: &evertrace_domain::query::RevisionCompareQuery,
        state: evertrace_domain::query::ObjectReadState,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<evertrace_domain::query::MetadataReadOutcome<Vec<StoredFieldsContext>>, StoreError>
    {
        use evertrace_domain::query::{ExactFieldsQuery, MetadataReadOutcome as Outcome};
        query.validate().map_err(|_| StoreError::InvalidInput)?;
        let mut budget = ReadDependencyBudget::default();
        let mut sides = Vec::with_capacity(2);
        for reference in [&query.left, &query.right] {
            let exact = ExactFieldsQuery {
                revision_ref: reference.revision_ref.clone(),
            };
            if !exact.validate() {
                return Err(StoreError::InvalidInput);
            }
            match self.stored_fields_context_with_budget(
                &exact.revision_ref,
                state.clone(),
                cancelled,
                deadline,
                &mut budget,
                false,
            )? {
                Outcome::Page(context) => sides.push(*context),
                Outcome::TooLarge => return Ok(Outcome::TooLarge),
                Outcome::Conflict(frontier) => return Ok(Outcome::Conflict(frontier)),
            }
        }
        Ok(Outcome::Page(Box::new(sides)))
    }

    pub(crate) fn stored_fields_context_with_budget(
        &self,
        revision_ref: &str,
        state: evertrace_domain::query::ObjectReadState,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
        budget: &mut ReadDependencyBudget,
        current_support_summary: bool,
    ) -> Result<evertrace_domain::query::MetadataReadOutcome<StoredFieldsContext>, StoreError> {
        let selected = self
            .stored_reference_rows(revision_ref)?
            .into_iter()
            .filter(|row| {
                row.current_revision_id.as_deref() == Some(revision_ref)
                    && matches!(
                        row.object_kind.as_deref(),
                        Some(
                            "atom_revision"
                                | "core_membership"
                                | "procedure_revision"
                                | "procedure_usage_revision"
                                | "procedure_negative_evidence"
                                | "procedure_negative_review"
                                | "global_support_contract"
                                | "global_support_validation"
                                | "revision_proposal_revision"
                                | "semantic_digest"
                                | "task"
                                | "workstream"
                                | "work_episode"
                                | "segmentation_correction"
                                | "source_receipt"
                                | "source_observation"
                                | "attempt"
                                | "competing_attempt_group"
                                | "operation_burst"
                                | "operation"
                                | "host_occurrence"
                                | "scope_effect"
                                | "worktree"
                                | "worktree_snapshot"
                                | "worktree_transition"
                                | "integration_event"
                                | "work_binding"
                                | "recovery_capture_request"
                                | "recovery_bundle"
                                | "recovery_application_revision"
                                | "work_artifact"
                                | "experiment_run"
                                | "result_evidence"
                                | "execution_lane"
                                | "capture_receipt"
                                | "capture_receipt_revision"
                        )
                    )
            })
            .collect::<Vec<_>>();
        if selected.len() > 1 {
            return Err(StoreError::StoreCorrupt);
        }
        self.stored_fields_context_for_row(
            selected.into_iter().next(),
            state,
            cancelled,
            deadline,
            budget,
            current_support_summary,
        )
    }

    fn stored_read_dependencies(
        &self,
        row: &ObjectRow,
        payload: &JournalPayload,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
        suppressed: &mut bool,
        cohort: Option<(
            &GlobalSuccessorSupportContract,
            &GlobalSupportValidationEvent,
        )>,
    ) -> Result<Option<BTreeSet<String>>, StoreError> {
        let own_support = cohort.filter(|(contract, _)| match payload {
            JournalPayload::AtomRecorded(value) => {
                row.current_revision_id.as_ref()
                    == Some(&contract.successor_revision_or_membership_ref)
                    && value.scope == evertrace_domain::semantic::AtomScope::Global
            }
            JournalPayload::GlobalSupportContractRecorded(value) => {
                value.support_contract_revision_id == contract.support_contract_revision_id
            }
            JournalPayload::RevisionProposalRecorded(value) => {
                value.proposal_revision_id == contract.promotion_proposal_revision_id
            }
            _ => false,
        });
        let mut refs = read_dependencies_with_support(row, payload, |id| {
            !own_support.is_some_and(|(_, validation)| {
                validation.invalid_or_missing_refs.binary_search(id).is_ok()
                    && semantic::is_forgotten_atom(self.deletions.events(), id)
            })
        });
        if let JournalPayload::CaptureReceiptRecorded(capture) = payload {
            let lookup = CandidateSourceLookup::Current {
                observations: &self.source_observations,
                receipts: &self.source_receipts,
                surfaces: &self.evidence_surfaces,
            };
            let has_deletions = self.deletions.events().next().is_some();
            let mut sources = BTreeSet::new();
            let mut scopes = BTreeSet::new();
            // The archive receipt_ids index covers imports only; ordinary capture uses the same primary facts.
            for (receipt, seq) in self.source_receipts.values() {
                if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(StoreError::Io);
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(None);
                }
                // Later observations are not dependencies of this immutable coverage receipt.
                if *seq > row.source_event_seq {
                    continue;
                }
                let Some(source) = capture.source_revision_refs.iter().find(|source| {
                    source
                        .strip_prefix(receipt.source_instance_id.as_str())
                        .and_then(|suffix| suffix.strip_prefix('@'))
                        == Some(receipt.source_revision.as_str())
                }) else {
                    continue;
                };
                sources.insert(source);
                // Copy one actual witness per source/scope, not every protected record or another resident index.
                if scopes.insert((
                    source,
                    receipt.task_id,
                    receipt.repository_instance_id,
                    receipt.worktree_instance_id,
                )) {
                    refs.insert(receipt.source_observation_id.to_string());
                    if refs.len() >= READ_DEPENDENCY_LIMIT {
                        return Ok(None);
                    }
                }
                // An off-witness suppression must not leak through the coverage receipt's references/counts.
                if has_deletions {
                    *suppressed |= source_suppressed(
                        self.deletions.events(),
                        lookup
                            .suppression_refs(receipt.source_observation_id)?
                            .as_ref(),
                    );
                }
            }
            if sources.len() != capture.source_revision_refs.len() {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Ok(Some(refs))
    }

    pub(crate) fn stored_fields_context_for_row(
        &self,
        selected: Option<ObjectRow>,
        state: evertrace_domain::query::ObjectReadState,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
        budget: &mut ReadDependencyBudget,
        current_support_summary: bool,
    ) -> Result<evertrace_domain::query::MetadataReadOutcome<StoredFieldsContext>, StoreError> {
        use evertrace_domain::query::MetadataReadOutcome as Outcome;
        let mut context = StoredFieldsContext {
            state,
            selected: None,
            rows: Vec::new(),
            source_suppressed: false,
            analysis_entry: None,
            support_contract_ref: None,
            current_support_validation: None,
        };
        let Some(root) = selected else {
            return Ok(Outcome::Page(Box::new(context)));
        };
        let root_id = root.row_id.clone();
        let lane_root = root.object_kind.as_deref() == Some("execution_lane");
        let correction_root = root.object_kind.as_deref() == Some("segmentation_correction");
        let source_cohort = lane_root
            || matches!(
                root.object_kind.as_deref(),
                Some("source_receipt" | "source_observation" | "capture_receipt")
            );
        let mut effect_scope = None;
        let mut cohort = None;
        let mut pending = if let Some(value) = procedure_effect::restore(&root)? {
            if let evertrace_domain::procedure::ProcedureContextAnchor::Repository {
                repository_id,
                worktree_id,
                ..
            } = &value.context.anchor
            {
                effect_scope = Some((*repository_id, *worktree_id));
            }
            procedure_effect::read_references(&value)
        } else {
            let payload: JournalPayload = serde_json::from_str(
                root.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            use evertrace_domain::{
                procedure::ProcedureScope,
                semantic::{AtomScope, CoreScopeIdentity},
            };
            context.support_contract_ref = match &payload {
                JournalPayload::CoreMembershipRecorded(member)
                    if member.scope_identity == CoreScopeIdentity::Global =>
                {
                    Some(member.support_contract_ref)
                }
                JournalPayload::AtomRecorded(atom) if atom.scope == AtomScope::Global => self
                    .scenario_core
                    .exact_successor_support_contract(atom.revision_id, cancelled, deadline),
                JournalPayload::ProcedureRevisionRecorded(procedure)
                    if procedure.draft.scope == ProcedureScope::Global =>
                {
                    self.scenario_core.exact_successor_support_contract(
                        procedure.revision_id,
                        cancelled,
                        deadline,
                    )
                }
                _ => None,
            };
            let contract = match &payload {
                JournalPayload::GlobalSupportContractRecorded(value) => {
                    Some(value.support_contract_revision_id)
                }
                JournalPayload::GlobalSupportValidationRecorded(value) => {
                    Some(value.support_contract_ref)
                }
                _ => None,
            };
            context.current_support_validation = contract
                .and_then(|id| self.scenario_core.current_validation(id))
                .map(|event| event.validation_revision_id);
            // Only summary/search reads consume the current cohort. Full fields still bind frozen provenance.
            if current_support_summary {
                cohort = contract
                    .or(context.support_contract_ref)
                    .and_then(|id| self.scenario_core.degraded_support(id))
                    .filter(|(contract, validation)| {
                        let Ok(revision) = contract.successor_revision_or_membership_ref.parse() else {
                            return false;
                        };
                        self.atom_revisions.get(&revision).is_some_and(|(atom, _)| {
                            atom.scope == AtomScope::Global
                                && self.atoms.get(&atom.atom_id).is_some_and(|(current, _)| current.revision_id == revision)
                        }) && !matches!(&payload, JournalPayload::GlobalSupportValidationRecorded(value)
                            if value.validation_revision_id != validation.validation_revision_id)
                    });
            }
            let Some(mut refs) = self.stored_read_dependencies(
                &root,
                &payload,
                cancelled,
                deadline,
                &mut context.source_suppressed,
                cohort,
            )?
            else {
                return Ok(Outcome::TooLarge);
            };
            if let JournalPayload::WorkEpisodeRecorded(episode) = &payload
                && let Some(entry) = self.experiment_analysis_entry(episode, cancelled, deadline)?
            {
                refs.remove(&entry.result.stable_key);
                refs.extend(entry.result.revision_ref.iter().cloned());
                context.analysis_entry = Some(entry);
            }
            // Direct lane/receipt bodies inherit known physical scopes without changing source identity.
            // A lane reference in an ordinary Work read is not an aggregate lane body.
            let scoped_lane = match &payload {
                JournalPayload::ExecutionLaneRecorded(lane) => {
                    refs.insert(lane.active_capture_receipt_revision_id.to_string());
                    Some(lane.as_ref())
                }
                JournalPayload::CaptureReceiptRecorded(receipt) => {
                    let mut selected = None;
                    for (_, (lane, _)) in self
                        .execution_lane_revisions
                        .range(
                            (receipt.execution_lane_id, 1)..=(receipt.execution_lane_id, u32::MAX),
                        )
                        .rev()
                    {
                        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                            return Err(StoreError::Io);
                        }
                        budget.references += 1;
                        if std::time::Instant::now() >= deadline
                            || budget.references >= READ_DEPENDENCY_LIMIT
                        {
                            return Ok(Outcome::TooLarge);
                        }
                        if lane.active_capture_receipt_revision_id
                            == receipt.capture_receipt_revision_id
                        {
                            selected = Some(lane);
                            break;
                        }
                    }
                    Some(selected.ok_or(StoreError::StoreCorrupt)?)
                }
                _ => None,
            };
            if let Some(lane) = scoped_lane {
                if lane.operation_ids.len() >= READ_DEPENDENCY_LIMIT {
                    return Ok(Outcome::TooLarge);
                }
                for id in &lane.operation_ids {
                    if let Some((operation, _)) = self.operations.get(id) {
                        if refs.len() + operation.scope_effect_ids.len() >= READ_DEPENDENCY_LIMIT {
                            return Ok(Outcome::TooLarge);
                        }
                        for id in &operation.scope_effect_ids {
                            refs.insert(id.to_string());
                            if let Some((effect, _)) = self.scope_effects.get(id) {
                                refs.extend(effect.worktree_instance_id.map(|id| id.to_string()));
                                refs.extend(
                                    effect
                                        .pre_snapshot_id
                                        .into_iter()
                                        .chain(effect.post_snapshot_id)
                                        .map(|id| id.to_string()),
                                );
                            }
                            if refs.len() >= READ_DEPENDENCY_LIMIT {
                                return Ok(Outcome::TooLarge);
                            }
                        }
                    }
                }
            }
            refs
        };
        let mut visited = BTreeSet::new();
        let mut rows = BTreeMap::from([(root_id.clone(), root)]);
        budget.rows += 1;
        budget.bytes += rows
            .values()
            .map(|row| row.payload_json.as_ref().map_or(0, |v| v.len()) as u64)
            .sum::<u64>();
        if budget.rows > READ_DEPENDENCY_LIMIT || budget.bytes > READ_DEPENDENCY_BYTES {
            return Ok(Outcome::TooLarge);
        }
        while let Some(reference) = pending.pop_first() {
            if cancelled.load(std::sync::atomic::Ordering::SeqCst)
                || std::time::Instant::now() >= deadline
            {
                return Err(StoreError::Io);
            }
            if !visited.insert(reference.clone()) {
                continue;
            }
            budget.references += 1;
            if budget.references + pending.len() >= READ_DEPENDENCY_LIMIT
                || budget.bytes > READ_DEPENDENCY_BYTES
            {
                return Ok(Outcome::TooLarge);
            }
            for row in self.stored_reference_rows(&reference)? {
                if rows.contains_key(&row.row_id) {
                    continue;
                }
                let payload: JournalPayload = serde_json::from_str(
                    row.payload_json
                        .as_deref()
                        .ok_or(StoreError::StoreCorrupt)?,
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
                // Evidence reads use only their source cohort plus direct Task/Worktree scope facts.
                // Following a Task's unrelated request roots would incorrectly inherit their revocation or suppression.
                // A correction inherits its Episode's worktree coordinate, not later snapshots, receipts or members.
                let correction_scope_only = correction_root
                    && match &payload {
                        JournalPayload::WorkEpisodeRecorded(episode) => {
                            pending.extend(episode.worktree_instance_id.map(|id| id.to_string()));
                            true
                        }
                        JournalPayload::WorktreeInstanceRecorded(_) => true,
                        _ => false,
                    };
                let receipt_proof = (lane_root || correction_root)
                    && matches!(&payload, JournalPayload::CaptureReceiptRecorded(_));
                if !correction_scope_only
                    && (!source_cohort
                        && !matches!(&payload, JournalPayload::CaptureReceiptRecorded(_))
                        || receipt_proof
                        || matches!(
                            &payload,
                            JournalPayload::SourceReceiptRecorded(_)
                                | JournalPayload::SourceObservationRecorded(_)
                                | JournalPayload::EvidenceSurfaceRecorded(_)
                        ))
                {
                    let Some(dependencies) = self.stored_read_dependencies(
                        &row,
                        &payload,
                        cancelled,
                        deadline,
                        &mut context.source_suppressed,
                        cohort,
                    )?
                    else {
                        return Ok(Outcome::TooLarge);
                    };
                    pending.extend(dependencies);
                }
                budget.rows += 1;
                budget.bytes += row.payload_json.as_ref().map_or(0, |v| v.len()) as u64;
                if budget.rows >= READ_DEPENDENCY_LIMIT || budget.bytes > READ_DEPENDENCY_BYTES {
                    return Ok(Outcome::TooLarge);
                }
                rows.insert(row.row_id.clone(), row);
            }
        }
        let lookup = CandidateSourceLookup::Current {
            observations: &self.source_observations,
            receipts: &self.source_receipts,
            surfaces: &self.evidence_surfaces,
        };
        for reference in &visited {
            if let Ok(id) = reference.parse::<SourceObservationId>() {
                let hashes = lookup.suppression_refs(id)?;
                context.source_suppressed |=
                    source_suppressed(self.deletions.events(), hashes.as_ref());
            }
        }
        // These exact-read rows are transient. Derive physical scope here without changing business projections.
        for row in rows.values_mut() {
            if row.object_kind.as_deref() == Some("work_binding") {
                if let Some(id) = &row.workstream_id {
                    let id = id.parse().map_err(|_| StoreError::StoreCorrupt)?;
                    let (stream, _) = self.workstreams.get(&id).ok_or(StoreError::StoreCorrupt)?;
                    row.repository_id = stream.repository_instance_id.map(|id| id.to_string());
                }
                continue;
            }
            let repository = match row.object_kind.as_deref() {
                Some(
                    "worktree"
                    | "worktree_snapshot"
                    | "scope_effect"
                    | "recovery_capture_request"
                    | "recovery_bundle"
                    | "recovery_application_revision",
                ) => {
                    let payload: JournalPayload = serde_json::from_str(
                        row.payload_json
                            .as_deref()
                            .ok_or(StoreError::StoreCorrupt)?,
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                    match payload {
                        JournalPayload::WorktreeInstanceRecorded(value) => {
                            value.repository_instance_id
                        }
                        JournalPayload::ScopeEffectDerived(value) => {
                            let Some(repository) = value.repository_instance_id else {
                                continue;
                            };
                            repository
                        }
                        JournalPayload::RecoveryCaptureRequestRecorded(value) => {
                            value.repository_instance_id
                        }
                        JournalPayload::RecoveryApplicationRecorded(value) => self
                            .worktrees
                            .get(&value.target_worktree_instance_id)
                            .map(|(tree, _)| tree.repository_instance_id)
                            .ok_or(StoreError::StoreCorrupt)?,
                        JournalPayload::RecoveryBundleRecorded(value) => self
                            .worktrees
                            .get(&value.source_worktree_instance_id)
                            .map(|(tree, _)| tree.repository_instance_id)
                            .ok_or(StoreError::StoreCorrupt)?,
                        JournalPayload::WorktreeSnapshotRecorded(value) => self
                            .worktrees
                            .get(&value.worktree_instance_id)
                            .map(|(tree, _)| tree.repository_instance_id)
                            .ok_or(StoreError::StoreCorrupt)?,
                        _ => return Err(StoreError::StoreCorrupt),
                    }
                }
                _ => continue,
            };
            row.repository_id = Some(repository.to_string());
        }
        context.rows = filter_product_rows(
            rows.into_values().collect(),
            &self.deletions,
            &self.scope_purges,
            self.repository_closures.values(),
        )?;
        // Keep the anchor's read gate even if its Worktree/Task dependencies were removed by scope purge.
        // Apply transient scope only after canonical projection filtering/restore has finished.
        if let Some((repository, worktree)) = effect_scope
            && let Some(row) = context.rows.iter_mut().find(|row| row.row_id == root_id)
        {
            row.repository_id = Some(repository.to_string());
            row.worktree_id = Some(worktree.to_string());
        }
        context.selected = context
            .rows
            .iter()
            .find(|row| row.row_id == root_id)
            .cloned();
        // Only the read selection uses the existing projection coordinate as its reference.
        // Keep persisted/filter input rows canonical: a projection is not a new public object.
        if let Some(row) = &mut context.selected
            && row.object_kind.as_deref() == Some("procedure_context_effect")
        {
            row.object_id = Some(row.row_id.clone());
        }
        Ok(Outcome::Page(Box::new(context)))
    }

    fn scope_fact_visible(&self, payload: &JournalPayload, seq: u64) -> Result<bool, StoreError> {
        Ok(self.scope_fact_row(payload, seq)?.is_some())
    }

    pub(crate) fn scope_fact_row(
        &self,
        payload: &JournalPayload,
        seq: u64,
    ) -> Result<Option<ObjectRow>, StoreError> {
        if matches!(payload, JournalPayload::CaptureReceiptRecorded(_)) {
            return Ok(self
                .capture_product_rows(vec![inbox_work_row(payload, seq)?])?
                .pop());
        }
        let (kind, id, revision) = match payload {
            JournalPayload::ExecutionLaneRecorded(v) => (
                "execution_lane",
                v.execution_lane_id.to_string(),
                format!("{}@{}", v.execution_lane_id, v.lane_revision),
            ),
            JournalPayload::RepositoryInstanceRecorded(v) => (
                "repository",
                v.repository_id.to_string(),
                format!("{}@{}", v.repository_id, v.repository_revision),
            ),
            JournalPayload::WorktreeInstanceRecorded(v) => (
                "worktree",
                v.worktree_instance_id.to_string(),
                format!("{}@{}", v.worktree_instance_id, v.worktree_revision),
            ),
            JournalPayload::WorktreeTransitionRecorded(v) => (
                "worktree_transition",
                v.worktree_transition_id.to_string(),
                format!("{}@{}", v.worktree_transition_id, v.transition_revision),
            ),
            JournalPayload::WorktreeSnapshotRecorded(v) => (
                "worktree_snapshot",
                v.worktree_snapshot_id.to_string(),
                v.worktree_snapshot_id.to_string(),
            ),
            JournalPayload::TaskRecorded(v) => {
                ("task", v.task_id.to_string(), v.revision_id.to_string())
            }
            JournalPayload::WorkstreamRecorded(v) => (
                "workstream",
                v.workstream_id.to_string(),
                v.revision_id.to_string(),
            ),
            JournalPayload::WorkEpisodeRecorded(v) => (
                "work_episode",
                v.episode_id.to_string(),
                v.revision_id.to_string(),
            ),
            JournalPayload::AttemptRecorded(v) => (
                "attempt",
                v.attempt_id.to_string(),
                v.revision_id.to_string(),
            ),
            JournalPayload::ResultEvidenceRecorded(v) => (
                "result_evidence",
                v.result_evidence_id.to_string(),
                v.revision_id.to_string(),
            ),
            JournalPayload::ExperimentRunRecorded(v) => (
                "experiment_run",
                v.run_id.to_string(),
                v.revision_id.to_string(),
            ),
            JournalPayload::WorkBindingRecorded(v) => (
                "work_binding",
                v.work_binding_revision_id.to_string(),
                v.work_binding_revision_id.to_string(),
            ),
            JournalPayload::WorkCheckpointRecorded(v) => (
                "work_checkpoint",
                v.stable_key(),
                v.episode_revision_id.to_string(),
            ),
            _ => return Err(StoreError::InvalidInput),
        };
        let row = match payload {
            JournalPayload::WorkCheckpointRecorded(_) => work_identity_row(
                kind, id, revision, "derived", None, None, None, None, payload, seq,
            )?,
            JournalPayload::TaskRecorded(v) => work_identity_row(
                kind,
                id.clone(),
                revision,
                v.lifecycle.as_str(),
                Some(id),
                None,
                None,
                None,
                payload,
                seq,
            )?,
            JournalPayload::WorkstreamRecorded(v) => work_identity_row(
                kind,
                id.clone(),
                revision,
                v.status.as_str(),
                Some(v.task_id.to_string()),
                Some(id),
                v.repository_instance_id.map(|id| id.to_string()),
                v.active_worktree_instance_id.map(|id| id.to_string()),
                payload,
                seq,
            )?,
            JournalPayload::ResultEvidenceRecorded(v) => {
                let mut row = work_identity_row(
                    kind,
                    id,
                    revision.clone(),
                    v.completeness.as_str(),
                    None,
                    None,
                    None,
                    None,
                    payload,
                    seq,
                )?;
                row.row_id = format!("object:work:result_evidence:{revision}");
                row
            }
            JournalPayload::ExperimentRunRecorded(v) => {
                let mut row = work_identity_row(
                    kind,
                    id,
                    revision.clone(),
                    v.execution_status.as_str(),
                    None,
                    Some(v.workstream_id.to_string()),
                    None,
                    None,
                    payload,
                    seq,
                )?;
                row.row_id = format!("object:work:experiment_run:{revision}");
                row
            }
            JournalPayload::WorkEpisodeRecorded(v) => {
                let mut row = work_identity_row(
                    kind,
                    id,
                    revision.clone(),
                    v.lifecycle_status.as_str(),
                    Some(v.task_id.to_string()),
                    Some(v.workstream_id.to_string()),
                    v.repository_instance_id.map(|id| id.to_string()),
                    v.worktree_instance_id.map(|id| id.to_string()),
                    payload,
                    seq,
                )?;
                row.row_id = format!("object:work:work_episode:{revision}");
                row
            }
            _ => physical_object_row(ObjectFamily::Work, kind, id, revision, payload, seq)?,
        };
        Ok(self.capture_product_rows(vec![row])?.pop())
    }

    fn scope_verification_source(
        &self,
        caller: &ExecutionLane,
        evidence_lane: &ExecutionLane,
        attempt: &Attempt,
        bindings: &BTreeMap<OperationId, (&WorkBindingRevision, &u64)>,
    ) -> Result<Option<evertrace_domain::query::QueryVerificationSource>, StoreError> {
        use evertrace_domain::{
            semantic::{EvidenceCompleteness, ParserStatus, ResultScope, VerifierStatus},
            work::{
                AttemptVerification, RunContractValidity, RunExecutionStatus, RunObservability,
            },
        };
        if !matches!(
            attempt.verification,
            AttemptVerification::Passed | AttemptVerification::Failed
        ) {
            return Ok(None);
        }
        for reference in &attempt.parent_verification_refs {
            let selected = reference
                .parse::<RevisionId>()
                .ok()
                .and_then(|id| self.result_evidence_revisions.get(&id))
                .or_else(|| {
                    reference
                        .parse::<ResultEvidenceId>()
                        .ok()
                        .and_then(|id| self.result_evidence.get(&id))
                });
            let Some((result, seq)) = selected else {
                continue;
            };
            if result.result_scope != ResultScope::Complete
                || result.completeness != EvidenceCompleteness::Complete
                || result.parser_receipt.status != ParserStatus::Parsed
                || result
                    .verifier_receipt
                    .as_ref()
                    .is_none_or(|receipt| receipt.status != VerifierStatus::Passed)
                || !self.scope_fact_visible(
                    &JournalPayload::ResultEvidenceRecorded(Box::new(result.clone())),
                    *seq,
                )?
            {
                continue;
            }
            let Some((run, seq)) = self
                .experiment_run_revisions
                .get(&result.experiment_run_revision_id)
            else {
                continue;
            };
            if run.run_id != result.experiment_run_id
                || run.attempt_id != Some(attempt.attempt_id)
                || run.attempt_binding_status != AttemptBindingStatus::Resolved
                || run.workstream_id != attempt.workstream_id
                || run.strategy_contract_fingerprint != attempt.strategy_contract_fingerprint
                || run.comparison_execution_binding.is_none()
                || run.execution_status != RunExecutionStatus::Completed
                || run.observability != RunObservability::Full
                || run.contract_validity != RunContractValidity::Valid
                || !self.scope_fact_visible(
                    &JournalPayload::ExperimentRunRecorded(Box::new(run.clone())),
                    *seq,
                )?
            {
                continue;
            }
            for id in &attempt.work_binding_revision_refs {
                let Some((pinned, _)) = self.work_bindings.get(id) else {
                    continue;
                };
                let Some((binding, seq)) = bindings.get(&pinned.operation_id) else {
                    continue;
                };
                if binding.work_binding_revision_id != *id
                    || !evidence_lane.operation_ids.contains(&binding.operation_id)
                    || binding.assignment_status != AssignmentStatus::Resolved
                    || binding.primary_binding.task_id != Some(attempt.task_id)
                    || binding.primary_binding.workstream_id != Some(attempt.workstream_id)
                    || binding.primary_binding.episode_id != attempt.episode_id
                    || binding.primary_binding.attempt_id != Some(attempt.attempt_id)
                    || binding.primary_binding.experiment_run_id != Some(run.run_id)
                    || !self.scope_fact_visible(
                        &JournalPayload::WorkBindingRecorded(Box::new((*binding).clone())),
                        **seq,
                    )?
                {
                    continue;
                }
                let source = self.scope_experiment_source(evidence_lane, binding, run)?;
                if let Some(operation_revision) = source.operation_revision
                    && !source.receipt_refs.is_empty()
                {
                    // The explicit decision is Attempt.verification. Parsed metrics
                    // and the receipt verifier only establish its observed provenance.
                    return Ok(Some(evertrace_domain::query::QueryVerificationSource {
                        attempt_revision_id: attempt.revision_id,
                        caller_lane_id: caller.execution_lane_id,
                        verification_lane_id: evidence_lane.execution_lane_id,
                        result_id: result.result_evidence_id,
                        result_revision_id: result.revision_id,
                        run_revision_id: run.revision_id,
                        work_binding_revision_id: binding.work_binding_revision_id,
                        operation_id: binding.operation_id,
                        operation_revision,
                        receipt_refs: source.receipt_refs,
                    }));
                }
            }
        }
        Ok(None)
    }

    fn scope_experiment_source(
        &self,
        lane: &ExecutionLane,
        binding: &WorkBindingRevision,
        run: &ExperimentRun,
    ) -> Result<evertrace_domain::query::QueryExperimentSource, StoreError> {
        let mut source = evertrace_domain::query::QueryExperimentSource {
            work_binding_revision_id: binding.work_binding_revision_id,
            operation_revision: None,
            receipt_refs: Vec::new(),
        };
        // The canonical lane can own an Operation before its optional normalized
        // back-link is reconciled. A conflicting back-link is never accepted.
        let Some((operation, _)) =
            self.operations
                .get(&binding.operation_id)
                .filter(|(operation, _)| {
                    lane.operation_ids.contains(&operation.operation_id)
                        && operation
                            .execution_lane_id
                            .is_none_or(|id| id == lane.execution_lane_id)
                })
        else {
            return Ok(source);
        };
        source.operation_revision = Some(operation.operation_revision);
        if operation.pairing_state != evertrace_domain::evidence::PairingState::Paired
            || self.host_occurrences.get(&operation.host_occurrence_id).is_none_or(|(occurrence, _)| {
                occurrence.correlation_strength != evertrace_domain::evidence::CorrelationStrength::Exact
                    || occurrence.normalization_state == evertrace_domain::evidence::NormalizationState::NormalizationConflicted
                    || occurrence.possible_duplicate_group_id.is_some()
            })
        {
            return Ok(source);
        }
        let (references, observations) = if run.ended_at_us.is_some() {
            (
                &run.terminal_evidence_refs,
                &operation.result_source_observation_refs,
            )
        } else {
            (
                &run.source_receipt_refs,
                &operation.input_source_observation_refs,
            )
        };
        for id in references {
            if let Some((receipt, seq)) = self.source_receipts.get(id)
                && receipt.capture_completeness
                    == evertrace_domain::evidence::CaptureCompleteness::Complete
                && observations.contains(&receipt.source_observation_id)
                && !self
                    .capture_product_rows(vec![source_receipt_row(receipt, *seq)?])?
                    .is_empty()
            {
                source.receipt_refs.push(*id);
            }
        }
        Ok(source)
    }

    fn scope_capture_context(
        &self,
        anchor_lane: &ExecutionLane,
        episode: &evertrace_domain::work::WorkEpisode,
    ) -> Result<evertrace_domain::query::QueryCaptureContext, StoreError> {
        use evertrace_domain::work::{
            CaptureSummary, CoverageLevel, OrderingIntegrity, PairingIntegrity, PayloadIntegrity,
            SourceCoverage,
        };
        let relevant = episode
            .execution_lane_ids
            .iter()
            .copied()
            .chain(std::iter::once(anchor_lane.execution_lane_id))
            .collect::<BTreeSet<_>>();
        let mut receipts = Vec::new();
        let mut unavailable = Vec::new();
        let mut gaps = BTreeSet::new();
        let mut markers = BTreeSet::new();
        let mut outages = BTreeSet::new();
        for id in &relevant {
            let Some((lane, seq)) = self.execution_lanes.get(id) else {
                unavailable.push(*id);
                continue;
            };
            if *id != anchor_lane.execution_lane_id
                && !self.scope_fact_visible(
                    &JournalPayload::ExecutionLaneRecorded(Box::new(lane.clone())),
                    *seq,
                )?
            {
                unavailable.push(*id);
                continue;
            }
            let Some((receipt, seq)) = self
                .capture_receipt_revisions
                .get(&lane.active_capture_receipt_revision_id)
            else {
                unavailable.push(*id);
                continue;
            };
            if receipt.execution_lane_id != *id {
                return Err(StoreError::StoreCorrupt);
            }
            if !self.scope_fact_visible(
                &JournalPayload::CaptureReceiptRecorded(Box::new(receipt.clone())),
                *seq,
            )? {
                unavailable.push(*id);
                continue;
            }
            gaps.extend(
                receipt
                    .sequence_gaps
                    .iter()
                    .map(|gap| (*id, gap.first_sequence, gap.last_sequence)),
            );
            markers.extend(receipt.capture_gap_marker_refs.iter());
            outages.extend(receipt.capture_outage_interval_refs.iter().copied());
            receipts.push(receipt);
        }
        let mut summary = CaptureSummary::from_receipts(receipts.iter().copied())
            .map_err(|_| StoreError::StoreCorrupt)?;
        if !unavailable.is_empty() {
            summary.minimum_coverage_level = CoverageLevel::Opaque;
            summary
                .source_coverage_states
                .push(SourceCoverage::Unavailable);
            summary.source_coverage_states.sort();
            summary.source_coverage_states.dedup();
            summary
                .pairing_integrity_states
                .push(PairingIntegrity::Unavailable);
            summary.pairing_integrity_states.sort();
            summary.pairing_integrity_states.dedup();
            summary
                .payload_integrity_states
                .push(PayloadIntegrity::Unavailable);
            summary.payload_integrity_states.sort();
            summary.payload_integrity_states.dedup();
            summary
                .ordering_integrity_states
                .push(OrderingIntegrity::Unavailable);
            summary.ordering_integrity_states.sort();
            summary.ordering_integrity_states.dedup();
        }
        let gap_count = gaps
            .len()
            .checked_add(markers.len())
            .and_then(|count| count.checked_add(outages.len()))
            .and_then(|count| u64::try_from(count).ok())
            .ok_or(StoreError::StoreCorrupt)?;
        let mut receipt_ids = receipts
            .iter()
            .map(|receipt| receipt.capture_receipt_revision_id)
            .collect::<Vec<_>>();
        receipt_ids.sort();
        Ok(evertrace_domain::query::QueryCaptureContext {
            relevant_lane_ids: relevant.into_iter().collect(),
            relevant_capture_receipt_revision_ids: receipt_ids,
            unresolved_gap_count: unavailable.is_empty().then_some(gap_count),
            unavailable_lane_ids: unavailable,
            summary,
        })
    }

    fn inbox_candidates(&self) -> impl Iterator<Item = (InboxCandidate<'_>, u64)> {
        self.proposals
            .values()
            .map(|(v, s)| (InboxCandidate::Proposal(v), *s))
            .chain(
                self.scenario_core
                    .validation_entries()
                    .map(|(v, s)| (InboxCandidate::Support(v), s)),
            )
            .chain(
                self.procedure
                    .negative_review_entries()
                    .map(|(v, s)| (InboxCandidate::Negative(v), s)),
            )
            .chain(
                self.procedure
                    .state_event_entries()
                    .map(|(v, s)| (InboxCandidate::Publication(v), s)),
            )
            .chain(
                self.episode_revisions
                    .values()
                    .map(|(v, s)| (InboxCandidate::Episode(v), *s)),
            )
            .chain(
                self.work_bindings
                    .values()
                    .map(|(v, s)| (InboxCandidate::Binding(v), *s)),
            )
            .chain(
                self.competing_group_revisions
                    .values()
                    .map(|(v, s)| (InboxCandidate::Competing(v), *s)),
            )
            .chain(
                self.attempt_revisions
                    .values()
                    .map(|(v, s)| (InboxCandidate::Attempt(v), *s)),
            )
            .chain(
                self.execution_lanes
                    .values()
                    .map(|(v, s)| (InboxCandidate::Lane(v), *s)),
            )
            .chain(
                self.capture_receipts
                    .values()
                    .map(|(v, s)| (InboxCandidate::Receipt(v), *s)),
            )
            .chain(
                self.worktree_transitions
                    .values()
                    .map(|(v, s)| (InboxCandidate::Transition(v), *s)),
            )
            .chain(
                self.recovery_request_revisions
                    .values()
                    .map(|(v, s)| (InboxCandidate::Recovery(v), *s)),
            )
    }

    fn inbox_scope_visible(
        &self,
        repository: Option<RepositoryId>,
        references: impl Fn(&RepositoryClosureKeys) -> bool,
    ) -> bool {
        if self.scope_purges.events().next().is_none() {
            return true;
        }
        !repository.is_some_and(|id| {
            self.scope_purges
                .events()
                .any(|event| event.target.repository_id() == id)
        }) && !self.repository_closures.values().any(references)
    }

    fn inbox_visible(
        &self,
        value: InboxCandidate<'_>,
        deleted: &InboxDeletedProducts,
    ) -> Result<bool, StoreError> {
        let revisions = &deleted.ids.revision_ids;
        let visible = match value {
            InboxCandidate::Proposal(v) => {
                !deleted.proposals.contains(&v.proposal_id)
                    && !revisions.contains(&v.proposal_revision_id)
                    && self.inbox_scope_visible(None, |c| c.references_proposal(v))
            }
            InboxCandidate::Support(v) => {
                !revisions.contains(&v.validation_revision_id)
                    && !deleted.contracts.contains(&v.support_contract_ref)
                    && self.inbox_scope_visible(None, |c| c.references_support_validation(v))
            }
            InboxCandidate::Negative(v) => {
                let (negative, _) = self
                    .procedure
                    .negative_entry(v.negative_evidence_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                !revisions.contains(&v.review_event_id)
                    && !deleted.negatives.contains(&v.negative_evidence_id)
                    && self.inbox_scope_visible(
                        negative
                            .local_context
                            .as_ref()
                            .and_then(|c| c.repository_id),
                        |_| false,
                    )
            }
            InboxCandidate::Publication(v) => {
                let revision = self
                    .procedure
                    .current_revision_by_id(v.procedure_revision_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                !revisions.contains(&v.state_event_id)
                    && !revisions.contains(&v.procedure_revision_id)
                    && self.inbox_scope_visible(procedure_repository(revision), |c| {
                        c.references_publication(v)
                    })
            }
            InboxCandidate::Episode(v) => {
                !revisions.contains(&v.revision_id)
                    && self
                        .inbox_scope_visible(v.repository_instance_id, |c| c.references_episode(v))
            }
            InboxCandidate::Binding(v) => {
                !v.work_binding_revision_id
                    .to_string()
                    .parse::<RevisionId>()
                    .is_ok_and(|id| revisions.contains(&id))
                    && self.inbox_scope_visible(None, |c| c.references_binding(v))
            }
            InboxCandidate::Competing(v) => {
                !revisions.contains(&v.revision_id)
                    && self.inbox_scope_visible(None, |c| c.references_competing(v))
            }
            InboxCandidate::Attempt(v) => {
                !revisions.contains(&v.revision_id)
                    && self
                        .inbox_scope_visible(v.repository_instance_id, |c| c.references_attempt(v))
            }
            InboxCandidate::Lane(v) => self.inbox_scope_visible(None, |c| c.references_lane(v)),
            InboxCandidate::Receipt(v) => {
                !v.capture_receipt_revision_id
                    .to_string()
                    .parse::<RevisionId>()
                    .is_ok_and(|id| revisions.contains(&id))
                    && self.inbox_scope_visible(None, |c| c.references_capture_receipt(v))
            }
            InboxCandidate::Transition(v) => {
                self.inbox_scope_visible(None, |c| c.references_transition(v))
            }
            InboxCandidate::Recovery(v) => {
                !revisions.contains(&v.request_revision_id)
                    && self.inbox_scope_visible(None, |c| c.references_recovery_request(v))
            }
        };
        Ok(visible)
    }

    fn inbox_row(&self, value: InboxCandidate<'_>, seq: u64) -> Result<ObjectRow, StoreError> {
        match value {
            InboxCandidate::Proposal(v) => semantic_proposal_row(
                v,
                &JournalPayload::RevisionProposalRecorded(Box::new(v.clone())),
                seq,
            ),
            InboxCandidate::Support(v) => self
                .scenario_core
                .validation_row(v.validation_revision_id, PROJECTION_GENERATION),
            InboxCandidate::Negative(v) => self
                .procedure
                .negative_review_row(v.review_event_id, PROJECTION_GENERATION)?
                .ok_or(StoreError::StoreCorrupt),
            InboxCandidate::Publication(v) => self
                .procedure
                .publication_row(v.state_event_id, PROJECTION_GENERATION),
            InboxCandidate::Recovery(v) => recovery::revision_rows(
                BTreeMap::from([(v.request_revision_id, (v.clone(), seq))]),
                BTreeMap::new(),
                BTreeMap::new(),
            )?
            .pop()
            .ok_or(StoreError::StoreCorrupt),
            other => {
                let payload = match other {
                    InboxCandidate::Episode(v) => {
                        JournalPayload::WorkEpisodeRecorded(Box::new(v.clone()))
                    }
                    InboxCandidate::Binding(v) => {
                        JournalPayload::WorkBindingRecorded(Box::new(v.clone()))
                    }
                    InboxCandidate::Competing(v) => {
                        JournalPayload::CompetingAttemptGroupRecorded(Box::new(v.clone()))
                    }
                    InboxCandidate::Attempt(v) => {
                        JournalPayload::AttemptRecorded(Box::new(v.clone()))
                    }
                    InboxCandidate::Lane(v) => {
                        JournalPayload::ExecutionLaneRecorded(Box::new(v.clone()))
                    }
                    InboxCandidate::Receipt(v) => {
                        JournalPayload::CaptureReceiptRecorded(Box::new(v.clone()))
                    }
                    InboxCandidate::Transition(v) => {
                        JournalPayload::WorktreeTransitionRecorded(Box::new(v.clone()))
                    }
                    _ => return Err(StoreError::StoreCorrupt),
                };
                inbox_work_row(&payload, seq)
            }
        }
    }

    fn inbox_runs(
        &self,
        deleted: &InboxDeletedProducts,
    ) -> BTreeMap<ExperimentRunId, (&ExperimentRun, u64)> {
        let mut runs = BTreeMap::new();
        for (value, seq) in self.experiment_run_revisions.values() {
            if !deleted.ids.revision_ids.contains(&value.revision_id)
                && self.inbox_scope_visible(None, |c| c.references_run(value))
                && runs.get(&value.run_id).is_none_or(
                    |(prior, prior_seq): &(&ExperimentRun, u64)| {
                        (prior.created_at_us, *prior_seq) < (value.created_at_us, *seq)
                    },
                )
            {
                runs.insert(value.run_id, (value, *seq));
            }
        }
        runs
    }

    fn inbox_result_visible(&self, value: &ResultEvidence, deleted: &InboxDeletedProducts) -> bool {
        !deleted.ids.revision_ids.contains(&value.revision_id)
            && self.inbox_scope_visible(None, |c| c.references_result(value))
    }

    fn inbox_negative_facts(
        &self,
        review: &evertrace_domain::procedure::ProcedureNegativeReviewEvent,
        review_seq: u64,
        deleted: &InboxDeletedProducts,
        proof_limit: usize,
    ) -> Result<InboxNegativeReviewFacts, StoreError> {
        let id = review.negative_evidence_id;
        let (negative, negative_seq) = self
            .procedure
            .negative_entry(id)
            .ok_or(StoreError::StoreCorrupt)?;
        if deleted.negatives.contains(&id)
            || !self.inbox_scope_visible(
                negative
                    .local_context
                    .as_ref()
                    .and_then(|v| v.repository_id),
                |c| c.references_negative(negative),
            )
        {
            return Err(StoreError::StoreCorrupt);
        }
        let mut facts = InboxNegativeReviewFacts::default();
        facts.negatives.insert(id, negative.clone());
        facts.negative_seqs.insert(id, negative_seq);
        facts.negative_reviews.insert(id, review.clone());
        facts.negative_review_seqs.insert(id, review_seq);
        if review.status != evertrace_domain::procedure::ProcedureNegativeReviewStatus::Pending {
            return Ok(facts);
        }
        let usage = self
            .procedure
            .usage_revision_entries()
            .filter(|(v, _)| {
                v.procedure_usage_id == negative.procedure_usage_id
                    && !deleted.ids.revision_ids.contains(&v.usage_revision_id)
                    && !deleted.ids.revision_ids.contains(&v.procedure_revision_id)
                    && self.inbox_scope_visible(v.local_context.repository_id, |c| {
                        c.references_usage(v)
                    })
            })
            .max_by_key(|(v, _)| v.revision_generation)
            .map(|(v, _)| v)
            .ok_or(StoreError::StoreCorrupt)?;
        facts.usages.insert(usage.procedure_usage_id, usage.clone());
        let visible_procedure = |v: &&ProcedureRevision| {
            !deleted.ids.procedure_ids.contains(&v.procedure_id)
                && !deleted.ids.revision_ids.contains(&v.revision_id)
                && self.inbox_scope_visible(procedure_repository(v), |c| c.references_procedure(v))
        };
        if let Some(procedure) = self
            .procedure
            .current_revision_by_id(negative.procedure_revision_id)
            .filter(visible_procedure)
            && let Some(current) = self
                .procedure
                .all_revisions()
                .filter(|v| v.procedure_id == procedure.procedure_id)
                .filter(visible_procedure)
                .max_by_key(|v| v.revision_generation)
        {
            facts.current_procedure = Some(current.revision_id);
        }
        let mut publication = None;
        for (event, seq) in self.procedure.state_event_entries() {
            if event.procedure_revision_id == negative.procedure_revision_id
                && self.inbox_visible(InboxCandidate::Publication(event), deleted)?
                && publication.is_none_or(|(_, previous)| previous < seq)
            {
                publication = Some((event, seq));
            }
        }
        if let Some((event, _)) = publication {
            facts.publication = Some(event.to_state);
        }
        if let [attempt_id] = usage.attempt_ids.as_slice() {
            let mut attempt = None;
            for (value, _) in self.attempt_revisions.values() {
                if value.attempt_id == *attempt_id
                    && self.inbox_visible(InboxCandidate::Attempt(value), deleted)?
                    && attempt.is_none_or(|prior: &Attempt| {
                        prior.revision_generation < value.revision_generation
                    })
                {
                    attempt = Some(value);
                }
            }
            if let Some(attempt) = attempt {
                facts.attempts.insert(*attempt_id, attempt.clone());
            }
        }
        let proof_after = negative_seq.max(review_seq);
        let runs = self.inbox_runs(deleted);
        let mut replay = BTreeMap::new();
        let heads = negative_review_current_result_heads(
            self.result_evidence_revisions
                .values()
                .map(|(value, _)| value)
                .filter(|value| self.inbox_result_visible(value, deleted)),
        )?;
        for value in heads {
            let seq = self
                .result_evidence_revisions
                .get(&value.revision_id)
                .ok_or(StoreError::StoreCorrupt)?
                .1;
            let run = runs.get(&value.experiment_run_id).copied();
            if negative_review_result_matches(
                seq,
                proof_after,
                run.and_then(|(v, _)| v.attempt_id),
                &usage.attempt_ids,
            ) {
                replay.insert(value.result_evidence_id, (value, seq));
                if replay.len() > proof_limit + 1 {
                    replay.pop_last();
                }
            }
        }
        facts.current_result_ids = replay.values().map(|(v, _)| v.revision_id).collect();
        let mut results = replay
            .into_values()
            .map(|(v, seq)| (v.revision_id, (v, seq)))
            .collect::<BTreeMap<_, _>>();
        if negative.evidence_refs.len() <= proof_limit {
            for reference in &negative.evidence_refs {
                if let Ok(revision) = reference.parse::<RevisionId>()
                    && let Some((value, seq)) = self.result_evidence_revisions.get(&revision)
                    && self.inbox_result_visible(value, deleted)
                {
                    results.insert(revision, (value, *seq));
                }
            }
        }
        for (revision, (value, seq)) in results {
            if let Some((run, run_seq)) = runs.get(&value.experiment_run_id).copied() {
                facts
                    .runs
                    .entry(run.run_id)
                    .or_insert_with(|| (run.clone(), run_seq));
            }
            facts.results.insert(revision, value.clone());
            facts.result_seqs.insert(revision, seq);
        }
        Ok(facts)
    }

    fn inbox_deleted_products(&self) -> InboxDeletedProducts {
        let ids = product_deletion_ids(&self.deletions);
        InboxDeletedProducts {
            negatives: self.procedure.deleted_negative_ids(&ids.revision_ids),
            contracts: if ids.revision_ids.is_empty() {
                BTreeSet::new()
            } else {
                self.scenario_core
                    .deletion_owned_contracts(&ids.revision_ids, &ids.membership_ids)
            },
            proposals: proposal_ids_for_deletion(
                self.proposal_revisions.values().map(|(v, _)| v),
                &ids,
            ),
            ids,
        }
    }

    fn current_inbox_candidates<'a>(
        &'a self,
        deleted: &InboxDeletedProducts,
    ) -> Result<impl Iterator<Item = (String, InboxCandidate<'a>, u64)> + use<'a>, StoreError> {
        // The request retains borrowed current identities, never their payloads.
        // This is O(current identities) temporary metadata and one history scan;
        // the returned context and serialized bodies are limited to this page.
        let mut current = BTreeMap::<String, (u64, String, InboxCandidate<'_>, u64)>::new();
        let mut resumed_sources = BTreeSet::new();
        for (value, seq) in self.inbox_candidates() {
            if !self.inbox_visible(value, deleted)? {
                continue;
            }
            if let InboxCandidate::Attempt(child) = value
                && child.revision_generation == 1
                && child.predecessor_revision_id.is_none()
                && let Some(source) = child.resumes_from_attempt_id
            {
                resumed_sources.insert(source);
            }
            let (key, rank, row_id) = value.identity(seq);
            if inbox_current_replaces(
                current
                    .get(&key)
                    .map(|(rank, row, _, _)| (*rank, row.as_str())),
                rank,
                &row_id,
            )? {
                current.insert(key, (rank, row_id, value, seq));
            }
        }
        Ok(current.into_values().filter_map(move |(_, row_id, value, seq)| {
            (value.actionable()
                && !matches!(value, InboxCandidate::Attempt(v) if resumed_sources.contains(&v.attempt_id)))
                .then_some((row_id, value, seq))
        }))
    }

    pub(crate) fn inbox_current_context(
        &self,
        after: Option<&str>,
        limit: usize,
        proof_limit: usize,
        has_failed_job: bool,
    ) -> Result<InboxCurrentContext, StoreError> {
        if limit == 0 || limit > 64 || proof_limit == 0 {
            return Err(StoreError::InvalidInput);
        }
        let deleted = self.inbox_deleted_products();
        let mut candidates = BTreeMap::new();
        for (row_id, value, seq) in self.current_inbox_candidates(&deleted)? {
            if after.is_some_and(|after| row_id.as_str() <= after) {
                continue;
            }
            candidates.insert(row_id, (value, seq));
            if candidates.len() > limit + 1 {
                candidates.pop_last();
            }
        }
        let mut selected = candidates
            .into_iter()
            .map(|(row_id, (value, seq))| (value, seq, row_id))
            .collect::<Vec<_>>();
        let next_cursor = (selected.len() > limit).then(|| selected[limit - 1].2.clone());
        selected.truncate(limit);
        self.materialize_inbox(selected, &deleted, proof_limit, has_failed_job, next_cursor)
    }

    fn materialize_inbox(
        &self,
        selected: Vec<(InboxCandidate<'_>, u64, String)>,
        deleted: &InboxDeletedProducts,
        proof_limit: usize,
        has_failed_job: bool,
        next_cursor: Option<String>,
    ) -> Result<InboxCurrentContext, StoreError> {
        let mut items = Vec::with_capacity(selected.len());
        let mut negative_reviews = BTreeMap::new();
        for (value, seq, row_id) in selected {
            let row = self.inbox_row(value, seq)?;
            if row.row_id != row_id {
                return Err(StoreError::StoreCorrupt);
            }
            if let InboxCandidate::Negative(review) = value {
                negative_reviews.insert(
                    review.negative_evidence_id,
                    self.inbox_negative_facts(review, seq, deleted, proof_limit)?,
                );
            }
            items.push(row);
        }
        Ok(InboxCurrentContext {
            frontier: self.frontier,
            has_failed_job,
            items,
            negative_reviews,
            next_cursor,
        })
    }

    pub(crate) fn memories_current_context(
        &self,
        after: Option<&str>,
        limit: usize,
        has_failed_job: bool,
    ) -> Result<MemoriesCurrentContext, StoreError> {
        if limit == 0 || limit > 64 {
            return Err(StoreError::InvalidInput);
        }
        let deleted = product_deletion_ids(&self.deletions);
        let removed_contracts = self
            .scenario_core
            .deletion_owned_contracts(&deleted.revision_ids, &deleted.membership_ids);
        let mut items = Vec::with_capacity(limit + 1);
        let mut cursor = after.map(str::to_owned);
        while items.len() <= limit {
            let capacity = limit + 1 - items.len();
            let mut candidates = BTreeMap::new();
            let mut offer = |candidate| {
                let key = MemoriesCandidate::row_id(candidate);
                if cursor.as_deref().is_some_and(|after| key.as_str() <= after) {
                    return;
                }
                candidates.insert(key, candidate);
                if candidates.len() > capacity {
                    candidates.pop_last();
                }
            };
            for (value, seq) in self.atom_revisions.values() {
                offer(MemoriesCandidate::Atom(value, *seq));
            }
            for value in self.scenario_core.all_membership_revisions() {
                let (_, seq) = self
                    .scenario_core
                    .membership_revision_entry(value.membership_revision_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                offer(MemoriesCandidate::Membership(value, seq));
            }
            for value in self.procedure.all_revisions() {
                let (_, seq) = self
                    .procedure
                    .revision_entry(value.revision_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                offer(MemoriesCandidate::Procedure(value, seq));
            }
            for (value, seq) in self.proposal_revisions.values() {
                offer(MemoriesCandidate::Proposal(value, *seq));
            }
            for (value, seq) in self.synthesis.digests.values() {
                offer(MemoriesCandidate::Digest(value, *seq));
            }
            if candidates.is_empty() {
                break;
            }
            for (key, candidate) in candidates {
                cursor = Some(key);
                // Deletion closes over the whole logical proposal, including
                // accepted creates whose earlier revisions had no target.
                if let MemoriesCandidate::Proposal(value, _) = candidate
                    && !deleted.revision_ids.is_empty()
                    && self.proposal_revisions.values().any(|(previous, _)| {
                        previous.proposal_id == value.proposal_id
                            && proposal_targets_deleted(
                                previous,
                                &deleted.atom_ids,
                                &deleted.procedure_ids,
                                &deleted.membership_ids,
                            )
                    })
                {
                    continue;
                }
                let row = self.memory_candidate_row(candidate, &removed_contracts)?;
                items.extend(filter_product_rows(
                    vec![row],
                    &self.deletions,
                    &self.scope_purges,
                    self.repository_closures.values(),
                )?);
            }
        }
        let next_cursor = (items.len() > limit).then(|| items[limit - 1].row_id.clone());
        items.truncate(limit);
        let current_proposal_revisions = items
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("revision_proposal_revision"))
            .filter_map(|row| row.object_id.as_deref()?.parse::<RevisionProposalId>().ok())
            .filter_map(|id| self.proposals.get(&id).map(|(v, _)| v.proposal_revision_id))
            .collect();
        Ok(MemoriesCurrentContext {
            frontier: self.frontier,
            has_failed_job,
            items,
            current_proposal_revisions,
            next_cursor,
        })
    }

    pub(crate) fn capture_current_context(
        &self,
        after: Option<&str>,
        exact: Option<&str>,
        limit: usize,
        has_failed_job: bool,
    ) -> Result<CaptureCurrentContext, StoreError> {
        if limit == 0 || limit > 64 {
            return Err(StoreError::InvalidInput);
        }
        let observation_prefix = "object:evidence:source_observation:";
        let receipt_prefix = "object:evidence:source_receipt:";
        let mut selected = Vec::new();
        if let Some(reference) = exact {
            if let Ok(id) = reference
                .strip_prefix(observation_prefix)
                .unwrap_or(reference)
                .parse::<SourceObservationId>()
                && (reference == id.to_string() || reference == format!("{observation_prefix}{id}"))
                && let Some((value, seq)) = self.source_observations.get(&id)
            {
                selected.extend(
                    self.capture_product_rows(vec![source_observation_row(value.as_ref(), *seq)?])?
                        .into_iter()
                        .map(|row| (row, id)),
                );
            }
            if let Ok(id) = reference
                .strip_prefix(receipt_prefix)
                .unwrap_or(reference)
                .parse::<SourceReceiptId>()
                && (reference == id.to_string() || reference == format!("{receipt_prefix}{id}"))
                && let Some((value, seq)) = self.source_receipts.get(&id)
            {
                selected.extend(
                    self.capture_product_rows(vec![source_receipt_row(value.as_ref(), *seq)?])?
                        .into_iter()
                        .map(|row| (row, value.source_observation_id)),
                );
            }
        } else {
            let cursor_id = after
                .and_then(|cursor| cursor.strip_prefix(observation_prefix))
                .and_then(|value| {
                    value
                        .parse::<SourceObservationId>()
                        .ok()
                        .filter(|id| id.to_string() == value)
                });
            let start = cursor_id.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
            for (id, (value, seq)) in self
                .source_observations
                .range((start, std::ops::Bound::Unbounded))
            {
                if after
                    .is_some_and(|cursor| format!("{observation_prefix}{id}").as_str() <= cursor)
                    || (self.scope_purges.events().next().is_some()
                        && self
                            .repository_closures
                            .values()
                            .any(|closure| closure.references_source_observation(value)))
                {
                    continue;
                }
                // Observation row IDs are digest IDs, not deletable semantic
                // revision UUIDs. Product membership here is the same borrowed
                // repository closure predicate used by the full row filter.
                selected.push((source_observation_row(value.as_ref(), *seq)?, *id));
                if selected.len() > limit {
                    break;
                }
            }
        }
        let next_cursor = (selected.len() > limit).then(|| selected[limit - 1].0.row_id.clone());
        selected.truncate(limit);
        Ok(CaptureCurrentContext {
            frontier: self.frontier,
            has_failed_job,
            items: self.capture_selected_items(selected, true)?,
            next_cursor,
        })
    }

    pub(crate) fn source_canary_context(
        &self,
        seeds: &[SourceObservationId; 3],
        source_revision: &str,
        has_failed_job: bool,
    ) -> Result<CaptureCurrentContext, StoreError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(40);
        let instances = seeds
            .iter()
            .map(|id| {
                self.source_observations
                    .get(id)
                    .filter(|(value, _)| value.source_revision.as_str() == source_revision)
                    .map(|(value, _)| value.source_instance_id.clone())
                    .ok_or(StoreError::InvalidInput)
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        if instances.len() != 3 {
            return Err(StoreError::InvalidInput);
        }
        let mut selected = Vec::new();
        let mut bytes = 0;
        for (id, (value, seq)) in self.source_observations.iter() {
            if std::time::Instant::now() >= deadline {
                return Err(StoreError::InvalidInput);
            }
            if value.source_revision.as_str() != source_revision
                || value.source_role != evertrace_domain::evidence::SourceRole::Tool
                || !instances.contains(&value.source_instance_id)
            {
                continue;
            }
            let mut visible =
                self.capture_product_rows(vec![source_observation_row(value.as_ref(), *seq)?])?;
            let row = visible.pop().ok_or(StoreError::InvalidInput)?;
            bytes += row.payload_json.as_ref().map_or(0, |payload| payload.len());
            if selected.len() == 64 || bytes > 2 * 1024 * 1024 {
                return Err(StoreError::InvalidInput);
            }
            selected.push((row, *id));
        }
        let items = self.capture_selected_items(selected, false)?;
        let size: usize = items
            .iter()
            .flat_map(|item| item.source_rows.iter().chain(&item.scope_rows))
            .map(|row| row.payload_json.as_ref().map_or(0, |payload| payload.len()))
            .sum();
        if size > 2 * 1024 * 1024 || std::time::Instant::now() >= deadline {
            return Err(StoreError::InvalidInput);
        }
        Ok(CaptureCurrentContext {
            frontier: self.frontier,
            has_failed_job,
            items,
            next_cursor: None,
        })
    }

    fn capture_selected_items(
        &self,
        selected: Vec<(ObjectRow, SourceObservationId)>,
        with_directory: bool,
    ) -> Result<Vec<CaptureCurrentItem>, StoreError> {
        let mut items = Vec::with_capacity(selected.len());
        for (selected, id) in selected {
            let observation = self.source_observations.get(&id);
            let receipt_id = if selected.object_kind.as_deref() == Some("source_receipt") {
                selected.object_id.as_deref().and_then(|id| id.parse().ok())
            } else {
                observation.map(|(value, _)| value.source_receipt_ref)
            };
            let receipt = receipt_id.and_then(|id| self.source_receipts.get(&id));
            let mut source_rows = Vec::new();
            if let Some((value, seq)) = observation {
                source_rows.push(source_observation_row(value.as_ref(), *seq)?);
            }
            if let Some((value, seq)) = receipt {
                source_rows.push(source_receipt_row(value.as_ref(), *seq)?);
            }
            if let Some((value, seq)) = self.evidence_surfaces.get(&id) {
                source_rows.push(surface_row(id, value.as_ref(), *seq)?);
            }
            let source_rows = self.capture_product_rows(source_rows)?;
            if !source_rows.iter().any(|row| row.row_id == selected.row_id) {
                return Err(StoreError::StoreCorrupt);
            }
            let mut scope_rows = Vec::new();
            let task_ids = source_rows
                .iter()
                .filter_map(|row| row.task_id.as_deref())
                .collect::<BTreeSet<_>>();
            for id in task_ids {
                let id = id.parse().map_err(|_| StoreError::StoreCorrupt)?;
                if let Some((value, seq)) = self.tasks.get(&id) {
                    scope_rows.push(work_identity_row(
                        "task",
                        id.to_string(),
                        value.revision_id.to_string(),
                        value.lifecycle.as_str(),
                        Some(id.to_string()),
                        None,
                        None,
                        None,
                        &JournalPayload::TaskRecorded(Box::new(value.clone())),
                        *seq,
                    )?);
                }
            }
            let worktree_ids = source_rows
                .iter()
                .filter_map(|row| row.worktree_id.as_deref())
                .collect::<BTreeSet<_>>();
            for id in worktree_ids {
                let id = id.parse().map_err(|_| StoreError::StoreCorrupt)?;
                if let Some((value, seq)) = self.worktrees.get(&id) {
                    scope_rows.push(physical_object_row(
                        ObjectFamily::Work,
                        "worktree",
                        id.to_string(),
                        format!("{id}@{}", value.worktree_revision),
                        &JournalPayload::WorktreeInstanceRecorded(Box::new(value.clone())),
                        *seq,
                    )?);
                }
            }
            let scope_rows = self.capture_product_rows(scope_rows)?;
            let mut directory = None;
            if with_directory && let Some((receipt, _)) = receipt {
                let mut matched = 0;
                for current in self.session_imports.values().filter(|current| {
                    current.source_instance_id.as_deref()
                        == Some(receipt.source_instance_id.as_str())
                }) {
                    if self
                        .capture_product_rows(vec![crate::session_import::current_row(
                            current,
                            PROJECTION_GENERATION,
                        )?])?
                        .is_empty()
                    {
                        continue;
                    }
                    matched += 1;
                    if matched > 1 {
                        directory = None;
                        break;
                    }
                    if current.metadata.source_revision == receipt.source_revision {
                        directory = current.metadata.workspace_hint.clone();
                    }
                }
            }
            let lookup = CandidateSourceLookup::Current {
                observations: &self.source_observations,
                receipts: &self.source_receipts,
                surfaces: &self.evidence_surfaces,
            };
            let suppressed = self.deletions.events().next().is_some()
                && source_rows
                    .iter()
                    .any(|row| row.object_kind.as_deref() == Some("evidence_surface"))
                && source_rows
                    .iter()
                    .any(|row| row.object_kind.as_deref() == Some("source_receipt"))
                && source_suppressed(
                    self.deletions.events(),
                    lookup.suppression_refs(id)?.as_ref(),
                );
            items.push(CaptureCurrentItem {
                selected,
                source_rows,
                scope_rows,
                directory,
                suppressed,
            });
        }
        Ok(items)
    }

    fn capture_product_rows(&self, rows: Vec<ObjectRow>) -> Result<Vec<ObjectRow>, StoreError> {
        filter_product_rows(
            rows,
            &self.deletions,
            &self.scope_purges,
            self.repository_closures.values(),
        )
    }

    pub(crate) fn queued_gc_jobs(&self) -> Vec<DurableJob> {
        self.jobs
            .values()
            .filter(|job| {
                job.kind == crate::optimize::GC_ALGORITHM_REVISION && job.state == JobStatus::Queued
            })
            .cloned()
            .collect()
    }

    pub(crate) fn session_import_context(
        &self,
        frontier: u64,
        source: &str,
    ) -> Result<Option<crate::SessionImportContext>, StoreError> {
        self.session_import_context_with_repository(frontier, source, None)
    }

    pub(crate) fn session_import_context_with_repository(
        &self,
        frontier: u64,
        source: &str,
        repository_locator: Option<(evertrace_domain::repository::FilesystemIdentity, &str)>,
    ) -> Result<Option<crate::SessionImportContext>, StoreError> {
        let Some(current) = self.session_imports.get(source) else {
            return Ok(None);
        };
        let job = match self.import_jobs.get(source) {
            Some(ids) if ids.len() > 1 => return Err(StoreError::StoreCorrupt),
            Some(ids) => ids.first().and_then(|id| self.jobs.get(id)).cloned(),
            None => None,
        };
        let watermarks = self.source_watermarks.get(&current.source_instance());
        let watermark = watermarks
            .and_then(|state| state.revisions.get(&current.metadata.source_revision))
            .cloned();
        let previous_revision = if watermark.is_some() {
            None
        } else if let Some(state) = watermarks {
            // Native replacement rows introduce archive revisions. Their first
            // admission order selects writer state, not source event chronology.
            // A later watermark or repeated descriptor must not retarget it.
            let ordinal = |revision: &SourceRevision| {
                state
                    .revision_admissions
                    .get(revision)
                    .copied()
                    .unwrap_or(0)
            };
            let last = state
                .revisions
                .keys()
                .map(&ordinal)
                .max()
                .ok_or(StoreError::StoreCorrupt)?;
            let mut latest = state
                .revisions
                .keys()
                .filter(|revision| ordinal(revision) == last);
            let previous = latest.next().cloned().ok_or(StoreError::StoreCorrupt)?;
            if latest.next().is_some() {
                return Err(StoreError::StoreCorrupt);
            }
            Some(previous)
        } else {
            None
        };
        let source_ref = source_revision_ref(
            &evertrace_domain::evidence::SourceInstanceId::parse(current.source_instance())
                .map_err(|_| StoreError::StoreCorrupt)?,
            &current.metadata.source_revision,
        );
        validate_prospective_origin_context(
            &current.metadata,
            &self.worktree_snapshots,
            &self.worktrees,
            &self.repositories,
        )?;
        let origin_snapshot = current
            .metadata
            .prospective_origin
            .as_ref()
            .map(|origin| {
                self.worktree_snapshots
                    .get(&origin.snapshot_ref)
                    .map(|(snapshot, _)| snapshot.clone())
                    .ok_or(StoreError::StoreCorrupt)
            })
            .transpose()?;
        let origin_worktree = origin_snapshot
            .as_ref()
            .map(|snapshot| {
                self.worktrees
                    .get(&snapshot.worktree_instance_id)
                    .map(|(worktree, _)| worktree.clone())
                    .ok_or(StoreError::StoreCorrupt)
            })
            .transpose()?;
        let repository = current
            .metadata
            .resolved_repository_instance_id
            .and_then(|id| self.repositories.get(&id))
            .map(|(value, _)| value.clone());
        let worktree = current
            .metadata
            .resolved_worktree_instance_id
            .and_then(|id| self.worktrees.get(&id))
            .map(|(value, _)| value.clone());
        let candidates = current
            .metadata
            .read_restrictions()
            .chain(self.repositories.values().filter_map(|(repository, _)| {
                current
                    .metadata
                    .repository_candidate(repository)
                    .then_some(repository.repository_id)
            }))
            .chain(self.worktrees.values().filter_map(|(worktree, _)| {
                worktree
                    .path_history
                    .iter()
                    .any(|path| current.metadata.workspace_matches_path(&path.path))
                    .then_some(worktree.repository_instance_id)
            }));
        let located = self.repositories.values().filter_map(|(repository, _)| {
            repository_locator
                .is_some_and(|(identity, path)| {
                    repository.common_dir_filesystem == Some(identity)
                        || repository.git_common_dir_path.as_deref() == Some(path)
                })
                .then_some(repository.repository_id)
        });
        let mut read_ids = BTreeSet::new();
        for id in candidates.chain(located).chain(
            origin_worktree
                .as_ref()
                .map(|value| value.repository_instance_id),
        ) {
            read_ids.insert(id);
            if read_ids.len() > crate::session_import::MAX_REPOSITORY_READ_RESTRICTIONS {
                return Err(StoreError::InvalidInput);
            }
        }
        let read_repositories = read_ids
            .iter()
            .map(|id| {
                self.repositories
                    .get(id)
                    .map(|(value, _)| value.clone())
                    .ok_or(StoreError::StoreCorrupt)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut read_worktrees = BTreeMap::new();
        if let Some(worktree) = origin_worktree {
            read_worktrees.insert(worktree.worktree_instance_id, worktree);
        }
        for (worktree, _) in self
            .worktrees
            .values()
            .filter(|(worktree, _)| read_ids.contains(&worktree.repository_instance_id))
        {
            read_worktrees.insert(worktree.worktree_instance_id, worktree.clone());
            if read_worktrees.len() > 64 {
                return Err(StoreError::InvalidInput);
            }
        }
        let read_worktrees = read_worktrees.into_values().collect::<Vec<_>>();
        if read_worktrees.len() > 64 {
            return Err(StoreError::InvalidInput);
        }
        // Current snapshots are always present, regardless of historical size.
        // One additional snapshot per repository/HEAD suffices for continuity;
        // an omitted HEAD is explicitly unknown, never a negative proof.
        let mut snapshots_by_id = BTreeMap::new();
        if let Some(snapshot) = origin_snapshot {
            snapshots_by_id.insert(snapshot.worktree_snapshot_id, snapshot);
        }
        for snapshot in read_worktrees
            .iter()
            .filter_map(|worktree| worktree.current_snapshot_id)
            .filter_map(|id| self.worktree_snapshots.get(&id))
            .map(|(snapshot, _)| snapshot.clone())
        {
            snapshots_by_id.insert(snapshot.worktree_snapshot_id, snapshot);
        }
        if snapshots_by_id.len() > 64 {
            return Err(StoreError::InvalidInput);
        }
        let mut incomplete_history = BTreeSet::new();
        if repository_locator.is_some() {
            let related_worktrees = read_worktrees
                .iter()
                .map(|tree| (tree.worktree_instance_id, tree.repository_instance_id))
                .collect::<BTreeMap<_, _>>();
            // Borrow head strings from admission state, not the bounded output
            // vector that is extended below.
            let mut represented_heads = read_worktrees
                .iter()
                .filter_map(|tree| {
                    tree.current_snapshot_id
                        .and_then(|id| self.worktree_snapshots.get(&id))
                        .map(|(snapshot, _)| {
                            (tree.repository_instance_id, snapshot.head_oid.as_deref())
                        })
                })
                .collect::<BTreeSet<_>>();
            for (snapshot, _) in self.worktree_snapshots.values() {
                let Some(repository_id) = related_worktrees.get(&snapshot.worktree_instance_id)
                else {
                    continue;
                };
                let head = (*repository_id, snapshot.head_oid.as_deref());
                if represented_heads.contains(&head) {
                    continue;
                }
                if snapshots_by_id.contains_key(&snapshot.worktree_snapshot_id) {
                    represented_heads.insert(head);
                    continue;
                }
                if snapshots_by_id.len() < 64 {
                    represented_heads.insert(head);
                    snapshots_by_id.insert(snapshot.worktree_snapshot_id, snapshot.clone());
                } else {
                    incomplete_history.insert(*repository_id);
                }
            }
        }
        let read_snapshots = snapshots_by_id.into_values().collect::<Vec<_>>();
        let repository_purged = read_repositories.iter().any(|repository| {
            current
                .metadata
                .read_restrictions()
                .any(|id| id == repository.repository_id)
                && self
                    .scope_purges
                    .current(repository.repository_id)
                    .is_some()
        }) || current
            .metadata
            .resolved_repository_instance_id
            .is_some_and(|id| self.scope_purges.current(id).is_some())
            || worktree.as_ref().is_some_and(|value| {
                self.scope_purges
                    .current(value.repository_instance_id)
                    .is_some()
            });
        Ok(Some(crate::SessionImportContext {
            frontier,
            current: current.clone(),
            job,
            watermark,
            previous_revision,
            recorded_prefix_end: self
                .source_ranges
                .get(&source_ref)
                .and_then(KnownSourceRange::last_sequence),
            repository,
            worktree,
            repository_purged,
            read_repositories,
            read_worktrees,
            read_snapshots,
            incomplete_repository_history: incomplete_history.into_iter().collect(),
        }))
    }

    pub(crate) fn source_observation_repository_read_context(
        &self,
        selector: &crate::session_import::SourceObservationRepositorySelector,
    ) -> Result<RepositoryReadContext, StoreError> {
        let ids =
            source_observation_raw_repository_ids(&self.repositories, &self.worktrees, selector)?;
        self.repository_read_context(&ids)
    }

    pub(crate) fn source_observation_journal_seq(&self, id: SourceObservationId) -> Option<u64> {
        self.source_observations.get(&id).map(|(_, seq)| *seq)
    }

    pub(crate) fn source_observation_revision_has_facts(
        &self,
        source: &SourceInstanceId,
        revision: &SourceRevision,
    ) -> bool {
        session_import_revision_has_facts(
            &self.source_watermarks,
            &self.source_ranges,
            source,
            revision,
        )
    }

    pub(crate) fn archived_revision_witness_refs(
        &self,
        source: &SourceInstanceId,
        revision: &SourceRevision,
    ) -> Result<Vec<SourceObservationId>, StoreError> {
        let Some(range) = self
            .source_ranges
            .get(&source_revision_ref(source, revision))
        else {
            return Ok(Vec::new());
        };
        let mut refs = Vec::new();
        // Reuse the import's source-local locator; do not scan the corpus or grow a second index.
        for id in range.receipt_ids.values().flatten().take(16) {
            let (receipt, _) = self
                .source_receipts
                .get(id)
                .ok_or(StoreError::StoreCorrupt)?;
            if &receipt.source_instance_id != source || &receipt.source_revision != revision {
                return Err(StoreError::StoreCorrupt);
            }
            if self
                .evidence_surfaces
                .contains_key(&receipt.source_observation_id)
            {
                refs.push(receipt.source_observation_id);
            }
        }
        Ok(refs)
    }

    pub(crate) fn source_observation_guard_matches(
        &self,
        guard: &crate::session_import::SourceObservationGuard,
    ) -> Result<bool, StoreError> {
        for (key, expected) in &guard.source_slots {
            if self.session_imports.get(key) != expected.as_ref() {
                return Ok(false);
            }
        }
        for expected in &guard.source_progress {
            let current = self
                .source_watermarks
                .get(expected.source_instance_id.as_str())
                .and_then(|state| state.revisions.get(&expected.source_revision))
                .cloned();
            let source_ref =
                source_revision_ref(&expected.source_instance_id, &expected.source_revision);
            let recorded_prefix_end = self
                .source_ranges
                .get(&source_ref)
                .and_then(KnownSourceRange::last_sequence);
            if current != expected.watermark || recorded_prefix_end != expected.recorded_prefix_end
            {
                return Ok(false);
            }
        }
        if self.source_observation_revision_has_facts(
            &guard.selector.source_instance_id,
            &guard.selector.source_revision,
        ) {
            return Ok(false);
        }
        let raw =
            self.source_observation_repository_read_context(&guard.selector.s11.repository)?;
        if raw.repositories != guard.raw_repositories || raw.purged != guard.raw_purged {
            return Ok(false);
        }
        Ok(self.source_observation_s11_facts(&guard.selector.s11)? == guard.s11_facts)
    }

    fn source_observation_s11_facts(
        &self,
        selector: &crate::session_import::SourceObservationS11Selector,
    ) -> Result<crate::session_import::SourceObservationS11Facts, StoreError> {
        let (repository_ids, worktree_ids, snapshot_ids) = source_observation_s11_candidate_ids(
            &self.repositories,
            &self.worktrees,
            &self.worktree_snapshots,
            selector,
        );
        let mut rows = Vec::new();
        for id in repository_ids {
            if let Some((value, seq)) = self.repositories.get(&id) {
                rows.push(physical_object_row(
                    ObjectFamily::Work,
                    "repository",
                    id.to_string(),
                    format!("{}@{}", id, value.repository_revision),
                    &JournalPayload::RepositoryInstanceRecorded(Box::new(value.clone())),
                    *seq,
                )?);
            }
        }
        for id in worktree_ids {
            if let Some((value, seq)) = self.worktrees.get(&id) {
                rows.push(physical_object_row(
                    ObjectFamily::Work,
                    "worktree",
                    id.to_string(),
                    format!("{}@{}", id, value.worktree_revision),
                    &JournalPayload::WorktreeInstanceRecorded(Box::new(value.clone())),
                    *seq,
                )?);
            }
        }
        for id in snapshot_ids {
            if let Some((value, seq)) = self.worktree_snapshots.get(&id) {
                rows.push(physical_object_row(
                    ObjectFamily::Work,
                    "worktree_snapshot",
                    id.to_string(),
                    id.to_string(),
                    &JournalPayload::WorktreeSnapshotRecorded(Box::new(value.clone())),
                    *seq,
                )?);
            }
        }
        let rows = filter_product_rows(
            rows,
            &self.deletions,
            &self.scope_purges,
            self.repository_closures.values(),
        )?;
        let view = crate::repository::RepositoryCurrentView::from_rows(self.frontier, &rows)?;
        Ok(crate::session_import::SourceObservationS11Facts::select(
            &view, selector,
        ))
    }

    pub(crate) fn session_import_contexts(
        &self,
        frontier: u64,
        after: Option<&str>,
        limit: usize,
    ) -> Result<crate::SessionImportSelection, StoreError> {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        if limit == 0 || limit > 32 {
            return Err(StoreError::InvalidInput);
        }
        let following = self.import_jobs.range((
            after.map_or(Unbounded, |value| Excluded(value.to_owned())),
            Unbounded,
        ));
        let wrapped = self.import_jobs.range((
            Unbounded,
            after.map_or(Excluded(String::new()), |value| Included(value.to_owned())),
        ));
        let selected = following
            .chain(wrapped)
            .filter(|(source, _)| {
                self.session_imports.get(*source).is_some_and(|current| {
                    matches!(
                        current.body_state,
                        crate::SessionBodyState::Queued
                            | crate::SessionBodyState::Importing
                            | crate::SessionBodyState::Partial
                    )
                })
            })
            .take(limit + 1)
            .collect::<Vec<_>>();
        Ok(crate::SessionImportSelection {
            has_more: selected.len() > limit,
            contexts: selected
                .into_iter()
                .take(limit)
                .map(|(source, _)| {
                    self.session_import_context(frontier, source)?
                        .ok_or(StoreError::StoreCorrupt)
                })
                .collect::<Result<_, _>>()?,
        })
    }

    /// Assemble the whole catalog resolver closure from the validated
    /// admission state. Unlike `project`, this only formats the repository,
    /// import-current families the catalog actually reads;
    /// it still passes them through the same deletion and repository-purge
    /// closure before the existing typed reducers decode them.
    pub(crate) fn session_catalog_current_context(
        &self,
    ) -> Result<crate::SessionCatalogCurrentContext, StoreError> {
        let repository_closures = self
            .repository_closures
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let mut rows = Vec::new();
        rows.extend(
            self.session_imports
                .values()
                .map(|value| crate::session_import::current_row(value, PROJECTION_GENERATION))
                .collect::<Result<Vec<_>, _>>()?,
        );
        for (id, (value, seq)) in &self.repositories {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "repository",
                id.to_string(),
                format!("{}@{}", id, value.repository_revision),
                &JournalPayload::RepositoryInstanceRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        for (id, (value, seq)) in &self.worktrees {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "worktree",
                id.to_string(),
                format!("{}@{}", id, value.worktree_revision),
                &JournalPayload::WorktreeInstanceRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        for (id, (value, seq)) in &self.worktree_snapshots {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "worktree_snapshot",
                id.to_string(),
                id.to_string(),
                &JournalPayload::WorktreeSnapshotRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        for (value, seq) in self.worktree_transitions.values() {
            rows.push(inbox_work_row(
                &JournalPayload::WorktreeTransitionRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        for (id, (value, seq)) in &self.integration_events {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "integration_event",
                id.to_string(),
                id.to_string(),
                &JournalPayload::IntegrationEventRecorded(Box::new(value.clone())),
                *seq,
            )?);
        }
        let rows = filter_product_rows(
            rows,
            &self.deletions,
            &self.scope_purges,
            repository_closures.iter(),
        )?;
        let frontier = self.frontier;
        Ok(crate::SessionCatalogCurrentContext {
            frontier,
            repositories: crate::repository::RepositoryCurrentView::from_rows(frontier, &rows)?,
            sessions: crate::session_import::SessionImportCurrentView::from_rows(frontier, &rows)?,
        })
    }

    pub(crate) fn session_import_prefix_page(
        &self,
        frontier: u64,
        request: &crate::SessionImportPrefixRequest,
    ) -> Result<crate::SessionImportPrefixPage, StoreError> {
        use std::ops::Bound::{Excluded, Included};
        let crate::SessionImportPrefixRequest {
            source,
            revision,
            after,
            end,
            max_records: limit,
            max_bytes,
        } = request;
        let (after, end, limit, max_bytes) = (*after, *end, *limit, *max_bytes);
        if limit == 0 || limit > 16 || max_bytes == 0 || after >= end {
            return Err(StoreError::InvalidInput);
        }
        let current = self
            .session_import_context(frontier, source)?
            .ok_or(StoreError::InvalidInput)?;
        if current.repository_purged || &current.current.metadata.source_revision != revision {
            return Err(StoreError::InvalidInput);
        }
        let instance =
            evertrace_domain::evidence::SourceInstanceId::parse(current.current.source_instance())
                .map_err(|_| StoreError::StoreCorrupt)?;
        let known = self
            .source_ranges
            .get(&source_revision_ref(&instance, revision))
            .ok_or(StoreError::StoreCorrupt)?;
        let mut records = Vec::new();
        let mut bytes = 0_usize;
        let mut has_more = false;
        for (_, ids) in known.receipt_ids.range((Excluded(after), Included(end))) {
            for id in ids {
                let (receipt, _) = self
                    .source_receipts
                    .get(id)
                    .ok_or(StoreError::StoreCorrupt)?;
                let range = receipt
                    .source_byte_range
                    .as_ref()
                    .ok_or(StoreError::StoreCorrupt)?;
                let length = usize::try_from(
                    range
                        .end
                        .checked_sub(range.start)
                        .ok_or(StoreError::StoreCorrupt)?,
                )
                .map_err(|_| StoreError::InvalidInput)?;
                if records.len() == limit || length > max_bytes.saturating_sub(bytes) {
                    has_more = true;
                    break;
                }
                bytes += length;
                records.push(crate::SessionImportPrefixRecord {
                    start: range.start,
                    end: range.end,
                    cas_ref: receipt.cas_ref.clone(),
                });
            }
            if has_more {
                break;
            }
        }
        Ok(crate::SessionImportPrefixPage {
            frontier,
            records,
            has_more,
        })
    }

    fn object_deletion_inputs(&self) -> ObjectDeletionPreviewInputs<'_> {
        ObjectDeletionPreviewInputs {
            source_observations: &self.source_observations,
            source_receipts: &self.source_receipts,
            evidence_surfaces: &self.evidence_surfaces,
            host_occurrences: &self.host_occurrences,
            operations: &self.operations,
            scope_effects: &self.scope_effects,
            repositories: &self.repositories,
            worktrees: &self.worktrees,
            worktree_snapshots: &self.worktree_snapshots,
            worktree_transitions: &self.worktree_transitions,
            integration_events: &self.integration_events,
            tasks: &self.tasks,
            workstreams: &self.workstreams,
            work_bindings: &self.work_bindings,
            attempts: &self.attempts,
            competing_groups: &self.competing_groups,
            operation_bursts: &self.operation_bursts,
            episodes: &self.episodes,
            checkpoints: &self.checkpoints,
            corrections: &self.corrections,
            recovery_applications: &self.recovery_applications,
            experiment_runs: &self.experiment_runs,
            work_artifacts: &self.work_artifacts,
            atoms: &self.atoms,
            atom_revisions: &self.atom_revisions,
            proposals: &self.proposals,
            procedure: &self.procedure,
            scenario_core: &self.scenario_core,
            synthesis: &self.synthesis,
            deletions: &self.deletions,
        }
    }

    fn repository_scope_preview_inputs(&self) -> RepositoryScopePreviewInputs<'_> {
        RepositoryScopePreviewInputs {
            inventory: &self.inventory,
            session_imports: &self.session_imports,
            jobs: self.jobs.values().collect(),
            work_bindings: &self.work_bindings,
            source_observations: &self.source_observations,
            host_occurrences: &self.host_occurrences,
            operations: &self.operations,
            scope_effects: &self.scope_effects,
            execution_lanes: &self.execution_lanes,
            repositories: &self.repositories,
            worktrees: &self.worktrees,
            worktree_snapshots: &self.worktree_snapshots,
            source_receipts: &self.source_receipts,
            evidence_surfaces: &self.evidence_surfaces,
            capture_receipt_revisions: &self.capture_receipt_revisions,
            atom_revisions: &self.atom_revisions,
            proposal_revisions: &self.proposal_revisions,
            tasks: &self.tasks,
            workstreams: &self.workstreams,
            attempts: &self.attempts,
            competing_groups: &self.competing_groups,
            operation_bursts: &self.operation_bursts,
            episodes: &self.episodes,
            episode_revisions: &self.episode_revisions,
            checkpoints: &self.checkpoints,
            corrections: &self.corrections,
            recovery_request_revisions: &self.recovery_request_revisions,
            recovery_bundles: &self.recovery_bundles,
            recovery_application_revisions: &self.recovery_application_revisions,
            experiment_run_revisions: &self.experiment_run_revisions,
            result_evidence_revisions: &self.result_evidence_revisions,
            artifact_revisions: &self.artifact_revisions,
            recall_ledger: &self.recall_ledger,
            synthesis: &self.synthesis,
            procedure: &self.procedure,
            scenario_core: &self.scenario_core,
            scope_purges: &self.scope_purges,
        }
    }
}

impl JournalAdmissionState {
    pub(crate) fn source_facts(&self) -> SourceFactsRef<'_> {
        SourceFactsRef {
            source_receipts: &self.source_receipts,
            source_observations: &self.source_observations,
            evidence_surfaces: &self.evidence_surfaces,
        }
    }

    pub(crate) fn snapshot_with_source_prefix(
        &self,
        rows: Vec<ObjectRow>,
        checkpoint: u64,
    ) -> Result<ProjectionSnapshot, StoreError> {
        self.source_facts()
            .snapshot_with_source_prefix(rows, checkpoint)
    }

    pub(crate) fn current_facts_with_source_prefix(
        &self,
        rows: Vec<ObjectRow>,
        checkpoint: u64,
    ) -> Result<CurrentFacts, StoreError> {
        self.source_facts()
            .current_facts_with_source_prefix(rows, checkpoint)
    }
}

impl SourceFactsRef<'_> {
    fn matches_current_sources(&self, facts: &CurrentFacts) -> bool {
        fn matches<K: Ord, T: Eq>(
            expected: &BTreeMap<K, (Arc<T>, u64)>,
            admitted: &BTreeMap<K, (Arc<T>, u64)>,
            frontier: u64,
        ) -> bool {
            expected
                .iter()
                .eq(admitted.iter().filter(|(_, (_, seq))| *seq <= frontier))
        }

        matches(&facts.source_receipts, self.source_receipts, facts.frontier)
            && matches(
                &facts.source_observations,
                self.source_observations,
                facts.frontier,
            )
            && matches(
                &facts.evidence_surfaces,
                self.evidence_surfaces,
                facts.frontier,
            )
    }

    fn current_facts_with_source_prefix(
        &self,
        mut other_rows: Vec<ObjectRow>,
        checkpoint: u64,
    ) -> Result<CurrentFacts, StoreError> {
        if other_rows.iter().any(|row| {
            matches!(
                row.object_kind.as_deref(),
                Some("source_receipt" | "source_observation" | "evidence_surface")
            )
        }) {
            return Err(StoreError::StoreCorrupt);
        }
        other_rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
        let facts = CurrentFacts {
            frontier: checkpoint,
            other_rows,
            source_receipts: self
                .source_receipts
                .iter()
                .filter(|(_, (_, seq))| *seq <= checkpoint)
                .map(|(id, (value, seq))| (*id, (Arc::clone(value), *seq)))
                .collect(),
            source_observations: self
                .source_observations
                .iter()
                .filter(|(_, (_, seq))| *seq <= checkpoint)
                .map(|(id, (value, seq))| (*id, (Arc::clone(value), *seq)))
                .collect(),
            evidence_surfaces: self
                .evidence_surfaces
                .iter()
                .filter(|(_, (_, seq))| *seq <= checkpoint)
                .map(|(id, (value, seq))| (*id, (Arc::clone(value), *seq)))
                .collect(),
        };
        facts.validate_frontier()?;
        Ok(facts)
    }

    fn snapshot_with_source_prefix(
        &self,
        mut rows: Vec<ObjectRow>,
        checkpoint: u64,
    ) -> Result<ProjectionSnapshot, StoreError> {
        let mut payload_blocks = crate::objects::RowPayloadBlockBuilder::default();
        let mut scratch = Vec::new();
        for (value, seq) in self
            .source_receipts
            .values()
            .filter(|(_, seq)| *seq <= checkpoint)
        {
            let (fields, payload) = source_receipt_parts(value.as_ref());
            push_canonical_row(
                &mut rows,
                &mut payload_blocks,
                evidence_object_row_fields(fields, *seq),
                &payload,
                &mut scratch,
            )?;
        }
        for (value, seq) in self
            .source_observations
            .values()
            .filter(|(_, seq)| *seq <= checkpoint)
        {
            let (fields, payload) = source_observation_parts(value.as_ref());
            push_canonical_row(
                &mut rows,
                &mut payload_blocks,
                evidence_object_row_fields(fields, *seq),
                &payload,
                &mut scratch,
            )?;
        }
        for (value, seq) in self
            .evidence_surfaces
            .values()
            .filter(|(_, seq)| *seq <= checkpoint)
        {
            let (row, payload) =
                surface_row_parts(value.source_observation_revision_ref, value.as_ref(), *seq);
            push_canonical_row(&mut rows, &mut payload_blocks, row, &payload, &mut scratch)?;
        }
        payload_blocks.finish(&mut rows)?;
        rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
        Ok(ProjectionSnapshot {
            frontier: checkpoint,
            rows,
        })
    }
}

fn derive_object_deletion_preview_from_inputs(
    inputs: ObjectDeletionPreviewInputs<'_>,
    target: ObjectDeletionTarget,
) -> Result<crate::purge::ObjectDeletionPreview, StoreError> {
    if inputs.deletions.current(target).is_some() {
        return Err(StoreError::InvalidInput);
    }
    let (revisions, current_guard_source_refs) = match target {
        ObjectDeletionTarget::Atom { atom_id } => {
            let current_atom = &inputs
                .atoms
                .get(&atom_id)
                .ok_or(StoreError::InvalidInput)?
                .0;
            let current_guard_source_refs = atom_guard_source_refs(current_atom, inputs.proposals)?;
            (
                inputs
                    .atom_revisions
                    .values()
                    .filter(|(atom, _)| atom.atom_id == atom_id)
                    .map(|(atom, _)| {
                        Ok(ObjectDeletionRevisionFact {
                            revision_id: atom.revision_id,
                            canonical_payload: hex(&atom
                                .semantic_structure_hash()
                                .map_err(|_| StoreError::StoreCorrupt)?),
                            semantic_kind: serde_json::to_string(&atom.kind)
                                .map_err(|_| StoreError::Serialization)?,
                            scope_identity: serde_json::to_string(&atom.scope)
                                .map_err(|_| StoreError::Serialization)?,
                            source_derivation_refs: atom_deletion_refs(atom),
                            current: atom.revision_id == current_atom.revision_id,
                        })
                    })
                    .collect::<Result<Vec<_>, StoreError>>()?,
                current_guard_source_refs,
            )
        }
        ObjectDeletionTarget::Procedure { procedure_id } => {
            let current = inputs
                .procedure
                .current_revision(procedure_id)
                .ok_or(StoreError::InvalidInput)?;
            let proposal =
                exact_accepted_proposal_for_target(inputs.proposals, target, current.revision_id)?;
            (
                inputs
                    .procedure
                    .revisions_for_deletion(procedure_id)
                    .map(|revision| {
                        Ok(ObjectDeletionRevisionFact {
                            revision_id: revision.revision_id,
                            canonical_payload: serde_json::to_string(&revision.draft)
                                .map_err(|_| StoreError::Serialization)?,
                            semantic_kind: serde_json::to_string(&revision.draft.kind)
                                .map_err(|_| StoreError::Serialization)?,
                            scope_identity: serde_json::to_string(&revision.draft.scope)
                                .map_err(|_| StoreError::Serialization)?,
                            source_derivation_refs: procedure_deletion_refs(revision),
                            current: revision.revision_id == current.revision_id,
                        })
                    })
                    .collect::<Result<Vec<_>, StoreError>>()?,
                proposal.source_cohort_refs.clone(),
            )
        }
        ObjectDeletionTarget::CoreMembership { core_membership_id } => {
            let current = inputs
                .scenario_core
                .current_membership(core_membership_id)
                .ok_or(StoreError::InvalidInput)?;
            let proposal = exact_accepted_proposal_for_target(
                inputs.proposals,
                target,
                current.membership_revision_id,
            )?;
            (
                inputs
                    .scenario_core
                    .memberships_for_deletion(core_membership_id)
                    .map(|membership| {
                        Ok(ObjectDeletionRevisionFact {
                            revision_id: membership.membership_revision_id,
                            canonical_payload: serde_json::to_string(
                                &CoreMembershipProposalPayload::Create {
                                    atom_revision_id: membership.atom_revision_id,
                                    scope_identity: membership.scope_identity.clone(),
                                },
                            )
                            .map_err(|_| StoreError::Serialization)?,
                            semantic_kind: "core_membership".into(),
                            scope_identity: serde_json::to_string(&membership.scope_identity)
                                .map_err(|_| StoreError::Serialization)?,
                            source_derivation_refs: core_membership_deletion_refs(membership),
                            current: membership.membership_revision_id
                                == current.membership_revision_id,
                        })
                    })
                    .collect::<Result<Vec<_>, StoreError>>()?,
                proposal.source_cohort_refs.clone(),
            )
        }
    };
    let target_revisions = revisions
        .iter()
        .map(|fact| fact.revision_id)
        .collect::<BTreeSet<_>>();
    let support_impacts = inputs
        .scenario_core
        .deletion_support_impacts(target, &target_revisions)?;
    let procedure_impacts = inputs
        .procedure
        .deletion_procedure_impacts(&target_revisions);
    let other_live_source_refs = other_live_source_observations(&inputs, target, &target_revisions);
    derive_object_deletion_preview(
        target,
        revisions,
        current_guard_source_refs,
        ObjectDeletionSourceContext {
            other_live_source_refs: &other_live_source_refs,
            source_observations: inputs.source_observations,
            source_receipts: inputs.source_receipts,
            evidence_surfaces: inputs.evidence_surfaces,
        },
        support_impacts,
        procedure_impacts,
        inputs
            .deletions
            .generation()
            .checked_add(1)
            .ok_or(StoreError::StoreCorrupt)?,
    )
}

fn process_source_repository_scopes(
    bindings: &BTreeMap<WorkBindingRevisionId, (WorkBindingRevision, u64)>,
    observations: &SourceObservationFacts,
    effects: &BTreeMap<ScopeEffectId, (ScopeEffect, u64)>,
    source_filter: Option<&BTreeSet<String>>,
    deadline: Option<std::time::Instant>,
) -> Result<Option<SourceRepositoryScopes>, StoreError> {
    use evertrace_domain::work::AssignmentStatus;
    if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
        return Ok(None);
    }
    let mut scopes = SourceRepositoryScopes::new();
    // One derivation for current reads and purge: historical bindings retain restrictions.
    // Only Work metadata is scanned; Evidence payloads and whole projections are not read.
    for (binding, _) in bindings.values() {
        if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            return Ok(None);
        }
        if binding.assignment_status != AssignmentStatus::Resolved {
            continue;
        }
        for reference in &binding.evidence_refs {
            let Some((source, _)) = reference
                .parse::<SourceObservationId>()
                .ok()
                .and_then(|id| observations.get(&id))
                .filter(|(source, _)| {
                    source.source_instance_id.as_str().starts_with("process:")
                        && source_filter.is_none_or(|sources| {
                            sources.contains(source.source_instance_id.as_str())
                        })
                        && evertrace_capture::process_source::is_owned_revision(
                            source.source_revision.as_str(),
                        )
                })
            else {
                continue;
            };
            let repositories = scopes
                .entry(source.source_instance_id.as_str().to_owned())
                .or_default();
            for id in &binding.scope_effect_refs {
                let (effect, _) = effects.get(id).ok_or(StoreError::StoreCorrupt)?;
                if effect.operation_id != binding.operation_id {
                    return Err(StoreError::StoreCorrupt);
                }
                repositories.extend(effect.repository_instance_id);
            }
            if repositories.len() > usize::from(evertrace_domain::query::METADATA_READ_LIMIT) {
                return Err(StoreError::InvalidInput);
            }
        }
    }
    if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
        Ok(None)
    } else {
        Ok(Some(scopes))
    }
}

fn derive_repository_scope_purge_preview(
    inputs: RepositoryScopePreviewInputs<'_>,
    repository_id: RepositoryId,
    expected_repository_revision: u32,
    existing_allowed: bool,
) -> Result<crate::purge::RepositoryScopePurgePreview, StoreError> {
    derive_repository_scope_purge_plan(
        inputs,
        repository_id,
        expected_repository_revision,
        existing_allowed,
        crate::purge::RepositoryPurgePlan::CURRENT,
    )
}

fn derive_repository_scope_purge_plan(
    inputs: RepositoryScopePreviewInputs<'_>,
    repository_id: RepositoryId,
    expected_repository_revision: u32,
    existing_allowed: bool,
    plan: crate::purge::RepositoryPurgePlan,
) -> Result<crate::purge::RepositoryScopePurgePreview, StoreError> {
    use evertrace_capture::process_source;
    let repository = &inputs
        .repositories
        .get(&repository_id)
        .ok_or(StoreError::InvalidInput)?
        .0;
    if repository.repository_revision != expected_repository_revision
        || !existing_allowed && inputs.scope_purges.current(repository_id).is_some()
    {
        return Err(StoreError::InvalidInput);
    }
    let mut cross_scope_dependency = false;
    let worktree_ids = inputs
        .worktrees
        .values()
        .filter_map(|(worktree, _)| {
            (worktree.repository_instance_id == repository_id)
                .then_some(worktree.worktree_instance_id)
        })
        .collect::<BTreeSet<_>>();
    let target_session_ids = inputs
        .session_imports
        .values()
        .filter(|session| {
            session
                .metadata
                .read_restrictions()
                .any(|id| id == repository_id)
                || session
                    .metadata
                    .resolved_worktree_instance_id
                    .is_some_and(|id| worktree_ids.contains(&id))
        })
        .map(crate::session_import::SessionImportCurrent::source_key)
        .collect::<BTreeSet<_>>();
    let process_scopes = process_source_repository_scopes(
        inputs.work_bindings,
        inputs.source_observations,
        inputs.scope_effects,
        None,
        None,
    )?
    .ok_or(StoreError::StoreCorrupt)?;
    if process_scopes
        .values()
        .any(|ids| ids.contains(&repository_id) && ids.iter().any(|id| *id != repository_id))
    {
        cross_scope_dependency = true;
    }
    let mut target_source_instances = target_session_ids
        .iter()
        .filter_map(|key| inputs.session_imports.get(key))
        .map(crate::session_import::SessionImportCurrent::source_instance)
        .collect::<BTreeSet<_>>();
    target_source_instances.extend(
        process_scopes
            .iter()
            .filter_map(|(source, ids)| ids.contains(&repository_id).then(|| source.clone())),
    );
    let target_snapshot_ids = inputs
        .worktree_snapshots
        .values()
        .filter_map(|(snapshot, _)| {
            worktree_ids
                .contains(&snapshot.worktree_instance_id)
                .then_some(snapshot.worktree_snapshot_id)
        })
        .collect::<BTreeSet<_>>();
    // Observed operation scope can be learned after admission of unscoped physical sources.
    let mut scoped_operation_sources = BTreeSet::new();
    for (effect, _) in inputs.scope_effects.values().filter(|(effect, _)| {
        effect.repository_instance_id == Some(repository_id)
            || effect
                .worktree_instance_id
                .is_some_and(|id| worktree_ids.contains(&id))
    }) {
        let (operation, _) = inputs
            .operations
            .get(&effect.operation_id)
            .ok_or(StoreError::StoreCorrupt)?;
        scoped_operation_sources.extend(
            operation
                .input_source_observation_refs
                .iter()
                .chain(&operation.result_source_observation_refs)
                .copied(),
        );
    }
    let target_receipts = inputs
        .source_receipts
        .values()
        .filter_map(|(receipt, _)| {
            (receipt.repository_instance_id == Some(repository_id)
                || scoped_operation_sources.contains(&receipt.source_observation_id)
                || target_source_instances.contains(receipt.source_instance_id.as_str())
                || (plan == crate::purge::RepositoryPurgePlan::IncludeClosedProcessFiles
                    && receipt.source_kind
                        == evertrace_domain::evidence::EvidenceSourceKind::Other
                    && receipt.source_revision.as_str() == process_source::SOURCE_REVISION
                    && process_source::closed_file_controller(receipt.source_instance_id.as_str())
                        .is_some_and(|controller| {
                            process_scopes
                                .get(controller)
                                .is_some_and(|ids| ids.contains(&repository_id))
                        }))
                || receipt
                    .worktree_instance_id
                    .is_some_and(|id| worktree_ids.contains(&id)))
            .then_some(receipt)
        })
        .collect::<Vec<_>>();
    if target_receipts.iter().any(|receipt| {
        receipt
            .repository_instance_id
            .is_some_and(|id| id != repository_id)
            || receipt
                .worktree_instance_id
                .is_some_and(|id| !worktree_ids.contains(&id))
    }) {
        cross_scope_dependency = true;
    }
    let target_observations = target_receipts
        .iter()
        .map(|receipt| receipt.source_observation_id)
        .collect::<BTreeSet<_>>();
    let target_receipt_ids = target_receipts
        .iter()
        .map(|receipt| receipt.source_receipt_id)
        .collect::<BTreeSet<_>>();
    let target_occurrences = inputs
        .host_occurrences
        .values()
        .filter_map(|(occurrence, _)| {
            occurrence
                .source_observation_refs
                .iter()
                .any(|id| target_observations.contains(id))
                .then_some(occurrence)
        })
        .collect::<Vec<_>>();
    if target_occurrences.iter().any(|occurrence| {
        occurrence
            .source_observation_refs
            .iter()
            .any(|id| !target_observations.contains(id))
    }) {
        cross_scope_dependency = true;
    }
    let target_occurrence_ids = target_occurrences
        .iter()
        .map(|occurrence| occurrence.host_occurrence_id)
        .collect::<BTreeSet<_>>();
    let target_operations = inputs
        .operations
        .values()
        .filter_map(|(operation, _)| {
            (target_occurrence_ids.contains(&operation.host_occurrence_id)
                || operation
                    .input_source_observation_refs
                    .iter()
                    .chain(&operation.result_source_observation_refs)
                    .any(|id| target_observations.contains(id)))
            .then_some(operation)
        })
        .collect::<Vec<_>>();
    if target_operations.iter().any(|operation| {
        operation
            .input_source_observation_refs
            .iter()
            .chain(&operation.result_source_observation_refs)
            .any(|id| !target_observations.contains(id))
    }) {
        cross_scope_dependency = true;
    }
    let target_operation_ids = target_operations
        .iter()
        .map(|operation| operation.operation_id)
        .collect::<BTreeSet<_>>();
    let target_scope_effects = inputs
        .scope_effects
        .values()
        .filter_map(|(effect, _)| {
            (effect.repository_instance_id == Some(repository_id)
                || effect
                    .worktree_instance_id
                    .is_some_and(|id| worktree_ids.contains(&id))
                || target_operation_ids.contains(&effect.operation_id))
            .then_some(effect)
        })
        .collect::<Vec<_>>();
    // Retained L0 operations must not lose their declared scope effects.
    if target_scope_effects.iter().any(|effect| {
        !target_operation_ids.contains(&effect.operation_id)
            || effect
                .repository_instance_id
                .is_some_and(|id| id != repository_id)
            || effect
                .worktree_instance_id
                .is_some_and(|id| !worktree_ids.contains(&id))
    }) {
        cross_scope_dependency = true;
    }
    let target_scope_effect_ids = target_scope_effects
        .iter()
        .map(|effect| effect.scope_effect_id)
        .collect::<BTreeSet<_>>();
    let target_lanes = inputs
        .execution_lanes
        .values()
        .filter_map(|(lane, _)| {
            lane.operation_ids
                .iter()
                .any(|id| target_operation_ids.contains(id))
                .then_some(lane)
        })
        .collect::<Vec<_>>();
    if target_lanes.iter().any(|lane| {
        lane.operation_ids
            .iter()
            .any(|id| !target_operation_ids.contains(id))
    }) {
        cross_scope_dependency = true;
    }
    let target_lane_ids = target_lanes
        .iter()
        .map(|lane| lane.execution_lane_id)
        .collect::<BTreeSet<_>>();
    let target_tasks = inputs
        .tasks
        .values()
        .filter_map(|(task, _)| {
            task.scope_memberships
                .iter()
                .any(|membership| membership.repository_instance_id == Some(repository_id))
                .then_some(task)
        })
        .collect::<Vec<_>>();
    for task in &target_tasks {
        let target_memberships = task
            .scope_memberships
            .iter()
            .filter(|membership| membership.repository_instance_id == Some(repository_id))
            .count();
        if target_memberships != task.scope_memberships.len() {
            cross_scope_dependency = true;
        }
    }
    let target_task_ids = target_tasks
        .iter()
        .map(|task| task.task_id)
        .collect::<BTreeSet<_>>();
    let mut target_atom_ids = inputs
        .atom_revisions
        .values()
        .filter_map(|(atom, _)| {
            atom_scope_repository(&atom.scope, repository_id, &target_task_ids)
                .then_some(atom.atom_id)
        })
        .collect::<BTreeSet<_>>();
    let mut target_revision_ids = inputs
        .atom_revisions
        .values()
        .filter_map(|(atom, _)| {
            target_atom_ids
                .contains(&atom.atom_id)
                .then_some(atom.revision_id)
        })
        .collect::<BTreeSet<_>>();
    let mut target_procedure_ids = inputs
        .procedure
        .all_revisions()
        .filter_map(|revision| {
            matches!(
                revision.draft.scope,
                ProcedureScope::Repository { repository_id: id }
                    | ProcedureScope::Worktree { repository_id: id, .. }
                    if id == repository_id
            )
            .then_some(revision.procedure_id)
        })
        .collect::<BTreeSet<_>>();
    target_revision_ids.extend(inputs.procedure.all_revisions().filter_map(|revision| {
        target_procedure_ids
            .contains(&revision.procedure_id)
            .then_some(revision.revision_id)
    }));
    let (mut membership_ids, membership_revisions) = inputs
        .scenario_core
        .repository_membership_revision_ids(repository_id);
    target_revision_ids.extend(membership_revisions);

    let target_workstreams = inputs
        .workstreams
        .values()
        .filter_map(|(workstream, _)| {
            (workstream.repository_instance_id == Some(repository_id)
                || target_task_ids.contains(&workstream.task_id))
            .then_some(workstream.workstream_id)
        })
        .collect::<BTreeSet<_>>();
    if inputs.workstreams.values().any(|(workstream, _)| {
        workstream.repository_instance_id != Some(repository_id)
            && workstream
                .dependency_workstream_ids
                .iter()
                .any(|id| target_workstreams.contains(id))
    }) {
        cross_scope_dependency = true;
    }
    let target_attempts = inputs
        .attempts
        .values()
        .filter_map(|(attempt, _)| {
            (attempt.repository_instance_id == Some(repository_id)
                || target_workstreams.contains(&attempt.workstream_id))
            .then_some(attempt.attempt_id)
        })
        .collect::<BTreeSet<_>>();
    let target_episodes = inputs
        .episodes
        .values()
        .filter_map(|(episode, _)| {
            (episode.repository_instance_id == Some(repository_id)
                || target_workstreams.contains(&episode.workstream_id))
            .then_some(episode.episode_id)
        })
        .collect::<BTreeSet<_>>();
    // Shared source references must not pull another Work scope into this repository's deletion.
    if inputs.work_bindings.values().any(|(binding, _)| {
        target_operation_ids.contains(&binding.operation_id)
            && (binding
                .primary_binding
                .task_id
                .is_some_and(|id| !target_task_ids.contains(&id))
                || binding
                    .primary_binding
                    .workstream_id
                    .is_some_and(|id| !target_workstreams.contains(&id))
                || binding
                    .primary_binding
                    .episode_id
                    .is_some_and(|id| !target_episodes.contains(&id))
                || binding
                    .primary_binding
                    .attempt_id
                    .is_some_and(|id| !target_attempts.contains(&id)))
    }) {
        cross_scope_dependency = true;
    }
    let target_episode_revision_ids = inputs
        .episode_revisions
        .values()
        .filter_map(|(episode, _)| {
            target_episodes
                .contains(&episode.episode_id)
                .then_some(episode.revision_id)
        })
        .collect::<BTreeSet<_>>();
    let active_target_repository_jobs = inputs
        .jobs
        .iter()
        .filter(|job| {
            matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                && job_targets_repository(
                    job,
                    repository_id,
                    &target_session_ids,
                    &target_episode_revision_ids,
                    &target_observations,
                )
        })
        .map(|job| (*job).clone())
        .collect::<Vec<_>>();
    let target_corrections = inputs
        .corrections
        .values()
        .filter_map(|(correction, _)| {
            correction
                .source_episode_ids
                .iter()
                .chain(&correction.replacement_episode_ids)
                .any(|id| target_episodes.contains(id))
                .then_some(correction)
        })
        .collect::<Vec<_>>();
    if target_corrections.iter().any(|correction| {
        correction
            .source_episode_ids
            .iter()
            .chain(&correction.replacement_episode_ids)
            .any(|id| !target_episodes.contains(id))
    }) {
        cross_scope_dependency = true;
    }
    let target_competing_groups = inputs
        .competing_groups
        .values()
        .filter_map(|(group, _)| {
            (target_task_ids.contains(&group.task_id)
                || group
                    .member_workstream_ids
                    .iter()
                    .any(|id| target_workstreams.contains(id))
                || group
                    .member_attempt_ids
                    .iter()
                    .any(|id| target_attempts.contains(id)))
            .then_some(group)
        })
        .collect::<Vec<_>>();
    if target_competing_groups.iter().any(|group| {
        !target_task_ids.contains(&group.task_id)
            || group
                .member_workstream_ids
                .iter()
                .any(|id| !target_workstreams.contains(id))
            || group
                .member_attempt_ids
                .iter()
                .any(|id| !target_attempts.contains(id))
    }) {
        cross_scope_dependency = true;
    }
    let target_competing_group_ids = target_competing_groups
        .iter()
        .map(|group| group.competing_group_id)
        .collect::<BTreeSet<_>>();
    let target_bursts = inputs
        .operation_bursts
        .values()
        .filter_map(|(burst, _)| {
            (burst
                .attempt_id
                .is_some_and(|id| target_attempts.contains(&id))
                || burst
                    .primary_binding
                    .workstream_id
                    .is_some_and(|id| target_workstreams.contains(&id))
                || target_lane_ids.contains(&burst.execution_lane_id)
                || burst
                    .members
                    .iter()
                    .any(|member| target_operation_ids.contains(&member.operation_id)))
            .then_some(burst)
        })
        .collect::<Vec<_>>();
    if target_bursts.iter().any(|burst| {
        burst
            .members
            .iter()
            .any(|member| !target_operation_ids.contains(&member.operation_id))
            || burst
                .competing_group_id
                .is_some_and(|id| !target_competing_group_ids.contains(&id))
    }) {
        cross_scope_dependency = true;
    }
    let target_runs = inputs
        .experiment_run_revisions
        .values()
        .filter_map(|(run, _)| {
            (target_workstreams.contains(&run.workstream_id)
                || run
                    .attempt_id
                    .is_some_and(|id| target_attempts.contains(&id)))
            .then_some(run.run_id)
        })
        .collect::<BTreeSet<_>>();
    let target_results = inputs
        .result_evidence_revisions
        .values()
        .filter_map(|(result, _)| {
            target_runs
                .contains(&result.experiment_run_id)
                .then_some(result.result_evidence_id)
        })
        .collect::<BTreeSet<_>>();
    let target_recovery_requests = inputs
        .recovery_request_revisions
        .values()
        .filter_map(|(request, _)| {
            (request.repository_instance_id == repository_id
                || worktree_ids.contains(&request.worktree_instance_id))
            .then_some(request)
        })
        .collect::<Vec<_>>();
    let target_recovery_request_ids = target_recovery_requests
        .iter()
        .map(|request| request.recovery_capture_request_id)
        .collect::<BTreeSet<_>>();
    let target_recovery_bundles = inputs
        .recovery_bundles
        .values()
        .filter_map(|(bundle, _)| {
            (worktree_ids.contains(&bundle.source_worktree_instance_id)
                || bundle
                    .trigger_request_ids
                    .iter()
                    .any(|id| target_recovery_request_ids.contains(id)))
            .then_some(bundle)
        })
        .collect::<Vec<_>>();
    if target_recovery_bundles.iter().any(|bundle| {
        !worktree_ids.contains(&bundle.source_worktree_instance_id)
            || bundle
                .trigger_request_ids
                .iter()
                .any(|id| !target_recovery_request_ids.contains(id))
    }) {
        cross_scope_dependency = true;
    }
    let target_recovery_bundle_ids = target_recovery_bundles
        .iter()
        .map(|bundle| bundle.recovery_bundle_id)
        .collect::<BTreeSet<_>>();
    let target_recovery_application_ids = inputs
        .recovery_application_revisions
        .values()
        .filter_map(|(application, _)| {
            (worktree_ids.contains(&application.target_worktree_instance_id)
                || target_recovery_bundle_ids.contains(&application.recovery_bundle_id))
            .then_some(application.recovery_application_id)
        })
        .collect::<BTreeSet<_>>();
    let target_recovery_applications = inputs
        .recovery_application_revisions
        .values()
        .filter_map(|(application, _)| {
            target_recovery_application_ids
                .contains(&application.recovery_application_id)
                .then_some(application)
        })
        .collect::<Vec<_>>();
    if target_recovery_applications.iter().any(|application| {
        !worktree_ids.contains(&application.target_worktree_instance_id)
            || !target_recovery_bundle_ids.contains(&application.recovery_bundle_id)
    }) {
        cross_scope_dependency = true;
    }
    let target_artifacts = inputs
        .artifact_revisions
        .values()
        .filter_map(|(artifact, _)| {
            (artifact.revision.scope.repository_id() == Some(repository_id))
                .then_some(artifact.work_artifact_id)
        })
        .collect::<BTreeSet<_>>();

    let directly_scoped_semantic_count = target_atom_ids
        .len()
        .checked_add(target_procedure_ids.len())
        .and_then(|count| count.checked_add(membership_ids.len()))
        .ok_or(StoreError::InvalidInput)?;
    extend_repository_semantic_closure(
        &inputs,
        &target_observations,
        &target_receipt_ids,
        &mut target_atom_ids,
        &mut target_procedure_ids,
        &mut membership_ids,
        &mut target_revision_ids,
    );
    let mut target_proposal_ids = BTreeSet::new();
    let mut target_proposal_revision_ids = BTreeSet::new();
    let mut global_target_proposal_ids = BTreeSet::new();
    for (proposal, _) in inputs.proposal_revisions.values() {
        if inputs
            .inventory
            .proposal_depends_on_repository(proposal, repository_id)
            || proposal_references_repository_closure(
                proposal,
                repository_id,
                &target_task_ids,
                &target_observations,
                &target_receipt_ids,
                &target_revision_ids,
                &target_atom_ids,
                &target_procedure_ids,
                &membership_ids,
            )
        {
            target_proposal_ids.insert(proposal.proposal_id);
            target_proposal_revision_ids.insert(proposal.proposal_revision_id);
            if proposal_targets_outside_repository(
                proposal,
                repository_id,
                &target_task_ids,
                inputs.atom_revisions,
            )? {
                global_target_proposal_ids.insert(proposal.proposal_id);
            }
        }
    }
    let repository_derived_global_dependency_count = target_atom_ids
        .len()
        .checked_add(target_procedure_ids.len())
        .and_then(|count| count.checked_add(membership_ids.len()))
        .and_then(|count| count.checked_sub(directly_scoped_semantic_count))
        .and_then(|count| count.checked_add(global_target_proposal_ids.len()))
        .ok_or(StoreError::InvalidInput)?;

    if inputs.artifact_revisions.values().any(|(artifact, _)| {
        !target_artifacts.contains(&artifact.work_artifact_id)
            && artifact
                .revision
                .source_observation_refs
                .iter()
                .any(|id| target_observations.contains(id))
    }) || inputs.experiment_run_revisions.values().any(|(run, _)| {
        !target_runs.contains(&run.run_id)
            && (target_snapshot_ids.contains(&run.code_snapshot_id)
                || run
                    .source_receipt_refs
                    .iter()
                    .any(|id| target_receipt_ids.contains(id))
                || run
                    .work_artifact_refs
                    .iter()
                    .any(|id| target_artifacts.contains(id)))
    }) || inputs
        .result_evidence_revisions
        .values()
        .any(|(result, _)| {
            !target_results.contains(&result.result_evidence_id)
                && (target_runs.contains(&result.experiment_run_id)
                    || result
                        .raw_artifact_refs
                        .iter()
                        .any(|id| target_artifacts.contains(id)))
        })
    {
        cross_scope_dependency = true;
    }

    let mut target_cas = target_receipts
        .iter()
        .map(|receipt| receipt.cas_ref.clone())
        .collect::<BTreeSet<_>>();
    target_cas.extend(
        inputs
            .artifact_revisions
            .values()
            .filter_map(|(artifact, _)| {
                target_artifacts
                    .contains(&artifact.work_artifact_id)
                    .then(|| artifact.revision.content_blob_ref.map(cas_ref_string))
                    .flatten()
            }),
    );
    target_cas.extend(
        inputs
            .result_evidence_revisions
            .values()
            .filter(|(result, _)| target_results.contains(&result.result_evidence_id))
            .flat_map(|(result, _)| result.raw_cas_refs.iter().copied().map(cas_ref_string)),
    );
    for bundle in &target_recovery_bundles {
        extend_recovery_bundle_cas_refs(&mut target_cas, bundle);
    }
    target_cas.extend(target_recovery_applications.iter().flat_map(|application| {
        application
            .selected_cas_refs
            .iter()
            .copied()
            .map(cas_ref_string)
    }));
    target_cas.extend(inputs.inventory.cas_refs(repository_id, true).cloned());
    let mut shared_cas = inputs
        .source_receipts
        .values()
        .filter_map(|(receipt, _)| {
            (!target_receipt_ids.contains(&receipt.source_receipt_id)
                && target_cas.contains(&receipt.cas_ref))
            .then_some(receipt.cas_ref.clone())
        })
        .collect::<BTreeSet<_>>();
    // Inventory sources may be shared with another repository or with a normal
    // capture. Retain them until every existing live reference has gone away.
    shared_cas.extend(
        inputs
            .inventory
            .cas_refs(repository_id, false)
            .filter(|reference| target_cas.contains(*reference))
            .cloned(),
    );
    shared_cas.extend(
        inputs
            .artifact_revisions
            .values()
            .filter_map(|(artifact, _)| {
                (!target_artifacts.contains(&artifact.work_artifact_id))
                    .then(|| artifact.revision.content_blob_ref.map(cas_ref_string))
                    .flatten()
                    .filter(|reference| target_cas.contains(reference))
            }),
    );
    shared_cas.extend(
        inputs
            .result_evidence_revisions
            .values()
            .filter(|(result, _)| !target_results.contains(&result.result_evidence_id))
            .flat_map(|(result, _)| result.raw_cas_refs.iter().copied().map(cas_ref_string))
            .filter(|reference| target_cas.contains(reference)),
    );
    for (bundle, _) in inputs.recovery_bundles.values() {
        if target_recovery_bundle_ids.contains(&bundle.recovery_bundle_id) {
            continue;
        }
        let mut references = BTreeSet::new();
        extend_recovery_bundle_cas_refs(&mut references, bundle);
        shared_cas.extend(
            references
                .into_iter()
                .filter(|reference| target_cas.contains(reference)),
        );
    }
    shared_cas.extend(
        inputs
            .recovery_application_revisions
            .values()
            .filter(|(application, _)| {
                !target_recovery_application_ids.contains(&application.recovery_application_id)
            })
            .flat_map(|(application, _)| {
                application
                    .selected_cas_refs
                    .iter()
                    .copied()
                    .map(cas_ref_string)
            })
            .filter(|reference| target_cas.contains(reference)),
    );
    let exclusive_cas_refs = target_cas
        .difference(&shared_cas)
        .cloned()
        .collect::<Vec<_>>();
    let downstream_support_impacts = inputs
        .scenario_core
        .scope_purge_support_impacts(&target_revision_ids, &membership_ids)?;
    let dependent_procedure_impacts = inputs
        .procedure
        .deletion_procedure_impacts(&target_revision_ids);
    let affected_session_count = bounded_aggregate_count(&[target_session_ids.len()])?;
    let affected_evidence_receipt_capture_count = bounded_aggregate_count(&[
        inputs
            .inventory
            .completed
            .values()
            .filter(|(fact, _)| fact.context.repository_id == repository_id)
            .count(),
        target_observations.len(),
        target_receipt_ids.len(),
        inputs
            .evidence_surfaces
            .keys()
            .filter(|id| target_observations.contains(id))
            .count(),
        inputs
            .capture_receipt_revisions
            .values()
            .filter(|(receipt, _)| target_lane_ids.contains(&receipt.execution_lane_id))
            .count(),
    ])?;
    let affected_work_count = bounded_aggregate_count(&[
        target_task_ids.len(),
        target_workstreams.len(),
        target_attempts.len(),
        target_competing_group_ids.len(),
        target_bursts.len(),
        target_episodes.len(),
        inputs
            .checkpoints
            .values()
            .filter(|(checkpoint, _)| target_episodes.contains(&checkpoint.episode_id))
            .count(),
        target_corrections.len(),
    ])?;
    let affected_recovery_count = bounded_aggregate_count(&[
        target_recovery_request_ids.len(),
        target_recovery_bundle_ids.len(),
        target_recovery_applications.len(),
    ])?;
    let affected_recall_derived_count = bounded_aggregate_count(&[
        inputs
            .recall_ledger
            .values()
            .filter(|need| {
                need.repository_id == Some(repository_id)
                    || need
                        .source_revision_ids
                        .iter()
                        .any(|id| target_revision_ids.contains(id))
            })
            .count(),
        inputs
            .synthesis
            .digests()
            .values()
            .filter(|(digest, _)| {
                digest.repository_id == Some(repository_id)
                    || digest
                        .episode_id
                        .is_some_and(|id| target_episodes.contains(&id))
                    || digest.selected_direct_refs.iter().any(|reference| {
                        typed_text_references_target(
                            reference,
                            &target_observations,
                            &target_receipt_ids,
                            &target_revision_ids,
                        )
                    })
            })
            .count(),
        inputs
            .synthesis
            .runs()
            .values()
            .filter(|(run, _)| {
                run.episode_id
                    .is_some_and(|id| target_episodes.contains(&id))
                    || run.selected_direct_refs.iter().any(|reference| {
                        typed_text_references_target(
                            reference,
                            &target_observations,
                            &target_receipt_ids,
                            &target_revision_ids,
                        )
                    })
            })
            .count(),
    ])?;
    let affected_atom_count = bounded_aggregate_count(&[target_atom_ids.len()])?;
    let affected_procedure_count = bounded_aggregate_count(&[target_procedure_ids.len()])?;
    let affected_experiment_run_count = bounded_aggregate_count(&[target_runs.len()])?;
    let affected_result_evidence_count = bounded_aggregate_count(&[target_results.len()])?;
    let affected_artifact_count = bounded_aggregate_count(&[target_artifacts.len()])?;
    let relationship_only_count = bounded_aggregate_count(&[
        downstream_support_impacts.len(),
        dependent_procedure_impacts.len(),
    ])?;
    let closure = RepositoryClosureKeys {
        repository_id: Some(repository_id),
        session_ids: target_session_ids,
        target_repository_job_ids: active_target_repository_jobs
            .iter()
            .map(|job| job.job_id)
            .collect(),
        worktree_ids,
        snapshot_ids: target_snapshot_ids,
        source_observation_ids: target_observations,
        source_receipt_ids: target_receipt_ids,
        source_revisions: target_receipts
            .iter()
            .map(|receipt| {
                (
                    receipt.source_instance_id.clone(),
                    receipt.source_revision.clone(),
                )
            })
            .collect(),
        bound_process_controllers: process_scopes
            .into_iter()
            .filter_map(|(controller, ids)| ids.contains(&repository_id).then_some(controller))
            .collect(),
        host_occurrence_ids: target_occurrence_ids,
        operation_ids: target_operation_ids,
        scope_effect_ids: target_scope_effect_ids,
        execution_lane_ids: target_lane_ids,
        task_ids: target_task_ids,
        workstream_ids: target_workstreams,
        attempt_ids: target_attempts,
        competing_group_ids: target_competing_group_ids,
        episode_ids: target_episodes,
        episode_revision_ids: target_episode_revision_ids,
        run_ids: target_runs,
        result_ids: target_results,
        artifact_ids: target_artifacts,
        recovery_request_ids: target_recovery_request_ids,
        recovery_bundle_ids: target_recovery_bundle_ids,
        recovery_application_ids: target_recovery_applications
            .iter()
            .map(|application| application.recovery_application_id)
            .collect(),
        revision_ids: target_revision_ids,
        atom_ids: target_atom_ids,
        procedure_ids: target_procedure_ids,
        membership_ids,
        proposal_ids: target_proposal_ids,
        proposal_revision_ids: target_proposal_revision_ids,
    };
    let mut blockers = Vec::new();
    if repository_derived_global_dependency_count != 0 {
        blockers.push(
            evertrace_domain::purge::RepositoryPurgeBlocker::RepositoryDerivedGlobalDependency,
        );
    }
    if cross_scope_dependency {
        blockers.push(evertrace_domain::purge::RepositoryPurgeBlocker::CrossScopeDependency);
    }
    let mut preview = crate::purge::RepositoryScopePurgePreview {
        target: ScopePurgeTarget::Repository {
            repository_id,
            repository_revision: expected_repository_revision,
        },
        deletion_generation: inputs
            .scope_purges
            .generation()
            .checked_add(1)
            .ok_or(StoreError::InvalidInput)?,
        exclusive_cas_refs,
        shared_cas_count: u32::try_from(shared_cas.len()).map_err(|_| StoreError::InvalidInput)?,
        repository_derived_global_dependency_count: u32::try_from(
            repository_derived_global_dependency_count,
        )
        .map_err(|_| StoreError::InvalidInput)?,
        affected_session_count,
        affected_evidence_receipt_capture_count,
        affected_work_count,
        affected_atom_count,
        affected_procedure_count,
        affected_experiment_run_count,
        affected_result_evidence_count,
        affected_artifact_count,
        affected_recovery_count,
        affected_recall_derived_count,
        relationship_only_count,
        blockers,
        downstream_support_impacts,
        dependent_procedure_impacts,
        closure,
        active_target_repository_jobs,
        plan,
    };
    if preview.pending_command_event_count().is_err() {
        preview
            .blockers
            .push(evertrace_domain::purge::RepositoryPurgeBlocker::CommandEventCap);
    }
    Ok(preview)
}

fn atom_scope_repository(
    scope: &evertrace_domain::semantic::AtomScope,
    repository_id: RepositoryId,
    task_ids: &BTreeSet<TaskId>,
) -> bool {
    match scope {
        evertrace_domain::semantic::AtomScope::Task { task_id } => task_ids.contains(task_id),
        evertrace_domain::semantic::AtomScope::Repository {
            repository_instance_id,
        }
        | evertrace_domain::semantic::AtomScope::Worktree {
            repository_instance_id,
            ..
        } => *repository_instance_id == repository_id,
        evertrace_domain::semantic::AtomScope::Global => false,
    }
}

fn bounded_aggregate_count(parts: &[usize]) -> Result<u32, StoreError> {
    let total = parts.iter().try_fold(0_usize, |total, part| {
        total.checked_add(*part).ok_or(StoreError::InvalidInput)
    })?;
    u32::try_from(total).map_err(|_| StoreError::InvalidInput)
}

fn typed_text_references_target(
    reference: &str,
    observations: &BTreeSet<SourceObservationId>,
    receipts: &BTreeSet<SourceReceiptId>,
    revisions: &BTreeSet<RevisionId>,
) -> bool {
    reference
        .parse::<SourceObservationId>()
        .is_ok_and(|id| observations.contains(&id))
        || reference
            .parse::<SourceReceiptId>()
            .is_ok_and(|id| receipts.contains(&id))
        || reference
            .parse::<RevisionId>()
            .is_ok_and(|id| revisions.contains(&id))
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum SemanticClosureEntity {
    Atom(AtomId),
    Procedure(ProcedureId),
    Membership(evertrace_domain::ids::CoreMembershipId),
}

#[allow(clippy::too_many_arguments)]
fn extend_repository_semantic_closure(
    inputs: &RepositoryScopePreviewInputs<'_>,
    observations: &BTreeSet<SourceObservationId>,
    receipts: &BTreeSet<SourceReceiptId>,
    atom_ids: &mut BTreeSet<AtomId>,
    procedure_ids: &mut BTreeSet<ProcedureId>,
    membership_ids: &mut BTreeSet<evertrace_domain::ids::CoreMembershipId>,
    revision_ids: &mut BTreeSet<RevisionId>,
) {
    let mut atom_revisions = BTreeMap::<AtomId, Vec<&Atom>>::new();
    let mut procedure_revisions = BTreeMap::<ProcedureId, Vec<&ProcedureRevision>>::new();
    let mut membership_revisions =
        BTreeMap::<evertrace_domain::ids::CoreMembershipId, Vec<&CoreMembership>>::new();
    let mut reverse = BTreeMap::<RevisionId, BTreeSet<SemanticClosureEntity>>::new();
    let no_revisions = BTreeSet::new();
    let mut seeds = atom_ids
        .iter()
        .copied()
        .map(SemanticClosureEntity::Atom)
        .chain(
            procedure_ids
                .iter()
                .copied()
                .map(SemanticClosureEntity::Procedure),
        )
        .chain(
            membership_ids
                .iter()
                .copied()
                .map(SemanticClosureEntity::Membership),
        )
        .collect::<BTreeSet<_>>();
    for (atom, _) in inputs.atom_revisions.values() {
        atom_revisions.entry(atom.atom_id).or_default().push(atom);
        let entity = SemanticClosureEntity::Atom(atom.atom_id);
        if atom
            .source_observation_refs
            .iter()
            .any(|id| observations.contains(id))
            || atom.evidence_refs.iter().any(|reference| {
                typed_text_references_target(reference, observations, receipts, &no_revisions)
            })
        {
            seeds.insert(entity);
        }
        for dependency in atom
            .parent_revision_id
            .iter()
            .chain(&atom.value.critical_revision_refs)
            .chain(&atom.supersedes_revision_refs)
            .chain(&atom.supports_revision_refs)
            .chain(&atom.contradicts_revision_refs)
            .copied()
            .chain(
                atom.evidence_refs
                    .iter()
                    .filter_map(|reference| reference.parse::<RevisionId>().ok()),
            )
        {
            reverse.entry(dependency).or_default().insert(entity);
        }
    }
    for revision in inputs.procedure.all_revisions() {
        procedure_revisions
            .entry(revision.procedure_id)
            .or_default()
            .push(revision);
        let entity = SemanticClosureEntity::Procedure(revision.procedure_id);
        if revision.draft.evidence_refs.iter().any(|reference| {
            typed_text_references_target(reference, observations, receipts, &no_revisions)
        }) {
            seeds.insert(entity);
        }
        for dependency in revision
            .parent_revision_id
            .iter()
            .chain(&revision.draft.support_revision_refs)
            .copied()
            .chain(
                revision
                    .draft
                    .evidence_refs
                    .iter()
                    .filter_map(|reference| reference.parse::<RevisionId>().ok()),
            )
        {
            reverse.entry(dependency).or_default().insert(entity);
        }
    }
    for membership in inputs.scenario_core.all_membership_revisions() {
        membership_revisions
            .entry(membership.core_membership_id)
            .or_default()
            .push(membership);
        let entity = SemanticClosureEntity::Membership(membership.core_membership_id);
        for dependency in std::iter::once(membership.atom_revision_id)
            .chain(std::iter::once(membership.support_contract_ref))
            .chain(membership.authorization_revision_refs.iter().copied())
            .chain(membership.supersedes_membership_revision_id)
            .chain(std::iter::once(membership.created_by_acceptance_ref))
        {
            reverse.entry(dependency).or_default().insert(entity);
        }
    }

    let mut queue = seeds.into_iter().collect::<VecDeque<_>>();
    let mut activated = BTreeSet::new();
    while let Some(entity) = queue.pop_front() {
        if !activated.insert(entity) {
            continue;
        }
        let mut added_revisions = Vec::new();
        match entity {
            SemanticClosureEntity::Atom(id) => {
                atom_ids.insert(id);
                for atom in atom_revisions.get(&id).into_iter().flatten() {
                    if revision_ids.insert(atom.revision_id) {
                        added_revisions.push(atom.revision_id);
                    }
                }
            }
            SemanticClosureEntity::Procedure(id) => {
                procedure_ids.insert(id);
                for revision in procedure_revisions.get(&id).into_iter().flatten() {
                    if revision_ids.insert(revision.revision_id) {
                        added_revisions.push(revision.revision_id);
                    }
                }
            }
            SemanticClosureEntity::Membership(id) => {
                membership_ids.insert(id);
                for membership in membership_revisions.get(&id).into_iter().flatten() {
                    if revision_ids.insert(membership.membership_revision_id) {
                        added_revisions.push(membership.membership_revision_id);
                    }
                }
            }
        }
        for revision in added_revisions {
            if let Some(dependents) = reverse.get(&revision) {
                queue.extend(dependents.iter().copied());
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn proposal_references_repository_closure(
    proposal: &RevisionProposal,
    repository_id: RepositoryId,
    task_ids: &BTreeSet<TaskId>,
    observations: &BTreeSet<SourceObservationId>,
    receipts: &BTreeSet<SourceReceiptId>,
    revisions: &BTreeSet<RevisionId>,
    atom_ids: &BTreeSet<AtomId>,
    procedure_ids: &BTreeSet<ProcedureId>,
    membership_ids: &BTreeSet<evertrace_domain::ids::CoreMembershipId>,
) -> bool {
    if proposal
        .evidence_refs
        .iter()
        .chain(&proposal.source_cohort_refs)
        .any(|reference| typed_text_references_target(reference, observations, receipts, revisions))
        || proposal
            .base_revision_id
            .is_some_and(|id| revisions.contains(&id))
        || matches!(
            proposal.target_id,
            Some(ProposalTargetId::Atom(id)) if atom_ids.contains(&id)
        )
        || matches!(
            proposal.target_id,
            Some(ProposalTargetId::Procedure(id)) if procedure_ids.contains(&id)
        )
        || matches!(
            proposal.target_id,
            Some(ProposalTargetId::CoreMembership(id)) if membership_ids.contains(&id)
        )
    {
        return true;
    }
    match &proposal.payload {
        ProposalPayload::Atom(payload) => {
            let drafts = match payload.as_ref() {
                AtomProposalPayload::Create { draft }
                | AtomProposalPayload::Replace { draft }
                | AtomProposalPayload::Merge { draft, .. }
                | AtomProposalPayload::Reclassify { draft } => std::slice::from_ref(draft),
                AtomProposalPayload::Split { drafts } => drafts.as_slice(),
                AtomProposalPayload::Deprecate { .. } => &[],
            };
            drafts.iter().any(|draft| {
                atom_scope_repository(&draft.scope, repository_id, task_ids)
                    || draft
                        .source_observation_refs
                        .iter()
                        .any(|id| observations.contains(id))
                    || draft.evidence_refs.iter().any(|reference| {
                        typed_text_references_target(reference, observations, receipts, revisions)
                    })
                    || draft
                        .supersedes_revision_refs
                        .iter()
                        .chain(&draft.supports_revision_refs)
                        .chain(&draft.contradicts_revision_refs)
                        .any(|id| revisions.contains(id))
            })
        }
        ProposalPayload::Procedure(payload) => {
            let draft = payload.draft();
            matches!(
                draft.scope,
                ProcedureScope::Repository { repository_id: id }
                    | ProcedureScope::Worktree { repository_id: id, .. }
                    if id == repository_id
            ) || draft.evidence_refs.iter().any(|reference| {
                typed_text_references_target(reference, observations, receipts, revisions)
            }) || draft
                .support_revision_refs
                .iter()
                .any(|id| revisions.contains(id))
        }
        ProposalPayload::CoreMembership(payload) => match payload.as_ref() {
            CoreMembershipProposalPayload::Create {
                atom_revision_id,
                scope_identity,
            } => {
                revisions.contains(atom_revision_id)
                    || matches!(
                        scope_identity,
                        evertrace_domain::semantic::CoreScopeIdentity::Repository(id)
                            if *id == repository_id
                    )
            }
            CoreMembershipProposalPayload::ResolveConflict {
                left_atom_revision_id,
                right_atom_revision_id,
                scope_identity,
            } => {
                revisions.contains(left_atom_revision_id)
                    || revisions.contains(right_atom_revision_id)
                    || matches!(
                        scope_identity,
                        evertrace_domain::semantic::CoreScopeIdentity::Repository(id)
                            if *id == repository_id
                    )
            }
        },
        ProposalPayload::ReservedTarget { .. } => false,
    }
}

fn proposal_targets_outside_repository(
    proposal: &RevisionProposal,
    repository_id: RepositoryId,
    task_ids: &BTreeSet<TaskId>,
    atom_revisions: &BTreeMap<RevisionId, (Atom, u64)>,
) -> Result<bool, StoreError> {
    let atom_scope_is_local = |scope: &evertrace_domain::semantic::AtomScope| {
        atom_scope_repository(scope, repository_id, task_ids)
    };
    Ok(match &proposal.payload {
        ProposalPayload::Atom(payload) => match payload.as_ref() {
            AtomProposalPayload::Create { draft }
            | AtomProposalPayload::Replace { draft }
            | AtomProposalPayload::Merge { draft, .. }
            | AtomProposalPayload::Reclassify { draft } => !atom_scope_is_local(&draft.scope),
            AtomProposalPayload::Split { drafts } => drafts
                .iter()
                .any(|draft| !atom_scope_is_local(&draft.scope)),
            AtomProposalPayload::Deprecate { .. } => {
                let base_revision_id = proposal.base_revision_id.ok_or(StoreError::StoreCorrupt)?;
                let (base, _) = atom_revisions
                    .get(&base_revision_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                !atom_scope_is_local(&base.scope)
            }
        },
        ProposalPayload::Procedure(payload) => !matches!(
            payload.draft().scope,
            ProcedureScope::Repository { repository_id: id }
                | ProcedureScope::Worktree { repository_id: id, .. }
                if id == repository_id
        ),
        ProposalPayload::CoreMembership(payload) => {
            let scope = match payload.as_ref() {
                CoreMembershipProposalPayload::Create { scope_identity, .. }
                | CoreMembershipProposalPayload::ResolveConflict { scope_identity, .. } => {
                    scope_identity
                }
            };
            !matches!(
                scope,
                evertrace_domain::semantic::CoreScopeIdentity::Repository(id)
                    if *id == repository_id
            )
        }
        ProposalPayload::ReservedTarget { .. } => false,
    })
}

fn job_targets_repository(
    job: &DurableJob,
    repository_id: RepositoryId,
    session_ids: &BTreeSet<String>,
    episode_revision_ids: &BTreeSet<RevisionId>,
    observation_ids: &BTreeSet<SourceObservationId>,
) -> bool {
    match job.kind.as_str() {
        INVENTORY_JOB_KIND => inventory::job_repository(job) == Some(repository_id),
        "session_import_v1" => job
            .idempotency_key
            .strip_prefix("session_import:")
            .is_some_and(|session_id| session_ids.contains(session_id)),
        "semantic_synthesis_v1" => evertrace_domain::semantic::SemanticJobTarget::parse(
            &job.target_revision,
        )
        .is_ok_and(|target| match target {
            evertrace_domain::semantic::SemanticJobTarget::Episode(id) => {
                episode_revision_ids.contains(&id)
            }
            evertrace_domain::semantic::SemanticJobTarget::Source {
                first_observation_id,
                last_observation_id,
            } => {
                observation_ids.contains(&first_observation_id)
                    || observation_ids.contains(&last_observation_id)
            }
        }),
        crate::command::PHASE_REFINEMENT_JOB_KIND => job
            .target_revision
            .parse::<RevisionId>()
            .is_ok_and(|id| episode_revision_ids.contains(&id)),
        "procedure_review_v1" => job
            .target_revision
            .strip_prefix("procedure_source_v1|")
            .and_then(|value| value.split_once('|'))
            .and_then(|(first, last)| {
                Some((
                    first.parse::<SourceObservationId>().ok()?,
                    last.parse::<SourceObservationId>().ok()?,
                ))
            })
            .is_some_and(|(first, last)| {
                observation_ids.contains(&first) || observation_ids.contains(&last)
            }),
        "physical_normalization" | "capture_reconciliation" => job
            .target_revision
            .parse::<SourceObservationId>()
            .is_ok_and(|id| observation_ids.contains(&id)),
        _ => false,
    }
}

impl RepositoryClosureKeys {
    fn references_lane(&self, value: &ExecutionLane) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.execution_lane_ids.contains(&value.execution_lane_id)
            || value
                .operation_ids
                .iter()
                .any(|id| self.operation_ids.contains(id))
    }

    fn references_capture_receipt(&self, value: &CaptureReceipt) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.execution_lane_ids.contains(&value.execution_lane_id)
    }

    fn references_transition(&self, value: &WorktreeTransition) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.worktree_ids.contains(&value.from_worktree_instance_id)
            || self.worktree_ids.contains(&value.to_worktree_instance_id)
    }

    fn references_binding(&self, value: &WorkBindingRevision) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        value
            .primary_binding
            .task_id
            .is_some_and(|id| self.task_ids.contains(&id))
            || value
                .primary_binding
                .workstream_id
                .is_some_and(|id| self.workstream_ids.contains(&id))
            || value
                .primary_binding
                .episode_id
                .is_some_and(|id| self.episode_ids.contains(&id))
    }

    fn references_attempt(&self, value: &Attempt) -> bool {
        let Some(repository_id) = self.repository_id else {
            return false;
        };
        self.attempt_ids.contains(&value.attempt_id)
            || value.repository_instance_id == Some(repository_id)
            || self.workstream_ids.contains(&value.workstream_id)
    }

    fn references_competing(&self, value: &CompetingAttemptGroup) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.competing_group_ids.contains(&value.competing_group_id)
            || self.task_ids.contains(&value.task_id)
            || value
                .member_workstream_ids
                .iter()
                .any(|id| self.workstream_ids.contains(id))
            || value
                .member_attempt_ids
                .iter()
                .any(|id| self.attempt_ids.contains(id))
    }

    fn references_episode(&self, value: &WorkEpisode) -> bool {
        let Some(repository_id) = self.repository_id else {
            return false;
        };
        self.episode_ids.contains(&value.episode_id)
            || value.repository_instance_id == Some(repository_id)
            || self.workstream_ids.contains(&value.workstream_id)
    }

    fn references_recovery_request(&self, value: &RecoveryCaptureRequest) -> bool {
        let Some(repository_id) = self.repository_id else {
            return false;
        };
        self.recovery_request_ids
            .contains(&value.recovery_capture_request_id)
            || value.repository_instance_id == repository_id
            || self.worktree_ids.contains(&value.worktree_instance_id)
    }

    fn references_run(&self, value: &ExperimentRun) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.run_ids.contains(&value.run_id)
            || self.workstream_ids.contains(&value.workstream_id)
            || value
                .attempt_id
                .is_some_and(|id| self.attempt_ids.contains(&id))
            || self.snapshot_ids.contains(&value.code_snapshot_id)
            || value
                .source_receipt_refs
                .iter()
                .any(|id| self.source_receipt_ids.contains(id))
            || value
                .work_artifact_refs
                .iter()
                .any(|id| self.artifact_ids.contains(id))
    }

    fn references_result(&self, value: &ResultEvidence) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.result_ids.contains(&value.result_evidence_id)
            || self.run_ids.contains(&value.experiment_run_id)
            || value
                .raw_artifact_refs
                .iter()
                .any(|id| self.artifact_ids.contains(id))
    }

    fn references_proposal(&self, value: &RevisionProposal) -> bool {
        let Some(repository_id) = self.repository_id else {
            return false;
        };
        self.proposal_ids.contains(&value.proposal_id)
            || self
                .proposal_revision_ids
                .contains(&value.proposal_revision_id)
            || proposal_references_repository_closure(
                value,
                repository_id,
                &self.task_ids,
                &self.source_observation_ids,
                &self.source_receipt_ids,
                &self.revision_ids,
                &self.atom_ids,
                &self.procedure_ids,
                &self.membership_ids,
            )
    }

    fn references_procedure(&self, value: &ProcedureRevision) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.procedure_ids.contains(&value.procedure_id)
            || self.revision_ids.contains(&value.revision_id)
            || value.draft.evidence_refs.iter().any(|reference| {
                typed_text_references_target(
                    reference,
                    &self.source_observation_ids,
                    &self.source_receipt_ids,
                    &self.revision_ids,
                )
            })
            || value
                .draft
                .support_revision_refs
                .iter()
                .any(|id| self.revision_ids.contains(id))
            || value
                .parent_revision_id
                .is_some_and(|id| self.revision_ids.contains(&id))
    }

    fn references_publication(
        &self,
        value: &evertrace_domain::procedure::ProcedureStateEvent,
    ) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.revision_ids.contains(&value.procedure_revision_id)
    }

    fn references_usage(&self, value: &ProcedureUsageRevision) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.revision_ids.contains(&value.procedure_revision_id)
    }

    fn references_negative(
        &self,
        value: &evertrace_domain::procedure::ProcedureNegativeEvidence,
    ) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.revision_ids.contains(&value.procedure_revision_id)
    }

    fn references_support_validation(
        &self,
        value: &evertrace_domain::semantic::GlobalSupportValidationEvent,
    ) -> bool {
        if self.repository_id.is_none() {
            return false;
        }
        self.revision_ids.contains(&value.support_contract_ref)
    }

    fn references_source_receipt(&self, value: &SourceReceipt) -> bool {
        self.repository_id.is_some_and(|repository_id| {
            self.imports_source(&value.source_instance_id)
                || self.source_receipt_ids.contains(&value.source_receipt_id)
                || self
                    .source_observation_ids
                    .contains(&value.source_observation_id)
                || value.repository_instance_id == Some(repository_id)
                || value
                    .worktree_instance_id
                    .is_some_and(|id| self.worktree_ids.contains(&id))
        })
    }

    fn references_digest(&self, value: &evertrace_domain::semantic::SemanticDigest) -> bool {
        self.repository_id.is_some_and(|repository_id| {
            value.repository_id == Some(repository_id)
                || value
                    .episode_id
                    .is_some_and(|id| self.episode_ids.contains(&id))
                || value.selected_direct_refs.iter().any(|reference| {
                    typed_text_references_target(
                        reference,
                        &self.source_observation_ids,
                        &self.source_receipt_ids,
                        &self.revision_ids,
                    )
                })
        })
    }

    fn references_source_observation(&self, value: &SourceObservation) -> bool {
        self.repository_id.is_some()
            && (self.imports_source(&value.source_instance_id)
                || self
                    .source_observation_ids
                    .contains(&value.source_observation_id))
    }
    fn imports_source(&self, instance: &SourceInstanceId) -> bool {
        let source = instance.as_str();
        crate::session_import::is_session_import_source(source)
            && self
                .session_ids
                .contains(source.strip_prefix("codex-session:").unwrap_or(source))
    }
    pub(crate) fn references_non_journal_row(&self, row: &ObjectRow) -> Result<bool, StoreError> {
        let Some(repository_id) = self.repository_id else {
            return Ok(false);
        };
        if row
            .repository_id
            .as_deref()
            .and_then(|value| value.parse::<RepositoryId>().ok())
            == Some(repository_id)
            || row
                .current_revision_id
                .as_deref()
                .and_then(|value| value.parse::<RevisionId>().ok())
                .is_some_and(|id| self.revision_ids.contains(&id))
        {
            return Ok(true);
        }
        if let Some(current) = crate::session_import::restore_current(row)? {
            return Ok(self.session_ids.contains(&current.source_key())
                || current.metadata.resolved_repository_instance_id == Some(repository_id)
                || current
                    .metadata
                    .resolved_worktree_instance_id
                    .is_some_and(|id| self.worktree_ids.contains(&id)));
        }
        match row.object_kind.as_deref() {
            Some(scenario_core::CORE_PROJECTION_KIND) => {
                let value: evertrace_domain::semantic::L3CoreProjection = serde_json::from_str(
                    row.payload_json
                        .as_deref()
                        .ok_or(StoreError::StoreCorrupt)?,
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
                value.validate().map_err(|_| StoreError::StoreCorrupt)?;
                Ok(value
                    .atom_revision_ids
                    .iter()
                    .chain(&value.active_membership_revision_ids)
                    .any(|id| self.revision_ids.contains(id)))
            }
            Some(synthesis::WIKI_PROJECTION_KIND) => {
                let value: evertrace_domain::semantic::WikiProjection = serde_json::from_str(
                    row.payload_json
                        .as_deref()
                        .ok_or(StoreError::StoreCorrupt)?,
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
                value.validate().map_err(|_| StoreError::StoreCorrupt)?;
                Ok(value
                    .source_atom_ids
                    .iter()
                    .any(|id| self.atom_ids.contains(id)))
            }
            Some("procedure_context_effect") => Ok(procedure_effect::restore(row)?
                .is_some_and(|value| self.revision_ids.contains(&value.procedure_revision_id))),
            _ => Ok(false),
        }
    }

    pub(crate) fn references_payload(&self, payload: &JournalPayload) -> bool {
        let Some(repository_id) = self.repository_id else {
            return false;
        };
        match payload {
            JournalPayload::ScopePurgeProgressRecorded(_)
            | JournalPayload::MigrationApplied(_)
            | JournalPayload::WatermarkAdvanced(_)
            | JournalPayload::ConfigAudit(_)
            | JournalPayload::StaleGenerationAudit(_)
            | JournalPayload::CaptureGapMarkerRecorded(_)
            | JournalPayload::CaptureOutageIntervalRecorded(_)
            | JournalPayload::ObjectDeletionLedgerRecorded(_) => false,
            JournalPayload::JobState(job) => {
                self.target_repository_job_ids.contains(&job.job_id)
                    || job_targets_repository(
                        job,
                        repository_id,
                        &self.session_ids,
                        &self.episode_revision_ids,
                        &self.source_observation_ids,
                    )
            }
            JournalPayload::JobLease(lease) => {
                self.target_repository_job_ids.contains(&lease.job_id)
            }
            JournalPayload::SessionImportEventRecorded(event) => {
                self.session_ids.contains(&event.source_key())
                    || matches!(
                        &event.event,
                        crate::session_import::SessionImportEventKind::MetadataObserved { metadata }
                            if metadata.read_restrictions().any(|id| id == repository_id)
                                || metadata
                                    .resolved_worktree_instance_id
                                    .is_some_and(|id| self.worktree_ids.contains(&id))
                    )
            }
            JournalPayload::SourceRevisionRecorded(value) => {
                self.imports_source(&value.source_instance_id)
                    || self.source_revisions.contains(&(
                        value.source_instance_id.clone(),
                        value.source_revision.clone(),
                    ))
            }
            JournalPayload::SourceIngestWatermark(value) => {
                self.imports_source(&value.source_instance_id)
                    || self.source_revisions.contains(&(
                        value.source_instance_id.clone(),
                        value.source_revision.clone(),
                    ))
            }
            JournalPayload::SourceReceiptRecorded(value) => self.references_source_receipt(value),
            JournalPayload::SourceObservationRecorded(value) => {
                self.references_source_observation(value)
            }
            JournalPayload::EvidenceSurfaceRecorded(value) => {
                self.source_observation_ids
                    .contains(&value.source_observation_revision_ref)
                    || value.repository_instance_id == Some(repository_id)
                    || value
                        .worktree_instance_id
                        .is_some_and(|id| self.worktree_ids.contains(&id))
            }
            JournalPayload::NormalizationWatermark(value) => self
                .source_observation_ids
                .contains(&value.source_observation_id),
            JournalPayload::HostOccurrenceNormalized(value) => {
                self.host_occurrence_ids.contains(&value.host_occurrence_id)
                    || value
                        .source_observation_refs
                        .iter()
                        .any(|id| self.source_observation_ids.contains(id))
            }
            JournalPayload::OperationDerived(value) => {
                self.operation_ids.contains(&value.operation_id)
                    || self.host_occurrence_ids.contains(&value.host_occurrence_id)
                    || value
                        .input_source_observation_refs
                        .iter()
                        .chain(&value.result_source_observation_refs)
                        .any(|id| self.source_observation_ids.contains(id))
            }
            JournalPayload::ScopeEffectDerived(value) => {
                self.scope_effect_ids.contains(&value.scope_effect_id)
                    || value.repository_instance_id == Some(repository_id)
                    || value
                        .worktree_instance_id
                        .is_some_and(|id| self.worktree_ids.contains(&id))
                    || self.operation_ids.contains(&value.operation_id)
            }
            JournalPayload::ExecutionLaneRecorded(value) => self.references_lane(value),
            JournalPayload::CaptureReceiptRecorded(value) => self.references_capture_receipt(value),
            JournalPayload::SourceCloseReconciliation(value) => {
                self.execution_lane_ids.contains(&value.execution_lane_id)
                    || value.sources.iter().any(|source| {
                        self.source_revisions.contains(&(
                            source.source_instance_id.clone(),
                            source.source_revision.clone(),
                        ))
                    })
            }
            JournalPayload::DirtyTarget(value)
            | JournalPayload::OutboxEnqueued(crate::OutboxEntry { dirty: value, .. }) => {
                if value.target_kind == DirtyTargetKind::RuntimeJob {
                    value
                        .target_id
                        .parse::<JobId>()
                        .is_ok_and(|id| self.target_repository_job_ids.contains(&id))
                        || value
                            .target_id
                            .strip_prefix("session_import:")
                            .is_some_and(|session_id| self.session_ids.contains(session_id))
                } else {
                    matches!(
                        value.target_kind,
                        DirtyTargetKind::EvidenceSurface
                            | DirtyTargetKind::PhysicalNormalization
                            | DirtyTargetKind::CaptureReconciliation
                    ) && value
                        .target_id
                        .parse::<SourceObservationId>()
                        .is_ok_and(|id| self.source_observation_ids.contains(&id))
                }
            }
            JournalPayload::RepositoryInstanceRecorded(value) => {
                value.repository_id == repository_id
            }
            JournalPayload::CapabilityInventoryRecorded(value) => {
                value.context.repository_id == repository_id
            }
            JournalPayload::WorktreeInstanceRecorded(value) => {
                self.worktree_ids.contains(&value.worktree_instance_id)
                    || value.repository_instance_id == repository_id
            }
            JournalPayload::WorktreeSnapshotRecorded(value) => {
                self.snapshot_ids.contains(&value.worktree_snapshot_id)
                    || self.worktree_ids.contains(&value.worktree_instance_id)
            }
            JournalPayload::WorktreeTransitionRecorded(value) => self.references_transition(value),
            JournalPayload::IntegrationEventRecorded(value) => {
                value.repository_instance_id == repository_id
                    || self
                        .worktree_ids
                        .contains(&value.source_worktree_instance_id)
                    || self
                        .worktree_ids
                        .contains(&value.destination_worktree_instance_id)
            }
            JournalPayload::TaskRecorded(value) => {
                self.task_ids.contains(&value.task_id)
                    || value
                        .scope_memberships
                        .iter()
                        .any(|scope| scope.repository_instance_id == Some(repository_id))
            }
            JournalPayload::WorkstreamRecorded(value) => {
                self.workstream_ids.contains(&value.workstream_id)
                    || value.repository_instance_id == Some(repository_id)
                    || self.task_ids.contains(&value.task_id)
                    || value
                        .dependency_workstream_ids
                        .iter()
                        .any(|id| self.workstream_ids.contains(id))
            }
            JournalPayload::WorkBindingRecorded(value) => self.references_binding(value),
            JournalPayload::AttemptRecorded(value) => self.references_attempt(value),
            JournalPayload::CompetingAttemptGroupRecorded(value) => {
                self.references_competing(value)
            }
            JournalPayload::OperationBurstRecorded(value) => {
                value
                    .attempt_id
                    .is_some_and(|id| self.attempt_ids.contains(&id))
                    || self.execution_lane_ids.contains(&value.execution_lane_id)
                    || value
                        .members
                        .iter()
                        .any(|member| self.operation_ids.contains(&member.operation_id))
                    || value
                        .primary_binding
                        .workstream_id
                        .is_some_and(|id| self.workstream_ids.contains(&id))
                    || value
                        .experiment_run_id
                        .is_some_and(|id| self.run_ids.contains(&id))
            }
            JournalPayload::WorkEpisodeRecorded(value) => self.references_episode(value),
            JournalPayload::WorkCheckpointRecorded(value) => {
                self.episode_ids.contains(&value.episode_id)
            }
            JournalPayload::SegmentationCorrectionRecorded(value) => value
                .source_episode_ids
                .iter()
                .chain(&value.replacement_episode_ids)
                .any(|id| self.episode_ids.contains(id)),
            JournalPayload::RecoveryCaptureRequestRecorded(value) => {
                self.references_recovery_request(value)
            }
            JournalPayload::RecoveryBundleRecorded(value) => {
                self.recovery_bundle_ids.contains(&value.recovery_bundle_id)
                    || self
                        .worktree_ids
                        .contains(&value.source_worktree_instance_id)
                    || value
                        .trigger_request_ids
                        .iter()
                        .any(|id| self.recovery_request_ids.contains(id))
            }
            JournalPayload::RecoveryApplicationRecorded(value) => {
                self.recovery_application_ids
                    .contains(&value.recovery_application_id)
                    || self
                        .worktree_ids
                        .contains(&value.target_worktree_instance_id)
                    || self.recovery_bundle_ids.contains(&value.recovery_bundle_id)
            }
            JournalPayload::ExperimentRunRecorded(value) => self.references_run(value),
            JournalPayload::ResultEvidenceRecorded(value) => self.references_result(value),
            JournalPayload::WorkArtifactRecorded(value) => {
                self.artifact_ids.contains(&value.work_artifact_id)
                    || value.revision.scope.repository_id() == Some(repository_id)
                    || value
                        .revision
                        .source_observation_refs
                        .iter()
                        .any(|id| self.source_observation_ids.contains(id))
            }
            JournalPayload::AtomRecorded(value) => {
                self.references_memory(MemoriesCandidate::Atom(value, 0))
            }
            JournalPayload::RevisionProposalRecorded(value) => self.references_proposal(value),
            JournalPayload::ProcedureRevisionRecorded(value) => self.references_procedure(value),
            JournalPayload::ProcedureStateRecorded(value) => self.references_publication(value),
            JournalPayload::ProcedureUsageRecorded(value) => self.references_usage(value),
            JournalPayload::ProcedureNegativeEvidenceRecorded(value) => {
                self.references_negative(value)
            }
            JournalPayload::ProcedureNegativeReviewRecorded(_) => false,
            JournalPayload::ScenarioRecorded(value) => {
                value.scope.repository_instance_id == Some(repository_id)
                    || value
                        .scope
                        .worktree_instance_id
                        .is_some_and(|id| self.worktree_ids.contains(&id))
                    || self.task_ids.contains(&value.scope.task_id)
                    || value
                        .active_worktree_snapshot_id
                        .is_some_and(|id| self.snapshot_ids.contains(&id))
                    || value
                        .running_experiment_refs
                        .iter()
                        .any(|id| self.run_ids.contains(id))
                    || value
                        .constraints
                        .iter()
                        .chain(&value.decisions)
                        .any(|id| self.revision_ids.contains(id))
                    || value
                        .relevant_artifacts
                        .iter()
                        .any(|id| self.artifact_ids.contains(id))
                    || value
                        .support_atom_ids
                        .iter()
                        .any(|id| self.atom_ids.contains(id))
            }
            JournalPayload::CoreMembershipRecorded(value) => {
                self.references_memory(MemoriesCandidate::Membership(value, 0))
            }
            JournalPayload::GlobalSupportContractRecorded(value) => {
                value
                    .successor_revision_or_membership_ref
                    .parse::<RevisionId>()
                    .is_ok_and(|id| self.revision_ids.contains(&id))
                    || value
                        .support_revision_refs
                        .iter()
                        .chain(&value.authorization_revision_refs)
                        .any(|id| self.revision_ids.contains(id))
            }
            JournalPayload::GlobalSupportValidationRecorded(value) => {
                self.references_support_validation(value)
            }
            JournalPayload::SemanticDigestRecorded(value) => self.references_digest(value),
            JournalPayload::SemanticDerivationRunRecorded(value) => {
                value
                    .episode_id
                    .is_some_and(|id| self.episode_ids.contains(&id))
                    || value
                        .source_target
                        .as_ref()
                        .is_some_and(|source| source.repository_id == repository_id)
                    || value.selected_direct_refs.iter().any(|reference| {
                        typed_text_references_target(
                            reference,
                            &self.source_observation_ids,
                            &self.source_receipt_ids,
                            &self.revision_ids,
                        )
                    })
            }
            JournalPayload::RecallLedgerRecorded(value) => matches!(
                value.as_ref(),
                evertrace_domain::recall::RecallLedgerEvent::NeedRecorded { need }
                    if need.repository_id == Some(repository_id)
                        || need.source_revision_ids.iter().any(|id| self.revision_ids.contains(id))
            ),
        }
    }
}

pub(crate) fn cas_ref_string(value: CasId) -> String {
    hex(&value.as_digest())
}

pub(crate) fn extend_recovery_bundle_cas_refs(
    references: &mut BTreeSet<String>,
    bundle: &RecoveryBundle,
) {
    for content in bundle
        .tracked_diff_blob_refs
        .iter()
        .chain(&bundle.tracked_file_blob_refs)
        .chain(&bundle.index_state_refs)
        .chain(&bundle.untracked_file_blob_refs)
    {
        references.insert(content.payload.cas_ref.clone());
        if let Some(path) = &content.protected_relative_path {
            references.insert(path.cas_ref.clone());
        }
    }
    references.extend(
        bundle
            .attempt_anchor_claims
            .iter()
            .map(|claim| claim.affected_relative_path.cas_ref.clone()),
    );
}

fn other_live_source_observations(
    inputs: &ObjectDeletionPreviewInputs<'_>,
    target: ObjectDeletionTarget,
    target_revisions: &BTreeSet<RevisionId>,
) -> BTreeSet<SourceObservationId> {
    let mut excluded_revisions = target_revisions.clone();
    let mut excluded_atoms = BTreeSet::new();
    let mut excluded_procedures = BTreeSet::new();
    let mut excluded_memberships = BTreeSet::new();
    for event in inputs.deletions.events() {
        excluded_revisions.extend(event.exact_revision_ids.iter().copied());
        match event.target {
            ObjectDeletionTarget::Atom { atom_id } => {
                excluded_atoms.insert(atom_id);
            }
            ObjectDeletionTarget::Procedure { procedure_id } => {
                excluded_procedures.insert(procedure_id);
            }
            ObjectDeletionTarget::CoreMembership { core_membership_id } => {
                excluded_memberships.insert(core_membership_id);
            }
        }
    }
    match target {
        ObjectDeletionTarget::Atom { atom_id } => {
            excluded_atoms.insert(atom_id);
        }
        ObjectDeletionTarget::Procedure { procedure_id } => {
            excluded_procedures.insert(procedure_id);
        }
        ObjectDeletionTarget::CoreMembership { core_membership_id } => {
            excluded_memberships.insert(core_membership_id);
        }
    }

    let mut refs = BTreeSet::new();
    macro_rules! add_text {
        ($value:expr) => {
            add_source_reference(
                $value,
                inputs.source_observations,
                inputs.source_receipts,
                &mut refs,
            )
        };
    }
    for (occurrence, _) in inputs.host_occurrences.values() {
        refs.extend(occurrence.source_observation_refs.iter().copied());
    }
    for (operation, _) in inputs.operations.values() {
        refs.extend(operation.input_source_observation_refs.iter().copied());
        refs.extend(operation.result_source_observation_refs.iter().copied());
    }
    for (effect, _) in inputs.scope_effects.values() {
        refs.extend(effect.evidence_refs.iter().copied());
    }
    for (repository, _) in inputs.repositories.values() {
        for reference in repository.identity_evidence_refs.iter().chain(
            repository
                .path_history
                .iter()
                .flat_map(|path| path.evidence_refs.iter()),
        ) {
            add_text!(reference);
        }
    }
    for (worktree, _) in inputs.worktrees.values() {
        for reference in worktree
            .path_history
            .iter()
            .chain(&worktree.git_admin_path_history)
            .flat_map(|path| path.evidence_refs.iter())
            .chain(std::iter::once(&worktree.created_event_ref))
            .chain(worktree.terminal_event_ref.iter())
        {
            add_text!(reference);
        }
    }
    for (snapshot, _) in inputs.worktree_snapshots.values() {
        for reference in &snapshot.evidence_refs {
            add_text!(reference);
        }
    }
    for (transition, _) in inputs.worktree_transitions.values() {
        for reference in &transition.evidence_refs {
            add_text!(reference);
        }
    }
    for (integration, _) in inputs.integration_events.values() {
        for reference in integration
            .evidence_refs
            .iter()
            .chain(&integration.revalidated_anchor_refs)
            .chain(&integration.patch_equivalence_refs)
        {
            add_text!(reference);
        }
    }
    for (task, _) in inputs.tasks.values() {
        for reference in &task.request_root_refs {
            add_text!(reference);
        }
    }
    for (workstream, _) in inputs.workstreams.values() {
        for reference in &workstream.worktree_lineage_refs {
            add_text!(reference);
        }
    }
    for (binding, _) in inputs.work_bindings.values() {
        for reference in &binding.evidence_refs {
            add_text!(reference);
        }
    }
    for (attempt, _) in inputs.attempts.values() {
        for reference in attempt
            .resume_event_refs
            .iter()
            .chain(&attempt.local_outcome_refs)
            .chain(&attempt.parent_verification_refs)
            .chain(&attempt.outcome_refs)
            .chain(&attempt.interruption_refs)
            .chain(&attempt.explicit_abandon_refs)
            .chain(&attempt.supersede_evidence_refs)
        {
            add_text!(reference);
        }
    }
    for (group, _) in inputs.competing_groups.values() {
        for reference in std::iter::once(&group.decision_boundary_ref)
            .chain(group.comparison_contract_ref.iter())
            .chain(&group.target_refs)
            .chain(&group.resolution_evidence_refs)
        {
            add_text!(reference);
        }
    }
    for (burst, _) in inputs.operation_bursts.values() {
        for member in &burst.members {
            refs.extend(member.source_observation_refs.iter().copied());
        }
        for reference in burst.target_refs.iter().chain(&burst.worktree_lineage_refs) {
            add_text!(reference);
        }
    }
    for (episode, _) in inputs.episodes.values() {
        if let Some(candidate) = &episode.boundary_candidate {
            refs.extend(candidate.evidence_refs.iter().copied());
        }
        for reference in episode
            .failure_refs
            .iter()
            .chain(&episode.interruption_refs)
            .chain(&episode.completed_outcome_refs)
            .chain(&episode.selected_outcome_refs)
            .chain(&episode.verification_refs)
            .chain(&episode.semantic_digest_refs)
        {
            add_text!(reference);
        }
    }
    for (checkpoint, _) in inputs.checkpoints.values() {
        for reference in checkpoint
            .verifier_refs
            .iter()
            .chain(&checkpoint.active_lineage_refs)
        {
            add_text!(reference);
        }
    }
    for (correction, _) in inputs.corrections.values() {
        for reference in &correction.evidence_refs {
            add_text!(reference);
        }
    }
    for (application, _) in inputs.recovery_applications.values() {
        refs.extend(application.input_source_observation_ids.iter().copied());
        refs.extend(application.result_source_observation_ids.iter().copied());
        refs.extend(
            application
                .verifier_receipts
                .iter()
                .map(|receipt| receipt.result_source_observation_id),
        );
        refs.extend(
            application
                .anchor_verifier_receipts
                .iter()
                .map(|receipt| receipt.result_source_observation_id),
        );
    }
    for (run, _) in inputs.experiment_runs.values() {
        for receipt_id in run
            .source_receipt_refs
            .iter()
            .chain(&run.terminal_evidence_refs)
        {
            if let Some((receipt, _)) = inputs.source_receipts.get(receipt_id) {
                refs.insert(receipt.source_observation_id);
            }
        }
    }
    for (artifact, _) in inputs.work_artifacts.values() {
        refs.extend(artifact.revision.source_observation_refs.iter().copied());
    }
    for (atom, _) in inputs.atoms.values() {
        if excluded_atoms.contains(&atom.atom_id) || excluded_revisions.contains(&atom.revision_id)
        {
            continue;
        }
        refs.extend(atom.source_observation_refs.iter().copied());
        for reference in &atom.evidence_refs {
            add_text!(reference);
        }
    }
    for (proposal, _) in inputs.proposals.values() {
        if proposal_targets_deleted(
            proposal,
            &excluded_atoms,
            &excluded_procedures,
            &excluded_memberships,
        ) {
            continue;
        }
        for reference in proposal
            .evidence_refs
            .iter()
            .chain(&proposal.source_cohort_refs)
        {
            add_text!(reference);
        }
        if let Some(acceptance) = &proposal.acceptance {
            let observation = match acceptance.authority_basis {
                evertrace_domain::semantic::ProposalAcceptanceAuthority::CurrentTaskExactMessage {
                    user_source_observation_ref,
                }
                | evertrace_domain::semantic::ProposalAcceptanceAuthority::TuiAcceptance {
                    user_source_observation_ref,
                    ..
                }
                | evertrace_domain::semantic::ProposalAcceptanceAuthority::WebAcceptance { user_source_observation_ref, .. }
                | evertrace_domain::semantic::ProposalAcceptanceAuthority::ObjectiveEvidence {
                    user_source_observation_ref,
                } => user_source_observation_ref,
            };
            refs.insert(observation);
        }
    }
    for reference in inputs
        .procedure
        .live_source_reference_strings(&excluded_revisions)
    {
        add_text!(&reference);
    }
    for reference in inputs.synthesis.live_source_reference_strings() {
        add_text!(reference);
    }
    refs
}

fn add_source_reference(
    value: &str,
    source_observations: &SourceObservationFacts,
    source_receipts: &SourceReceiptFacts,
    refs: &mut BTreeSet<SourceObservationId>,
) {
    if let Ok(observation_id) = value.parse::<SourceObservationId>()
        && source_observations.contains_key(&observation_id)
    {
        refs.insert(observation_id);
    } else if let Ok(receipt_id) = value.parse::<SourceReceiptId>()
        && let Some((receipt, _)) = source_receipts.get(&receipt_id)
    {
        refs.insert(receipt.source_observation_id);
    }
}

impl JournalAdmissionState {
    fn synthesis_ref_set(&self) -> std::collections::BTreeSet<String> {
        let mut refs = std::collections::BTreeSet::new();
        macro_rules! extend_keys {
            ($values:expr) => {
                refs.extend($values.keys().map(ToString::to_string));
            };
        }
        extend_keys!(self.source_observations);
        extend_keys!(self.source_receipts);
        extend_keys!(self.host_occurrences);
        extend_keys!(self.operations);
        extend_keys!(self.scope_effects);
        extend_keys!(self.capture_receipt_revisions);
        extend_keys!(self.tasks);
        extend_keys!(self.workstreams);
        extend_keys!(self.work_bindings);
        extend_keys!(self.attempts);
        extend_keys!(self.attempt_revisions);
        extend_keys!(self.episodes);
        extend_keys!(self.episode_revisions);
        refs.extend(self.checkpoints.keys().cloned());
        extend_keys!(self.experiment_runs);
        extend_keys!(self.experiment_run_revisions);
        extend_keys!(self.result_evidence);
        extend_keys!(self.result_evidence_revisions);
        extend_keys!(self.work_artifacts);
        extend_keys!(self.artifact_revisions);
        extend_keys!(self.atoms);
        extend_keys!(self.atom_revisions);
        refs.extend(self.procedure.revision_refs().map(ToString::to_string));
        refs
    }

    fn synthesis_proposal_evidence_ref_set(&self) -> std::collections::BTreeSet<String> {
        let mut refs = std::collections::BTreeSet::new();
        refs.extend(self.source_observations.keys().map(ToString::to_string));
        refs.extend(self.source_receipts.keys().map(ToString::to_string));
        refs.extend(self.result_evidence.keys().map(ToString::to_string));
        refs.extend(
            self.result_evidence_revisions
                .keys()
                .map(ToString::to_string),
        );
        refs.extend(self.work_artifacts.keys().map(ToString::to_string));
        refs.extend(self.artifact_revisions.keys().map(ToString::to_string));
        refs.extend(self.atom_revisions.keys().map(ToString::to_string));
        refs
    }

    pub(crate) fn interrupted_recall_retrievals(
        &self,
        after: Option<evertrace_domain::ids::RecallNeedId>,
        occurred_at_us: i64,
    ) -> Result<Vec<evertrace_domain::recall::RecallRetrievalOutcome>, StoreError> {
        self.recall_ledger
            .interrupted_retrievals(after, occurred_at_us)
    }

    pub(crate) fn recall_current_contexts(
        &self,
        frontier: u64,
        limit: usize,
    ) -> Result<Vec<RecallCurrentContext>, StoreError> {
        if limit == 0 || limit > 32 {
            return Err(StoreError::InvalidInput);
        }
        self.recall_contexts(frontier, limit, None)
    }

    pub(crate) fn recall_source_contexts(
        &self,
        frontier: u64,
        episode: RevisionId,
        limit: usize,
    ) -> Result<Vec<RecallCurrentContext>, StoreError> {
        // The caller includes at most one lookahead in the shared source window.
        if limit == 0 || limit > 33 {
            return Err(StoreError::InvalidInput);
        }
        self.recall_contexts(frontier, limit, Some(episode))
    }

    fn recall_contexts(
        &self,
        frontier: u64,
        limit: usize,
        source_episode: Option<RevisionId>,
    ) -> Result<Vec<RecallCurrentContext>, StoreError> {
        let active_operation_ids = self
            .episodes
            .values()
            .filter(|(episode, _)| {
                episode.lifecycle_status == evertrace_domain::work::EpisodeLifecycle::Open
                    && source_episode.is_none_or(|id| id == episode.revision_id)
            })
            .flat_map(|(episode, _)| {
                episode.execution_lane_ids.iter().filter_map(|lane_id| {
                    self.execution_lanes.get(lane_id).and_then(|(lane, _)| {
                        (lane.status == LaneStatus::Active
                            && episode.session_ids.contains(&lane.host_session_id))
                        .then_some(lane.operation_ids.iter())
                    })
                })
            })
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>();
        let mut current_bindings = BTreeMap::<OperationId, (&WorkBindingRevision, u64)>::new();
        for (binding, source_seq) in self.work_bindings.values() {
            if !active_operation_ids.contains(&binding.operation_id) {
                continue;
            }
            match current_bindings.entry(binding.operation_id) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert((binding, *source_seq));
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    let (current, current_seq) = *entry.get();
                    if current.revision_generation == binding.revision_generation {
                        return Err(StoreError::StoreCorrupt);
                    }
                    if (current.revision_generation, current_seq)
                        < (binding.revision_generation, *source_seq)
                    {
                        entry.insert((binding, *source_seq));
                    }
                }
            }
        }
        let mut contexts = Vec::new();
        'episodes: for (episode, _) in self.episodes.values().filter(|(episode, _)| {
            episode.lifecycle_status == evertrace_domain::work::EpisodeLifecycle::Open
                && source_episode.is_none_or(|id| id == episode.revision_id)
        }) {
            for lane_id in &episode.execution_lane_ids {
                let Some((lane, _)) = self.execution_lanes.get(lane_id).filter(|(lane, _)| {
                    lane.status == LaneStatus::Active
                        && episode.session_ids.contains(&lane.host_session_id)
                }) else {
                    continue;
                };
                let session_id = &lane.host_session_id;
                let Some((task, _)) = self.tasks.get(&episode.task_id).filter(|(task, _)| {
                    task.lifecycle == evertrace_domain::work::TaskLifecycle::Active
                }) else {
                    continue;
                };
                let Some((workstream, _)) =
                    self.workstreams
                        .get(&episode.workstream_id)
                        .filter(|(stream, _)| {
                            stream.status == evertrace_domain::work::WorkstreamStatus::Active
                                && stream.task_id == episode.task_id
                                && stream.execution_lane_ids.contains(lane_id)
                                && source_episode.is_none_or(|_| {
                                    stream.active_episode_id == Some(episode.episode_id)
                                })
                        })
                else {
                    continue;
                };
                let Some((checkpoint, previous_checkpoint)) = select_episode_checkpoints(
                    episode.episode_id,
                    episode.revision_generation,
                    &episode.checkpoint_refs,
                    &self.episode_revisions,
                    &self.checkpoints,
                )?
                else {
                    continue;
                };
                let previous_checkpoint = previous_checkpoint.cloned();
                let Some(binding) = select_recall_binding(
                    current_bindings.values().copied(),
                    &lane.operation_ids,
                    episode.task_id,
                    episode.workstream_id,
                    episode.episode_id,
                )?
                else {
                    continue;
                };
                let mut atoms = self
                    .atoms
                    .values()
                    .filter_map(|(atom, source_event_seq)| {
                        (source_episode.is_none()
                            && atom.lifecycle_status
                                == evertrace_domain::semantic::AtomLifecycleStatus::Active
                            && atom.kind.is_normative()
                            && self.scenario_core.atom_support_eligible(atom.revision_id)
                            && recall_scope_matches(&atom.scope, episode))
                        .then(|| RecallCurrentAtom {
                            atom: atom.clone(),
                            source_event_seq: *source_event_seq,
                        })
                    })
                    .collect::<Vec<_>>();
                atoms.sort_by_key(|value| value.atom.revision_id);
                if atoms.len() > 256 {
                    return Err(StoreError::ReconciliationDependencyOverflow);
                }
                let mut needs = self
                    .recall_ledger
                    .values()
                    .filter(|need| {
                        source_episode.is_none()
                            && need.session_id == *session_id
                            && need.execution_lane_id == *lane_id
                            && need.episode_revision_id == episode.revision_id
                            && need.obligation_state
                                == evertrace_domain::recall::RecallObligationState::Active
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                needs.sort_by_key(|need| need.recall_need_id);
                if needs.len() > 2 {
                    return Err(StoreError::StoreCorrupt);
                }
                let last_presentation_attempts = needs
                    .iter()
                    .filter_map(|need| {
                        self.recall_ledger
                            .last_presentation_attempt(need.recall_need_id)
                            .map(|attempt| (need.recall_need_id, attempt))
                    })
                    .collect();
                contexts.push(RecallCurrentContext {
                    frontier,
                    task: task.clone(),
                    workstream: workstream.clone(),
                    execution_lane: lane.clone(),
                    episode: episode.clone(),
                    checkpoint: checkpoint.clone(),
                    previous_checkpoint,
                    binding: binding.clone(),
                    atoms,
                    needs,
                    last_presentation_attempts,
                });
                if source_episode.is_some() && contexts.len() == limit {
                    break 'episodes;
                }
                if contexts.len() > limit {
                    return Err(StoreError::ReconciliationDependencyOverflow);
                }
            }
        }
        contexts.sort_by(|left, right| {
            left.execution_lane
                .host_session_id
                .cmp(&right.execution_lane.host_session_id)
                .then(
                    left.execution_lane
                        .execution_lane_id
                        .cmp(&right.execution_lane.execution_lane_id),
                )
        });
        if contexts.windows(2).any(|pair| {
            pair[0].execution_lane.host_session_id == pair[1].execution_lane.host_session_id
                && pair[0].execution_lane.execution_lane_id
                    == pair[1].execution_lane.execution_lane_id
        }) {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(contexts)
    }

    pub(crate) fn from_journal_rows(rows: &[JournalRow]) -> Result<Self, StoreError> {
        let mut state = Self::default();
        for batch in ordered_command_batches(rows)? {
            state = state.apply_row_batch_owned(&batch)?;
        }
        Ok(state)
    }

    fn inventory_admission(&self) -> inventory::InventoryAdmission<'_> {
        inventory::InventoryAdmission {
            inventory: &self.inventory,
            repositories: &self.repositories,
            worktrees: &self.worktrees,
            jobs: &self.jobs,
            purges: &self.scope_purges,
            source_receipts: &self.source_receipts,
            source_observations: &self.source_observations,
        }
    }

    pub(crate) fn observation_repository_scopes(
        &self,
        sources: &BTreeSet<SourceObservationId>,
        deadline: std::time::Instant,
    ) -> Result<Option<ObservationRepositoryScopes>, StoreError> {
        if sources.len() > usize::from(evertrace_domain::query::METADATA_READ_LIMIT) {
            return Err(StoreError::InvalidInput);
        }
        let mut scopes = ObservationRepositoryScopes::new();
        if !sources.is_empty() {
            // Exact admitted references only; no source payload, projection rebuild or reverse index.
            for (operation, _) in self.operations.values() {
                if std::time::Instant::now() >= deadline {
                    return Ok(None);
                }
                let matched = operation
                    .input_source_observation_refs
                    .iter()
                    .chain(&operation.result_source_observation_refs)
                    .filter(|id| sources.contains(id))
                    .copied()
                    .collect::<BTreeSet<_>>();
                if matched.is_empty() {
                    continue;
                }
                let mut repositories = BTreeSet::new();
                for id in &operation.scope_effect_ids {
                    let Some((effect, _)) = self.scope_effects.get(id) else {
                        return Ok(None);
                    };
                    if effect.operation_id != operation.operation_id {
                        return Err(StoreError::StoreCorrupt);
                    }
                    repositories.extend(effect.repository_instance_id);
                    let mut trees = effect
                        .worktree_instance_id
                        .into_iter()
                        .collect::<BTreeSet<_>>();
                    for id in effect
                        .pre_snapshot_id
                        .into_iter()
                        .chain(effect.post_snapshot_id)
                    {
                        let Some((snapshot, _)) = self.worktree_snapshots.get(&id) else {
                            return Ok(None);
                        };
                        trees.insert(snapshot.worktree_instance_id);
                    }
                    for id in trees {
                        let Some((tree, _)) = self.worktrees.get(&id) else {
                            return Ok(None);
                        };
                        repositories.insert(tree.repository_instance_id);
                    }
                    if std::time::Instant::now() >= deadline {
                        return Ok(None);
                    }
                }
                for id in matched {
                    scopes
                        .entry(id)
                        .or_default()
                        .extend(repositories.iter().copied());
                }
            }
        }
        Ok((std::time::Instant::now() < deadline).then_some(scopes))
    }

    pub(crate) fn process_source_repository_scopes(
        &self,
        sources: &BTreeSet<String>,
        deadline: std::time::Instant,
    ) -> Result<Option<SourceRepositoryScopes>, StoreError> {
        if sources.len() > usize::from(evertrace_domain::query::METADATA_READ_LIMIT) {
            return Err(StoreError::InvalidInput);
        }
        use evertrace_capture::process_source::closed_file_controller;
        let controllers = sources
            .iter()
            .map(|source| closed_file_controller(source).unwrap_or(source).to_owned())
            .collect();
        let Some(restrictions) = process_source_repository_scopes(
            &self.work_bindings,
            &self.source_observations,
            &self.scope_effects,
            Some(&controllers),
            Some(deadline),
        )?
        else {
            return Ok(None);
        };
        // Use only the already-admitted Work scope. File identity is not an authority
        // to infer a new scope, normalize a record or grant historical source access.
        let by_requested_source = sources
            .iter()
            .filter_map(|source| {
                restrictions
                    .get(closed_file_controller(source).unwrap_or(source))
                    .map(|repositories| (source.clone(), repositories.clone()))
            })
            .collect();
        Ok((std::time::Instant::now() < deadline).then_some(by_requested_source))
    }

    pub(crate) fn capture_process_purge_applies(&self, controller: &str) -> bool {
        self.repository_closures
            .values()
            .any(|closure| closure.bound_process_controllers.contains(controller))
    }

    pub(crate) fn repository_read_context(
        &self,
        ids: &BTreeSet<RepositoryId>,
    ) -> Result<RepositoryReadContext, StoreError> {
        if ids.len() > 64 {
            return Err(StoreError::InvalidInput);
        }
        Ok(RepositoryReadContext {
            frontier: self.frontier,
            repositories: ids
                .iter()
                .filter_map(|id| {
                    self.repositories
                        .get(id)
                        .map(|(repository, _)| (*id, repository.clone()))
                })
                .collect(),
            purged: ids
                .iter()
                .filter(|id| self.scope_purges.current(**id).is_some())
                .copied()
                .collect(),
        })
    }

    pub(crate) fn source_repository_read_context(
        &self,
        identity: evertrace_domain::repository::FilesystemIdentity,
        retained_ids: &BTreeSet<RepositoryId>,
    ) -> Result<RepositoryReadContext, StoreError> {
        let mut ids = retained_ids.clone();
        if ids.len() > 64 {
            return Err(StoreError::InvalidInput);
        }
        for (id, (repository, _)) in &self.repositories {
            if repository.common_dir_filesystem == Some(identity) {
                ids.insert(*id);
                if ids.len() > 64 {
                    return Err(StoreError::InvalidInput);
                }
            }
        }
        self.repository_read_context(&ids)
    }

    /// A negative scope check must not turn a retained/revoked code path into non-repository work.
    pub(crate) fn recorded_repository_contains_path(&self, path: &str) -> Result<bool, StoreError> {
        let path = std::path::Path::new(path);
        if !path.is_absolute() {
            return Err(StoreError::InvalidInput);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(50);
        let roots = self
            .repositories
            .values()
            .map(|(repository, _)| repository.current_path.as_str())
            .chain(
                self.worktrees
                    .values()
                    .filter_map(|(tree, _)| tree.current_path.as_deref()),
            );
        for (count, root) in roots.enumerate() {
            if count >= READ_DEPENDENCY_LIMIT || std::time::Instant::now() >= deadline {
                return Err(StoreError::InvalidInput);
            }
            if path.starts_with(root) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Only current snapshots are selected. Resolution callers must mark the
    /// omitted snapshot history incomplete; absence is never continuity proof.
    pub(crate) fn repository_resolution_context(
        &self,
        identity: evertrace_domain::repository::FilesystemIdentity,
    ) -> Result<
        (
            crate::repository::RepositoryCurrentView,
            BTreeSet<RepositoryId>,
        ),
        StoreError,
    > {
        let read = self.source_repository_read_context(identity, &BTreeSet::new())?;
        let mut view = crate::repository::RepositoryCurrentView {
            frontier: read.frontier,
            repositories: read.repositories,
            ..Default::default()
        };
        for (id, (worktree, _)) in &self.worktrees {
            if view
                .repositories
                .contains_key(&worktree.repository_instance_id)
            {
                view.worktrees.insert(*id, worktree.clone());
                if let Some(snapshot) = worktree.current_snapshot_id
                    && let Some((value, _)) = self.worktree_snapshots.get(&snapshot)
                {
                    view.snapshots.insert(snapshot, value.clone());
                }
            }
        }
        Ok((view, read.purged))
    }

    pub(crate) fn inventory_context(
        &self,
        context: &evertrace_domain::inventory::InventoryContext,
        job_id: Option<JobId>,
    ) -> Result<InventoryCurrentContext, StoreError> {
        context.validate().map_err(|_| StoreError::InvalidInput)?;
        let repository = self
            .repositories
            .get(&context.repository_id)
            .map(|(value, _)| value.clone());
        let worktree = self
            .worktrees
            .get(&context.worktree_id)
            .filter(|(value, _)| value.repository_instance_id == context.repository_id)
            .map(|(value, _)| value.clone());
        let restoration_boundary = repository
            .as_ref()
            .and_then(|repository| repository.capability_state.as_ref())
            .and_then(|state| state.revalidated_inventory_ref)
            .and_then(|id| self.inventory.completed.get(&id))
            .map(|(fact, _)| fact.clone());
        Ok(InventoryCurrentContext {
            frontier: self.frontier,
            repository,
            worktree,
            latest_completion: self.inventory.latest(context).cloned(),
            restoration_boundary,
            job: job_id
                .and_then(|id| self.jobs.get(&id))
                .filter(|job| inventory::job_repository(job) == Some(context.repository_id))
                .cloned(),
            purge_pending_or_purged: self.scope_purges.current(context.repository_id).is_some(),
        })
    }

    pub(crate) fn apply_command(
        &self,
        command: &JournalCommand,
        first_seq: u64,
    ) -> Result<Self, StoreError> {
        self.inventory_admission().validate_procedure_coverage(
            command.events().iter().map(|event| &event.payload),
            true,
            StoreError::InvalidInput,
        )?;
        self.inventory_admission().validate(
            command
                .events()
                .iter()
                .map(|event| (&event.payload, event.source_kind, event.occurred_at_us)),
            StoreError::InvalidInput,
        )?;
        self.validate_job_command(
            command
                .events()
                .iter()
                .map(|event| (&event.payload, event.occurred_at_us)),
        )
        .map_err(|_| StoreError::InvalidInput)?;
        self.validate_object_deletion_payloads(
            command.events().iter().map(|event| {
                (
                    &event.payload,
                    event.source_kind,
                    event.occurred_at_us,
                    event.effective_config_hash,
                )
            }),
            StoreError::InvalidInput,
        )?;
        let pending_repository_closure = self.validate_scope_purge_payloads(
            command.events().iter().map(|event| {
                (
                    &event.payload,
                    event.source_kind,
                    event.occurred_at_us,
                    event.effective_config_hash,
                )
            }),
            StoreError::InvalidInput,
        )?;
        self.validate_transition_pairs(command.events().iter().map(|event| &event.payload))?;
        self.validate_attempt_starts(command.events().iter().map(|event| &event.payload))
            .map_err(|_| StoreError::InvalidInput)?;
        self.validate_episode_binding_activation(
            command.events().iter().map(|event| &event.payload),
        )?;
        self.validate_competing_selected_command(
            command
                .events()
                .iter()
                .map(|event| (&event.payload, event.source_kind)),
        )
        .map_err(|_| StoreError::InvalidInput)?;
        self.validate_mark_new_attempt_command(
            command
                .events()
                .iter()
                .map(|event| (&event.payload, event.source_kind)),
        )
        .map_err(|_| StoreError::InvalidInput)?;
        self.validate_procedure_usage_command(command.events().iter().map(|event| &event.payload))
            .map_err(|_| StoreError::InvalidInput)?;
        autoresearch::validate_controlled_command(
            self.controlled_run_admission(),
            command.events().iter().map(|event| &event.payload),
            StoreError::InvalidInput,
        )?;
        let command_payloads = command
            .events()
            .iter()
            .map(|event| &event.payload)
            .collect::<Vec<_>>();
        self.validate_non_resurrection_command(&command_payloads, StoreError::InvalidInput)?;
        // Apply the draft gate at ingress. Previously committed pending proposals remain replayable and dismissible.
        for payload in &command_payloads {
            if let JournalPayload::RevisionProposalRecorded(proposal) = payload
                && proposal.status.is_open()
                && semantic::proposal_introduces_forgotten_predecessor(
                    proposal,
                    proposal
                        .base_revision_id
                        .and_then(|id| self.atom_revisions.get(&id))
                        .map(|(atom, _)| atom),
                    |id| semantic::is_forgotten_atom(self.deletions.events(), id),
                )
            {
                return Err(StoreError::InvalidInput);
            }
        }
        let accepted_edits = semantic::validate_command_boundary(
            &self.atoms,
            &self.proposals,
            &self.procedure,
            &self.scenario_core,
            self.frontier,
            command.command_id(),
            (&self.tasks, &self.repositories),
            command.events().iter().map(|event| {
                (
                    &event.payload,
                    event.occurred_at_us,
                    event.effective_config_hash,
                )
            }),
            StoreError::InvalidInput,
        )?;
        self.procedure
            .validate_command_cohort(
                &self.tasks,
                &accepted_edits,
                command.events().iter().map(|event| &event.payload),
            )
            .map_err(|_| StoreError::InvalidInput)?;
        let synthesis_refs = if command.events().iter().any(|event| {
            matches!(
                event.payload,
                JournalPayload::SemanticDerivationRunRecorded(_)
                    | JournalPayload::SemanticDigestRecorded(_)
            )
        }) {
            self.synthesis_ref_set()
        } else {
            Default::default()
        };
        let proposal_evidence_refs = if command.events().iter().any(|event| {
            matches!(&event.payload, JournalPayload::SemanticDerivationRunRecorded(run)
                if run.source_target.is_none() && run.status == evertrace_domain::semantic::DerivationRunStatus::Succeeded)
        }) {
            self.synthesis_proposal_evidence_ref_set()
        } else {
            Default::default()
        };
        self.synthesis
            .validate_command(
                synthesis::SynthesisAdmissionView {
                    episodes: &self.episodes,
                    proposals: &self.proposals,
                    atoms: &self.atoms,
                    procedures: &self.procedure,
                    scenario_core: &self.scenario_core,
                    refs: &synthesis_refs,
                    proposal_evidence_refs: &proposal_evidence_refs,
                    source_receipts: &self.source_receipts,
                    source_observations: &self.source_observations,
                },
                command.events().iter().map(|event| &event.payload),
            )
            .map_err(|_| StoreError::InvalidInput)?;
        crate::repository::validate_repository_payloads(
            command.events().iter().map(|event| &event.payload),
        )?;
        let mut next = self.clone();
        for (offset, event) in command.events().iter().enumerate() {
            let seq = first_seq
                .checked_add(u64::try_from(offset).map_err(|_| StoreError::InvalidInput)?)
                .ok_or(StoreError::InvalidInput)?;
            next.apply_payload(event.payload.clone(), seq)
                .map_err(|_| StoreError::InvalidInput)?;
        }
        if let Some(closure) = pending_repository_closure {
            let repository_id = closure.repository_id.ok_or(StoreError::InvalidInput)?;
            next.repository_closures.insert(repository_id, closure);
        }
        next.validate_relations()
            .map_err(|_| StoreError::InvalidInput)?;
        Ok(next)
    }

    /// A new start needs a running carrier; later uncertainty does not undo an accepted start.
    fn validate_attempt_starts<'a>(
        &self,
        payloads: impl Iterator<Item = &'a JournalPayload> + Clone,
    ) -> Result<(), StoreError> {
        let starts = payloads
            .clone()
            .filter_map(|payload| {
                let JournalPayload::AttemptRecorded(attempt) = payload else {
                    return None;
                };
                let already_active =
                    self.attempts
                        .get(&attempt.attempt_id)
                        .is_some_and(|(previous, _)| {
                            previous.execution_status == AttemptExecutionStatus::Active
                        });
                (attempt.execution_status == AttemptExecutionStatus::Active && !already_active)
                    .then_some(attempt.as_ref())
            })
            .collect::<Vec<_>>();
        if starts.is_empty() {
            return Ok(());
        }
        let observed = payloads
            .filter_map(|payload| match payload {
                JournalPayload::ExecutionLaneRecorded(lane)
                    if lane.status == LaneStatus::Active =>
                {
                    Some(lane.execution_lane_id)
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        for attempt in starts {
            if !attempt.execution_lane_ids.iter().any(|id| {
                observed.contains(id)
                    || self
                        .execution_lanes
                        .get(id)
                        .is_some_and(|(lane, _)| lane.status == LaneStatus::Active)
            }) {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Ok(())
    }

    fn validate_episode_binding_activation<'a>(
        &self,
        payloads: impl IntoIterator<Item = &'a JournalPayload>,
    ) -> Result<(), StoreError> {
        let payloads = payloads.into_iter().collect::<Vec<_>>();
        let command_open = payloads
            .iter()
            .filter_map(|payload| match payload {
                JournalPayload::WorkEpisodeRecorded(value)
                    if value.lifecycle_status == evertrace_domain::work::EpisodeLifecycle::Open =>
                {
                    Some(value.episode_id)
                }
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let current =
            current_binding_lineage(self.work_bindings.values().map(|(binding, _)| binding))?;
        for binding in payloads.iter().filter_map(|payload| match payload {
            JournalPayload::WorkBindingRecorded(value) => Some(value.as_ref()),
            _ => None,
        }) {
            let Some(episode_id) = binding.primary_binding.episode_id else {
                continue;
            };
            let first_link = current
                .get(&binding.operation_id)
                .is_none_or(|previous| previous.primary_binding.episode_id.is_none());
            if first_link
                && !command_open.contains(&episode_id)
                && self.episodes.get(&episode_id).is_none_or(|(episode, _)| {
                    episode.lifecycle_status != evertrace_domain::work::EpisodeLifecycle::Open
                })
            {
                return Err(StoreError::InvalidInput);
            }
        }
        Ok(())
    }

    pub(crate) fn apply_row_batch(&self, rows: &[&JournalRow]) -> Result<Self, StoreError> {
        self.clone().apply_row_batch_owned(rows)
    }

    // Replay owns this temporary state; any failed batch discards it in full.
    fn apply_row_batch_owned(self, rows: &[&JournalRow]) -> Result<Self, StoreError> {
        if crate::restore::ledger_command(rows)? {
            let mut next = self;
            for row in rows {
                match row.payload()? {
                    JournalPayload::ObjectDeletionLedgerRecorded(value) => {
                        next.deletions.import_restore(*value, row.seq)?;
                    }
                    JournalPayload::ScopePurgeProgressRecorded(value) => {
                        let repository_id = value.target.repository_id();
                        if let Some((repository, _)) = next.repositories.get(&repository_id) {
                            let closure = derive_repository_scope_purge_preview(
                                next.repository_scope_preview_inputs(),
                                repository_id,
                                repository.repository_revision,
                                true,
                            )?
                            .closure;
                            next.repository_closures.insert(repository_id, closure);
                        }
                        next.scope_purges.import_restore(*value, row.seq)?;
                    }
                    _ => return Err(StoreError::StoreCorrupt),
                }
                next.frontier = next.frontier.max(row.seq);
            }
            return Ok(next);
        }
        let parsed = rows
            .iter()
            .map(|row| {
                let payload = row.payload()?;
                payload.validate().map_err(|_| StoreError::StoreCorrupt)?;
                Ok((payload, row.seq, row.occurred_at_us))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        self.inventory_admission().validate_procedure_coverage(
            parsed.iter().map(|(payload, _, _)| payload),
            false,
            StoreError::StoreCorrupt,
        )?;
        self.inventory_admission().validate(
            rows.iter()
                .zip(&parsed)
                .map(|(row, (payload, _, at))| (payload, row.source_kind, *at)),
            StoreError::StoreCorrupt,
        )?;
        self.validate_job_command(
            parsed
                .iter()
                .map(|(payload, _, occurred_at_us)| (payload, *occurred_at_us)),
        )?;
        self.validate_object_deletion_command(rows, &parsed)?;
        let pending_repository_closure = self.validate_scope_purge_payloads(
            rows.iter()
                .zip(parsed.iter())
                .map(|(row, (payload, _, occurred_at_us))| {
                    (
                        payload,
                        row.source_kind,
                        *occurred_at_us,
                        row.effective_config_hash,
                    )
                }),
            StoreError::StoreCorrupt,
        )?;
        self.validate_transition_pairs(parsed.iter().map(|(payload, _, _)| payload))
            .map_err(|_| StoreError::StoreCorrupt)?;
        self.validate_attempt_starts(parsed.iter().map(|(payload, _, _)| payload))?;
        self.validate_episode_binding_activation(parsed.iter().map(|(payload, _, _)| payload))
            .map_err(|_| StoreError::StoreCorrupt)?;
        self.validate_competing_selected_command(
            rows.iter()
                .zip(parsed.iter())
                .map(|(row, (payload, _, _))| (payload, row.source_kind)),
        )?;
        self.validate_mark_new_attempt_command(
            rows.iter()
                .zip(parsed.iter())
                .map(|(row, (payload, _, _))| (payload, row.source_kind)),
        )?;
        self.validate_procedure_usage_command(parsed.iter().map(|(payload, _, _)| payload))?;
        autoresearch::validate_controlled_command(
            self.controlled_run_admission(),
            parsed.iter().map(|(payload, _, _)| payload),
            StoreError::StoreCorrupt,
        )?;
        let command_payloads = parsed
            .iter()
            .map(|(payload, _, _)| payload)
            .collect::<Vec<_>>();
        self.validate_non_resurrection_command(&command_payloads, StoreError::StoreCorrupt)?;
        let accepted_edits = semantic::validate_command_boundary(
            &self.atoms,
            &self.proposals,
            &self.procedure,
            &self.scenario_core,
            self.frontier,
            rows.first().ok_or(StoreError::StoreCorrupt)?.command_id,
            (&self.tasks, &self.repositories),
            rows.iter()
                .zip(parsed.iter())
                .map(|(row, (payload, _, _))| {
                    (payload, row.occurred_at_us, row.effective_config_hash)
                }),
            StoreError::StoreCorrupt,
        )?;
        self.procedure.validate_command_cohort(
            &self.tasks,
            &accepted_edits,
            parsed.iter().map(|(payload, _, _)| payload),
        )?;
        let synthesis_refs = if parsed.iter().any(|(payload, _, _)| {
            matches!(
                payload,
                JournalPayload::SemanticDerivationRunRecorded(_)
                    | JournalPayload::SemanticDigestRecorded(_)
            )
        }) {
            self.synthesis_ref_set()
        } else {
            Default::default()
        };
        let proposal_evidence_refs = if parsed.iter().any(|(payload, _, _)| {
            matches!(payload, JournalPayload::SemanticDerivationRunRecorded(run)
                if run.source_target.is_none() && run.status == evertrace_domain::semantic::DerivationRunStatus::Succeeded)
        }) {
            self.synthesis_proposal_evidence_ref_set()
        } else {
            Default::default()
        };
        self.synthesis.validate_command(
            synthesis::SynthesisAdmissionView {
                episodes: &self.episodes,
                proposals: &self.proposals,
                atoms: &self.atoms,
                procedures: &self.procedure,
                scenario_core: &self.scenario_core,
                refs: &synthesis_refs,
                proposal_evidence_refs: &proposal_evidence_refs,
                source_receipts: &self.source_receipts,
                source_observations: &self.source_observations,
            },
            parsed.iter().map(|(payload, _, _)| payload),
        )?;
        crate::repository::validate_repository_payloads(
            parsed.iter().map(|(payload, _, _)| payload),
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
        let mut next = self;
        for (payload, seq, _) in parsed {
            if let JournalPayload::SourceIngestWatermark(watermark) = &payload {
                validate_source_ingest_watermark_admission(&next, watermark, rows)?;
            }
            next.apply_payload(payload, seq)?;
        }
        if let Some(closure) = pending_repository_closure {
            let repository_id = closure.repository_id.ok_or(StoreError::StoreCorrupt)?;
            next.repository_closures.insert(repository_id, closure);
        }
        next.validate_relations()?;
        Ok(next)
    }

    fn object_deletion_preview(
        &self,
        target: ObjectDeletionTarget,
    ) -> Result<crate::purge::ObjectDeletionPreview, StoreError> {
        derive_object_deletion_preview_from_inputs(self.object_deletion_inputs(), target)
    }

    fn validate_object_deletion_command(
        &self,
        rows: &[&JournalRow],
        parsed: &[(JournalPayload, u64, i64)],
    ) -> Result<(), StoreError> {
        self.validate_object_deletion_payloads(
            rows.iter()
                .zip(parsed)
                .map(|(row, (payload, _, occurred_at_us))| {
                    (
                        payload,
                        row.source_kind,
                        *occurred_at_us,
                        row.effective_config_hash,
                    )
                }),
            StoreError::StoreCorrupt,
        )
    }

    fn validate_object_deletion_payloads<'a>(
        &self,
        payloads: impl IntoIterator<Item = (&'a JournalPayload, SourceKind, i64, [u8; 32])>,
        error: StoreError,
    ) -> Result<(), StoreError> {
        let payloads = payloads.into_iter().collect::<Vec<_>>();
        let deletions = payloads
            .iter()
            .enumerate()
            .filter_map(|(index, (payload, _, _, _))| match payload {
                JournalPayload::ObjectDeletionLedgerRecorded(event) => {
                    Some((index, event.as_ref()))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        if deletions.is_empty() {
            return Ok(());
        }
        let [(deletion_index, deletion)] = deletions.as_slice() else {
            return Err(error);
        };
        let (_, source_kind, occurred_at_us, effective_config_hash) = payloads[*deletion_index];
        match deletion.phase {
            ObjectDeletionPhase::Pending => {
                if source_kind != SourceKind::Manual
                    || payloads
                        .iter()
                        .any(|(_, source_kind, _, _)| *source_kind != SourceKind::Manual)
                    || self.deletions.current(deletion.target).is_some()
                {
                    return Err(error);
                }
                let jobs = payloads
                    .iter()
                    .filter_map(|(payload, _, _, _)| match payload {
                        JournalPayload::JobState(job)
                            if job.kind == crate::purge::OBJECT_DELETION_JOB_KIND =>
                        {
                            Some(job)
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let [job] = jobs.as_slice() else {
                    return Err(error);
                };
                let preview = self
                    .object_deletion_preview(deletion.target)
                    .map_err(|_| error)?;
                let (expected_event, expected_job) = crate::purge::pending_object_deletion(
                    &preview,
                    deletion.purge_job_id,
                    occurred_at_us,
                    self.frontier,
                    effective_config_hash,
                )
                .map_err(|_| error)?;
                if *deletion != &expected_event || *job != &expected_job {
                    return Err(error);
                }
                let event_payloads = payloads
                    .iter()
                    .map(|(payload, _, _, _)| *payload)
                    .collect::<Vec<_>>();
                self.scenario_core.validate_deletion_support_fanout(
                    &preview.downstream_support_impacts,
                    occurred_at_us,
                    effective_config_hash,
                    &event_payloads,
                    error,
                )?;
                self.procedure.validate_deletion_review_holds(
                    &preview.dependent_procedure_impacts,
                    occurred_at_us,
                    &event_payloads,
                    error,
                )?;
                let expected_payloads = 2usize
                    .checked_add(
                        preview
                            .downstream_support_impacts
                            .len()
                            .checked_mul(4)
                            .ok_or(error)?,
                    )
                    .and_then(|count| count.checked_add(preview.dependent_procedure_impacts.len()))
                    .ok_or(error)?;
                if payloads.len() != expected_payloads {
                    return Err(error);
                }
            }
            ObjectDeletionPhase::Purged => {
                if payloads.len() != 3
                    || source_kind != SourceKind::System
                    || payloads
                        .iter()
                        .any(|(_, source_kind, _, _)| *source_kind != SourceKind::System)
                {
                    return Err(error);
                }
                let pending = self.deletions.current(deletion.target).ok_or(error)?;
                let queued = self.jobs.get(&pending.purge_job_id).ok_or(error)?;
                let (expected_event, expected_lease, expected_job) =
                    crate::purge::purged_object_deletion(pending, queued, occurred_at_us)
                        .map_err(|_| error)?;
                let leases = payloads
                    .iter()
                    .filter_map(|(payload, _, _, _)| match payload {
                        JournalPayload::JobLease(lease) => Some(lease),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let jobs = payloads
                    .iter()
                    .filter_map(|(payload, _, _, _)| match payload {
                        JournalPayload::JobState(job) => Some(job),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let ([lease], [job]) = (leases.as_slice(), jobs.as_slice()) else {
                    return Err(error);
                };
                if *deletion != &expected_event
                    || *lease != &expected_lease
                    || *job != &expected_job
                {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn validate_scope_purge_payloads<'a>(
        &self,
        payloads: impl IntoIterator<Item = (&'a JournalPayload, SourceKind, i64, [u8; 32])>,
        error: StoreError,
    ) -> Result<Option<RepositoryClosureKeys>, StoreError> {
        let payloads = payloads.into_iter().collect::<Vec<_>>();
        if payloads.iter().any(|(payload, _, _, _)| {
            self.repository_closures
                .values()
                .any(|closure| closure.references_payload(payload))
        }) {
            return Err(error);
        }
        let progress = payloads
            .iter()
            .filter_map(|(payload, _, _, _)| match payload {
                JournalPayload::ScopePurgeProgressRecorded(value) => Some(value.as_ref()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if progress.is_empty() {
            return Ok(None);
        }
        let [progress] = progress.as_slice() else {
            return Err(error);
        };
        let (_, source_kind, occurred_at_us, config_hash) = payloads
            .iter()
            .find(|(payload, _, _, _)| {
                matches!(payload, JournalPayload::ScopePurgeProgressRecorded(_))
            })
            .copied()
            .ok_or(error)?;
        if payloads
            .iter()
            .any(|(_, event_source, _, _)| *event_source != source_kind)
        {
            return Err(error);
        }
        match progress.stage {
            ScopePurgeStage::Pending => {
                if source_kind != SourceKind::Manual
                    || progress.confirmation_frontier != self.frontier
                    || self
                        .scope_purges
                        .current(progress.target.repository_id())
                        .is_some()
                {
                    return Err(error);
                }
                let jobs = payloads
                    .iter()
                    .filter_map(|(payload, _, _, _)| match payload {
                        JournalPayload::JobState(job)
                            if job.kind == crate::purge::REPOSITORY_SCOPE_PURGE_JOB_KIND =>
                        {
                            Some(job)
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let [job] = jobs.as_slice() else {
                    return Err(error);
                };
                let plan = crate::purge::RepositoryPurgePlan::for_revision(&job.algorithm_revision)
                    .map_err(|_| error)?;
                let preview = derive_repository_scope_purge_plan(
                    self.repository_scope_preview_inputs(),
                    progress.target.repository_id(),
                    progress.target.repository_revision(),
                    false,
                    plan,
                )
                .map_err(|_| error)?;
                let (expected_progress, expected_job, expected_revoked_target_jobs) =
                    crate::purge::pending_repository_scope_purge(
                        &preview,
                        progress.purge_job_id,
                        self.frontier,
                        occurred_at_us,
                        config_hash,
                    )
                    .map_err(|_| error)?;
                if *progress != &expected_progress || *job != &expected_job {
                    return Err(error);
                }
                let revoked_target_jobs = payloads
                    .iter()
                    .filter_map(|(payload, _, _, _)| match payload {
                        JournalPayload::JobState(job)
                            if job.kind != crate::purge::REPOSITORY_SCOPE_PURGE_JOB_KIND =>
                        {
                            Some((*job).clone())
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                if revoked_target_jobs != expected_revoked_target_jobs {
                    return Err(error);
                }
                let command_payloads = payloads
                    .iter()
                    .map(|(payload, _, _, _)| *payload)
                    .collect::<Vec<_>>();
                self.scenario_core.validate_deletion_support_fanout(
                    &preview.downstream_support_impacts,
                    occurred_at_us,
                    config_hash,
                    &command_payloads,
                    error,
                )?;
                self.procedure.validate_deletion_review_holds(
                    &preview.dependent_procedure_impacts,
                    occurred_at_us,
                    &command_payloads,
                    error,
                )?;
                let expected_count =
                    usize::from(preview.pending_command_event_count().map_err(|_| error)?);
                if payloads.len() != expected_count {
                    return Err(error);
                }
                return Ok(Some(preview.closure));
            }
            ScopePurgeStage::ProjectionClosed | ScopePurgeStage::PhysicalDeleting => {
                if source_kind != SourceKind::System || payloads.len() != 2 {
                    return Err(error);
                }
                let current = self
                    .scope_purges
                    .current(progress.target.repository_id())
                    .ok_or(error)?;
                if !current.validate_successor(progress)
                    || progress.stage == ScopePurgeStage::ProjectionClosed
                        && current.stage != ScopePurgeStage::Pending
                    || progress.stage == ScopePurgeStage::PhysicalDeleting
                        && !matches!(
                            current.stage,
                            ScopePurgeStage::ProjectionClosed | ScopePurgeStage::PhysicalDeleting
                        )
                {
                    return Err(error);
                }
                let job = self.jobs.get(&progress.purge_job_id).ok_or(error)?;
                if job.kind != crate::purge::REPOSITORY_SCOPE_PURGE_JOB_KIND
                    || job.state != JobStatus::Leased
                    || progress.next_ordinal > u64::from(job.budget.max_items)
                    || progress.stage == ScopePurgeStage::PhysicalDeleting
                        && progress.next_ordinal.saturating_sub(current.next_ordinal)
                            > crate::purge::REPOSITORY_SCOPE_PURGE_BATCH_SIZE
                {
                    return Err(error);
                }
                let jobs = payloads
                    .iter()
                    .filter_map(|(payload, _, _, _)| match payload {
                        JournalPayload::JobState(value) => Some(value),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let [queued] = jobs.as_slice() else {
                    return Err(error);
                };
                let mut expected = job.clone();
                expected.state = JobStatus::Queued;
                expected.lease_until_us = None;
                expected.backoff_until_us = None;
                if *queued != &expected {
                    return Err(error);
                }
            }
            ScopePurgeStage::Purged => {
                if source_kind != SourceKind::System || payloads.len() != 2 {
                    return Err(error);
                }
                let current = self
                    .scope_purges
                    .current(progress.target.repository_id())
                    .ok_or(error)?;
                if !current.validate_successor(progress) {
                    return Err(error);
                }
                let leased = self.jobs.get(&progress.purge_job_id).ok_or(error)?;
                let expected_job =
                    crate::purge::terminal_repository_scope_purge_job(current, leased)
                        .map_err(|_| error)?;
                let jobs = payloads
                    .iter()
                    .filter_map(|(payload, _, _, _)| match payload {
                        JournalPayload::JobState(value) => Some(value),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let [job] = jobs.as_slice() else {
                    return Err(error);
                };
                if *job != &expected_job {
                    return Err(error);
                }
            }
        }
        Ok(None)
    }

    fn validate_competing_selected_command<'a>(
        &self,
        payloads: impl IntoIterator<Item = (&'a JournalPayload, SourceKind)>,
    ) -> Result<(), StoreError> {
        let payloads = payloads.into_iter().collect::<Vec<_>>();
        let manual_selected = payloads
            .iter()
            .filter_map(|(payload, source_kind)| match payload {
                JournalPayload::CompetingAttemptGroupRecorded(value)
                    if *source_kind == SourceKind::Manual
                        && value.resolution_status == CompetingResolutionStatus::Selected =>
                {
                    Some(value.as_ref())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        if manual_selected.is_empty() {
            return Ok(());
        }
        if payloads.len() != 1 || manual_selected.len() != 1 {
            return Err(StoreError::StoreCorrupt);
        }
        let selected = manual_selected[0];
        let (current, _) = self
            .competing_groups
            .get(&selected.competing_group_id)
            .ok_or(StoreError::StoreCorrupt)?;
        if !matches!(
            current.resolution_status,
            CompetingResolutionStatus::Open | CompetingResolutionStatus::Unresolved
        ) {
            return Err(StoreError::StoreCorrupt);
        }
        current
            .validate_successor(selected)
            .map_err(|_| StoreError::StoreCorrupt)?;
        let chosen = selected
            .selected_attempt_id
            .filter(|chosen| current.member_attempt_ids.contains(chosen))
            .ok_or(StoreError::StoreCorrupt)?;
        let attempt = &self
            .attempts
            .get(&chosen)
            .ok_or(StoreError::StoreCorrupt)?
            .0;
        let cohort = derive_competing_selected_cohort(
            attempt,
            |id| self.integration_events.get(id).map(|(value, _)| value),
            |id| self.result_evidence.get(id).map(|(value, _)| value),
            |id| {
                self.experiment_run_revisions
                    .get(id)
                    .map(|(value, _)| value)
            },
        )
        .ok_or(StoreError::StoreCorrupt)?;
        if selected.resolution_evidence_refs != competing_selected_resolution_refs(current, &cohort)
        {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }

    fn validate_mark_new_attempt_command<'a>(
        &self,
        payloads: impl IntoIterator<Item = (&'a JournalPayload, SourceKind)>,
    ) -> Result<(), StoreError> {
        let payloads = payloads.into_iter().collect::<Vec<_>>();
        let manual_attempts = payloads
            .iter()
            .filter_map(|(payload, source_kind)| match payload {
                JournalPayload::AttemptRecorded(value) if *source_kind == SourceKind::Manual => {
                    Some(value.as_ref())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        if manual_attempts.is_empty() {
            return Ok(());
        }
        if payloads.len() != 1 || manual_attempts.len() != 1 {
            return Err(StoreError::StoreCorrupt);
        }
        let child = manual_attempts[0];
        let source_revision_id = child
            .resume_event_refs
            .as_slice()
            .first()
            .filter(|_| child.resume_event_refs.len() == 1)
            .and_then(|value| value.parse::<RevisionId>().ok())
            .ok_or(StoreError::StoreCorrupt)?;
        let (source, _) = self
            .attempt_revisions
            .get(&source_revision_id)
            .ok_or(StoreError::StoreCorrupt)?;
        if source.revision_id != source_revision_id
            || child.resumes_from_attempt_id != Some(source.attempt_id)
            || self
                .attempts
                .get(&source.attempt_id)
                .is_none_or(|(current, _)| current != source)
            || source.lifecycle_status != AttemptLifecycleStatus::Active
            || source.execution_status != AttemptExecutionStatus::Interrupted
            || self.attempt_revisions.values().any(|(attempt, _)| {
                attempt.revision_generation == 1
                    && attempt.predecessor_revision_id.is_none()
                    && attempt.resumes_from_attempt_id == Some(source.attempt_id)
            })
        {
            return Err(StoreError::StoreCorrupt);
        }
        let expected = canonical_mark_new_attempt_child(source, child, self.frontier)?;
        if child != &expected {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }

    fn classify_deletion_proposal(
        &self,
        proposal: &RevisionProposal,
    ) -> Result<ObjectDeletionCandidateAdmission, StoreError> {
        let Some(candidate) = deletion_candidate_from_proposal(proposal)? else {
            return Ok(ObjectDeletionCandidateAdmission::Clear);
        };
        self.classify_deletion_candidate(&candidate)
    }

    fn classify_deletion_candidate(
        &self,
        candidate: &ObjectDeletionCandidate,
    ) -> Result<ObjectDeletionCandidateAdmission, StoreError> {
        classify_deletion_candidate(
            self.deletions.events(),
            candidate,
            CandidateSourceLookup::Current {
                observations: &self.source_observations,
                receipts: &self.source_receipts,
                surfaces: &self.evidence_surfaces,
            },
        )
    }

    fn validate_changed_supports(
        &self,
        proposal: &RevisionProposal,
        payloads: &[&JournalPayload],
        error: StoreError,
    ) -> Result<(), StoreError> {
        if !(proposal.status == ProposalStatus::Accepted
            || proposal.status == ProposalStatus::Pending
                && proposal.parent_proposal_revision_id.is_none())
        {
            return Ok(());
        }
        let (validation, refs, exclude) =
            if let Some((validation, draft)) = proposal.atom_support_replacement() {
                let (base, _) = self
                    .atom_revisions
                    .get(&proposal.base_revision_id.ok_or(error)?)
                    .ok_or(error)?;
                if draft.supports_revision_refs == base.supports_revision_refs {
                    return Ok(());
                }
                (
                    validation,
                    &draft.supports_revision_refs,
                    Some(base.atom_id),
                )
            } else if let Some((validation, draft)) = proposal.procedure_support_replacement()
                && let Some(event) = self.scenario_core.validation(validation)
            {
                let base = self
                    .procedure
                    .revision(proposal.base_revision_id.ok_or(error)?)
                    .ok_or(error)?;
                if draft.support_revision_refs == base.draft.support_revision_refs {
                    return if proposal.status == ProposalStatus::Accepted {
                        Err(error)
                    } else {
                        Ok(())
                    };
                }
                if !self
                    .procedure
                    .procedure_support_repair_ready(base.revision_id)
                    || event.state != GlobalSupportState::Insufficient
                    || payloads.iter().any(|payload| {
                        matches!(payload, JournalPayload::ProcedureNegativeEvidenceRecorded(value)
                    if value.procedure_revision_id == base.revision_id)
                    })
                {
                    return Err(error);
                }
                (validation, &draft.support_revision_refs, None)
            } else {
                return Ok(());
            };
        let eligible = |revision| {
            let (atom, _) = self.atom_revisions.get(&revision)?;
            let current = self.atoms.get(&atom.atom_id)?;
            let target = ObjectDeletionTarget::Atom {
                atom_id: atom.atom_id,
            };
            let changing = payloads.iter().any(|payload| match payload {
                JournalPayload::AtomRecorded(other) => other.atom_id == atom.atom_id,
                JournalPayload::ObjectDeletionLedgerRecorded(event) => event.target == target,
                _ => false,
            });
            (atom.lifecycle_status == AtomLifecycleStatus::Active
                && current.0.revision_id == revision
                && self.scenario_core.atom_support_eligible(revision)
                && self.deletions.current(target).is_none()
                && !changing)
                .then_some(atom)
        };
        if self.scenario_core.validation(validation).is_none()
            || !Atom::support_closure_available(exclude, refs, eligible)
        {
            return Err(error);
        }
        Ok(())
    }

    fn validate_non_resurrection_command(
        &self,
        payloads: &[&JournalPayload],
        error: StoreError,
    ) -> Result<(), StoreError> {
        let has_tombstone = self.deletions.events().next().is_some();
        let accepted_root_creates = if has_tombstone {
            payloads
                .iter()
                .filter_map(|payload| match payload {
                    JournalPayload::RevisionProposalRecorded(proposal)
                        if proposal.status == ProposalStatus::Accepted
                            && proposal.operation == ProposalOperation::Create
                            && proposal.target_id.is_none()
                            && proposal.base_revision_id.is_none() =>
                    {
                        Some(proposal.as_ref())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        for payload in payloads {
            match payload {
                JournalPayload::AtomRecorded(atom) => {
                    if self.deletions.events().any(|deletion| {
                        deletion.target
                            == (ObjectDeletionTarget::Atom {
                                atom_id: atom.atom_id,
                            })
                    }) {
                        return Err(error);
                    }
                    if atom.parent_revision_id.is_none()
                        && atom.accepted_proposal_id.is_none()
                        && !matches!(
                            self.classify_direct_atom(atom)?,
                            ObjectDeletionCandidateAdmission::Clear
                        )
                    {
                        return Err(error);
                    }
                }
                JournalPayload::ProcedureRevisionRecorded(procedure) => {
                    if self.deletions.events().any(|deletion| {
                        deletion.target
                            == (ObjectDeletionTarget::Procedure {
                                procedure_id: procedure.procedure_id,
                            })
                    }) {
                        return Err(error);
                    }
                    if has_tombstone
                        && procedure.parent_revision_id.is_none()
                        && !matches!(
                            accepted_root_creates.as_slice(),
                            [proposal]
                                if accepted_root_create_matches_procedure(proposal, procedure)
                        )
                    {
                        return Err(error);
                    }
                }
                JournalPayload::CoreMembershipRecorded(membership) => {
                    if self.deletions.events().any(|deletion| {
                        deletion.target
                            == (ObjectDeletionTarget::CoreMembership {
                                core_membership_id: membership.core_membership_id,
                            })
                    }) {
                        return Err(error);
                    }
                    if has_tombstone
                        && membership.supersedes_membership_revision_id.is_none()
                        && !matches!(
                            accepted_root_creates.as_slice(),
                            [proposal]
                                if accepted_root_create_matches_membership(proposal, membership)
                        )
                    {
                        return Err(error);
                    }
                }
                _ => {}
            }
        }
        let mut reauthorized = 0usize;
        for proposal in payloads.iter().filter_map(|payload| match payload {
            JournalPayload::RevisionProposalRecorded(value) => Some(value.as_ref()),
            _ => None,
        }) {
            self.validate_changed_supports(proposal, payloads, error)?;
            let admission = self.classify_deletion_proposal(proposal)?;
            if let Some(ProposalAcceptanceAuthority::WebAcceptance { intent, .. }) = proposal
                .acceptance
                .as_ref()
                .map(|audit| &audit.authority_basis)
            {
                if !admission.permits_web_acceptance(intent.reauthorization.as_deref()) {
                    return Err(error);
                }
                if intent.reauthorization.is_some()
                    && let Some(draft) = proposal.global_atom_creation_draft()
                    && (draft.supports_revision_refs.is_empty()
                        || !draft.supports_revision_refs.iter().all(|revision| {
                            self.atom_revisions.get(revision).is_some_and(|(atom, _)| {
                                atom.lifecycle_status == AtomLifecycleStatus::Active
                                    && self.atoms.get(&atom.atom_id).is_some_and(|(current, _)| {
                                        current.revision_id == *revision
                                    })
                                    && self
                                        .deletions
                                        .current(ObjectDeletionTarget::Atom {
                                            atom_id: atom.atom_id,
                                        })
                                        .is_none()
                            })
                        }))
                {
                    return Err(error);
                }
                continue;
            }
            match admission {
                ObjectDeletionCandidateAdmission::Clear => {}
                ObjectDeletionCandidateAdmission::FixedSuppression => return Err(error),
                admission @ ObjectDeletionCandidateAdmission::HistoricalConflict { .. } => {
                    if proposal.eligibility
                        != evertrace_domain::semantic::ProposalEligibility::ManualRequired
                    {
                        return Err(error);
                    }
                    if proposal.status == ProposalStatus::Accepted {
                        let deletion = admission
                            .representative_historical_deletion()
                            .ok_or(error)?;
                        self.validate_reauthorization_acceptance(
                            payloads, proposal, deletion, error,
                        )?;
                        reauthorized = reauthorized.checked_add(1).ok_or(error)?;
                    }
                }
            }
        }
        if reauthorized > 1 {
            return Err(error);
        }
        Ok(())
    }

    fn classify_direct_atom(
        &self,
        atom: &Atom,
    ) -> Result<ObjectDeletionCandidateAdmission, StoreError> {
        let mut source_derivation_refs = atom
            .source_observation_refs
            .iter()
            .map(ToString::to_string)
            .chain(atom.evidence_refs.iter().cloned())
            .collect::<Vec<_>>();
        source_derivation_refs.sort();
        source_derivation_refs.dedup();
        let candidate = ObjectDeletionCandidate {
            family: "atom",
            canonical_payload: hex(&atom
                .semantic_structure_hash()
                .map_err(|_| StoreError::StoreCorrupt)?),
            semantic_kind: serde_json::to_string(&atom.kind)
                .map_err(|_| StoreError::Serialization)?,
            scope_identity: serde_json::to_string(&atom.scope)
                .map_err(|_| StoreError::Serialization)?,
            source_derivation_refs,
        };
        self.classify_deletion_candidate(&candidate)
    }

    fn validate_reauthorization_acceptance(
        &self,
        payloads: &[&JournalPayload],
        accepted: &RevisionProposal,
        deletion: &ObjectDeletionLedgerEvent,
        error: StoreError,
    ) -> Result<(), StoreError> {
        let acceptance = accepted.acceptance.as_ref().ok_or(error)?;
        if !matches!(
            acceptance.authority_basis,
            ProposalAcceptanceAuthority::TuiAcceptance { .. }
        ) {
            return Err(error);
        }
        let reviewed = payloads
            .iter()
            .filter_map(|payload| match payload {
                JournalPayload::RevisionProposalRecorded(value)
                    if value.proposal_revision_id == acceptance.reviewed_proposal_revision_id =>
                {
                    Some(value.as_ref())
                }
                _ => None,
            })
            .next()
            .or_else(|| {
                self.proposal_revisions
                    .get(&acceptance.reviewed_proposal_revision_id)
                    .map(|(value, _)| value)
            })
            .filter(|value| {
                value.proposal_id == accepted.proposal_id
                    && value.fingerprint == acceptance.reviewed_fingerprint
            })
            .ok_or(error)?;
        let observation_id = acceptance
            .acceptance_event_ref
            .parse::<SourceObservationId>()
            .map_err(|_| error)?;
        let observation = payloads
            .iter()
            .find_map(|payload| match payload {
                JournalPayload::SourceObservationRecorded(value)
                    if value.source_observation_id == observation_id =>
                {
                    Some(value.as_ref())
                }
                _ => None,
            })
            .ok_or(error)?;
        let receipt = payloads
            .iter()
            .find_map(|payload| match payload {
                JournalPayload::SourceReceiptRecorded(value)
                    if value.source_receipt_id == observation.source_receipt_ref
                        && value.source_observation_id == observation_id =>
                {
                    Some(value.as_ref())
                }
                _ => None,
            })
            .ok_or(error)?;
        if receipt.source_ref != reviewed.proposal_id.to_string()
            || receipt.source_revision.as_str() != reviewed.proposal_revision_id.to_string()
        {
            return Err(error);
        }
        let intent = ObjectReauthorizationIntent::new(deletion, reviewed).ok_or(error)?;
        let canonical = intent.canonical_toml(deletion, reviewed).ok_or(error)?;
        let expected = payload_fingerprint(
            observation.canonicalization_revision,
            canonical.as_bytes(),
            None,
        )
        .map_err(|_| error)?;
        if observation.payload_fingerprint != hex(&expected)
            || receipt.eligible_event_manifest_ref != TUI_ACCEPTANCE_EVENT_MANIFEST_REF
            || acceptance.accepted_at_us < receipt.recorded_at_us
        {
            return Err(error);
        }
        Ok(())
    }

    fn validate_job_command<'a>(
        &self,
        payloads: impl IntoIterator<Item = (&'a JournalPayload, i64)>,
    ) -> Result<(), StoreError> {
        let mut payloads = payloads
            .into_iter()
            .filter(|(payload, _)| {
                matches!(
                    payload,
                    JournalPayload::JobState(_) | JournalPayload::JobLease(_)
                )
            })
            .peekable();
        if payloads.peek().is_none() {
            return Ok(());
        }
        let mut jobs = self.jobs.clone();
        for (payload, occurred_at_us) in payloads {
            match payload {
                JournalPayload::JobState(next) => {
                    if let Some(current) = jobs.get(&next.job_id) {
                        validate_job_successor(current, next, occurred_at_us)?;
                    } else if next.state != JobStatus::Queued {
                        return Err(StoreError::StoreCorrupt);
                    }
                    jobs.insert(next.job_id, next.clone());
                }
                JournalPayload::JobLease(lease) => {
                    let job = jobs
                        .get_mut(&lease.job_id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    if job.target_generation != lease.target_generation
                        || job.state != JobStatus::Queued
                        || job.terminal.is_some()
                        || job.attempt.checked_add(1) != Some(lease.attempt)
                        || lease.lease_until_us <= occurred_at_us
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    job.state = JobStatus::Leased;
                    job.attempt = lease.attempt;
                    job.lease_until_us = Some(lease.lease_until_us);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn validate_transition_pairs<'a>(
        &self,
        payloads: impl IntoIterator<Item = &'a JournalPayload>,
    ) -> Result<(), StoreError> {
        let mut lanes = BTreeMap::new();
        let mut receipts = BTreeMap::new();
        for payload in payloads {
            match payload {
                JournalPayload::ExecutionLaneRecorded(value) => {
                    insert_unique_transition(&mut lanes, value.execution_lane_id, value.as_ref())?;
                }
                JournalPayload::CaptureReceiptRecorded(value) => {
                    insert_unique_transition(
                        &mut receipts,
                        value.execution_lane_id,
                        value.as_ref(),
                    )?;
                }
                _ => {}
            }
        }
        if lanes.keys().copied().collect::<BTreeSet<_>>()
            != receipts.keys().copied().collect::<BTreeSet<_>>()
        {
            return Err(StoreError::InvalidInput);
        }
        for (lane_id, lane) in lanes {
            let receipt = receipts
                .get(&lane_id)
                .copied()
                .ok_or(StoreError::InvalidInput)?;
            if lane.active_capture_receipt_revision_id != receipt.capture_receipt_revision_id
                || receipt.execution_lane_id != lane_id
            {
                return Err(StoreError::InvalidInput);
            }
            match (
                self.execution_lanes.get(&lane_id),
                self.capture_receipts.get(&lane_id),
            ) {
                (None, None) => {
                    if lane.lane_revision != 1
                        || lane.predecessor_revision.is_some()
                        || receipt.predecessor_revision_id.is_some()
                    {
                        return Err(StoreError::InvalidInput);
                    }
                }
                (Some((current_lane, _)), Some((current_receipt, _))) => {
                    if lane.lane_revision != current_lane.lane_revision + 1
                        || lane.predecessor_revision != Some(current_lane.lane_revision)
                        || receipt.capture_receipt_revision_id
                            == current_receipt.capture_receipt_revision_id
                        || receipt.predecessor_revision_id
                            != Some(current_receipt.capture_receipt_revision_id)
                        || lane.host_session_id != current_lane.host_session_id
                        || lane.agent_id != current_lane.agent_id
                        || lane.host_lane_key != current_lane.host_lane_key
                        || current_lane.finalized && !lane.finalized
                    {
                        return Err(StoreError::InvalidInput);
                    }
                }
                _ => return Err(StoreError::StoreCorrupt),
            }
        }
        Ok(())
    }

    fn apply_payload(&mut self, payload: JournalPayload, seq: u64) -> Result<(), StoreError> {
        match payload {
            JournalPayload::JobState(value) => {
                record_import_job(&mut self.import_jobs, &value);
                self.jobs.insert(value.job_id, value);
            }
            JournalPayload::JobLease(value) => {
                let job = self
                    .jobs
                    .get_mut(&value.job_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                job.state = JobStatus::Leased;
                job.attempt = value.attempt;
                job.lease_until_us = Some(value.lease_until_us);
            }
            JournalPayload::SourceReceiptRecorded(value) => {
                record_known_source(&mut self.source_ranges, &value)?;
                if Arc::make_mut(&mut self.source_receipts)
                    .insert(value.source_receipt_id, (Arc::new(*value), seq))
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            JournalPayload::SourceRevisionRecorded(value) => {
                record_import_revision(&mut self.source_watermarks, &value, seq);
            }
            JournalPayload::SourceIngestWatermark(value) => {
                record_source_watermark(&mut self.source_watermarks, value);
            }
            JournalPayload::SourceObservationRecorded(value) => {
                if Arc::make_mut(&mut self.source_observations)
                    .insert(value.source_observation_id, (Arc::new(*value), seq))
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            JournalPayload::EvidenceSurfaceRecorded(value) => {
                if Arc::make_mut(&mut self.evidence_surfaces)
                    .insert(
                        value.source_observation_revision_ref,
                        (Arc::new(*value), seq),
                    )
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            JournalPayload::HostOccurrenceNormalized(value) => {
                let value = *value;
                replace_occurrence(&mut self.host_occurrences, value.clone(), seq)?;
                let key = (value.host_occurrence_id, value.normalization_revision);
                match self.host_occurrence_revisions.entry(key) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert((value, seq));
                    }
                    std::collections::btree_map::Entry::Occupied(entry)
                        if entry.get().0 == value => {}
                    std::collections::btree_map::Entry::Occupied(_) => {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
            }
            JournalPayload::OperationDerived(value) => {
                let value = *value;
                replace_operation(&mut self.operations, value.clone(), seq)?;
                let key = (value.operation_id, value.operation_revision);
                match self.operation_revisions.entry(key) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert((value, seq));
                    }
                    std::collections::btree_map::Entry::Occupied(entry)
                        if entry.get().0 == value => {}
                    std::collections::btree_map::Entry::Occupied(_) => {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
            }
            JournalPayload::ScopeEffectDerived(value) => {
                if let Some((current, _)) = self.scope_effects.get(&value.scope_effect_id)
                    && current != value.as_ref()
                {
                    return Err(StoreError::StoreCorrupt);
                }
                self.scope_effects
                    .insert(value.scope_effect_id, (*value, seq));
            }
            JournalPayload::ExecutionLaneRecorded(value) => {
                let value = *value;
                replace_lane(&mut self.execution_lanes, value.clone(), seq)?;
                if self
                    .execution_lane_revisions
                    .insert((value.execution_lane_id, value.lane_revision), (value, seq))
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            JournalPayload::CaptureReceiptRecorded(value) => {
                record_capture_receipt(
                    &mut self.capture_receipts,
                    &mut self.capture_receipt_revisions,
                    *value,
                    seq,
                )?;
            }
            JournalPayload::CaptureGapMarkerRecorded(value) => {
                replace_gap(&mut self.capture_gaps, *value, seq)?;
            }
            JournalPayload::CaptureOutageIntervalRecorded(value) => {
                replace_outage(&mut self.capture_outages, *value, seq)?;
            }
            JournalPayload::SourceCloseReconciliation(value) => {
                if self
                    .source_close_reconciliations
                    .insert(value.reconciliation_ref.clone(), (value, seq))
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            JournalPayload::RepositoryInstanceRecorded(value) => {
                crate::repository::replace_repository(&mut self.repositories, *value, seq)?;
            }
            JournalPayload::CapabilityInventoryRecorded(value) => {
                self.inventory.record(*value, seq)?;
            }
            JournalPayload::WorktreeInstanceRecorded(value) => {
                crate::repository::replace_worktree(&mut self.worktrees, *value, seq)?;
            }
            JournalPayload::WorktreeSnapshotRecorded(value) => {
                crate::repository::replace_snapshot(&mut self.worktree_snapshots, *value, seq)?;
            }
            JournalPayload::WorktreeTransitionRecorded(value) => {
                crate::repository::replace_transition(&mut self.worktree_transitions, *value, seq)?;
            }
            JournalPayload::IntegrationEventRecorded(value) => {
                crate::repository::replace_integration(&mut self.integration_events, *value, seq)?;
            }
            JournalPayload::TaskRecorded(value) => {
                replace_task(&mut self.tasks, *value, seq)?;
            }
            JournalPayload::WorkstreamRecorded(value) => {
                replace_workstream(&mut self.workstreams, *value, seq)?;
            }
            JournalPayload::WorkBindingRecorded(value) => {
                replace_work_binding(&mut self.work_bindings, *value, seq)?;
            }
            JournalPayload::AttemptRecorded(value) => {
                record_attempt(&mut self.attempts, &mut self.attempt_revisions, *value, seq)?
            }
            JournalPayload::CompetingAttemptGroupRecorded(value) => record_competing_group(
                &mut self.competing_groups,
                &mut self.competing_group_revisions,
                *value,
                seq,
            )?,
            JournalPayload::OperationBurstRecorded(value) => record_operation_burst(
                &mut self.operation_bursts,
                &mut self.operation_burst_revisions,
                *value,
                seq,
            )?,
            JournalPayload::WorkEpisodeRecorded(value) => {
                record_episode(&mut self.episodes, &mut self.episode_revisions, *value, seq)?
            }
            JournalPayload::WorkCheckpointRecorded(value) => {
                record_checkpoint(&mut self.checkpoints, *value, seq)?;
            }
            JournalPayload::SegmentationCorrectionRecorded(value) => {
                record_correction(&mut self.corrections, *value, seq)?;
            }
            JournalPayload::RecoveryCaptureRequestRecorded(value) => recovery::record_request(
                &mut self.recovery_requests,
                &mut self.recovery_request_revisions,
                *value,
                seq,
                StoreError::StoreCorrupt,
            )?,
            JournalPayload::RecoveryBundleRecorded(value) => recovery::record_bundle(
                &mut self.recovery_bundles,
                *value,
                seq,
                StoreError::StoreCorrupt,
            )?,
            JournalPayload::RecoveryApplicationRecorded(value) => recovery::record_application(
                &mut self.recovery_applications,
                &mut self.recovery_application_revisions,
                *value,
                seq,
                StoreError::StoreCorrupt,
            )?,
            JournalPayload::ExperimentRunRecorded(value) => record_run(
                &mut self.experiment_runs,
                Some(&mut self.experiment_run_revisions),
                *value,
                seq,
                StoreError::StoreCorrupt,
            )?,
            JournalPayload::ResultEvidenceRecorded(value) => record_result(
                &mut self.result_evidence,
                Some(&mut self.result_evidence_revisions),
                *value,
                seq,
                StoreError::StoreCorrupt,
            )?,
            JournalPayload::WorkArtifactRecorded(value) => record_artifact(
                &mut self.work_artifacts,
                Some(&mut self.artifact_revisions),
                *value,
                seq,
                StoreError::StoreCorrupt,
            )?,
            JournalPayload::AtomRecorded(value) => semantic::record_atom_event(
                &mut self.atoms,
                &mut self.atom_revisions,
                &self.deletions,
                *value,
                seq,
                StoreError::StoreCorrupt,
            )?,
            JournalPayload::RevisionProposalRecorded(value) => semantic::record_proposal(
                &mut self.proposals,
                &mut self.proposal_revisions,
                *value,
                seq,
                StoreError::StoreCorrupt,
            )?,
            payload @ (JournalPayload::ProcedureRevisionRecorded(_)
            | JournalPayload::ProcedureStateRecorded(_)
            | JournalPayload::ProcedureUsageRecorded(_)
            | JournalPayload::ProcedureNegativeEvidenceRecorded(_)
            | JournalPayload::ProcedureNegativeReviewRecorded(_)) => {
                self.procedure.apply(payload, seq)?;
            }
            payload @ (JournalPayload::ScenarioRecorded(_)
            | JournalPayload::CoreMembershipRecorded(_)
            | JournalPayload::GlobalSupportContractRecorded(_)
            | JournalPayload::GlobalSupportValidationRecorded(_)) => {
                self.scenario_core.apply(payload, seq)?;
            }
            payload @ (JournalPayload::SemanticDigestRecorded(_)
            | JournalPayload::SemanticDerivationRunRecorded(_)) => {
                self.synthesis.apply(payload, seq)?;
            }
            JournalPayload::ObjectDeletionLedgerRecorded(value) => {
                self.deletions
                    .apply(*value, seq, StoreError::StoreCorrupt)?;
            }
            JournalPayload::ScopePurgeProgressRecorded(value) => {
                self.scope_purges
                    .apply(*value, seq, StoreError::StoreCorrupt)?;
            }
            JournalPayload::RecallLedgerRecorded(value) => {
                self.recall_ledger.apply(*value, seq)?;
            }
            JournalPayload::SessionImportEventRecorded(value) => {
                if let crate::SessionImportEventKind::MetadataObserved { metadata } = &value.event
                    && metadata
                        .repository_read_restrictions
                        .as_ref()
                        .is_some_and(|ids| ids.iter().any(|id| !self.repositories.contains_key(id)))
                {
                    return Err(StoreError::InvalidInput);
                }
                if let crate::SessionImportEventKind::MetadataObserved { metadata } = &value.event {
                    validate_prospective_origin_context(
                        metadata,
                        &self.worktree_snapshots,
                        &self.worktrees,
                        &self.repositories,
                    )?;
                    let current = self.session_imports.get(&value.source_key());
                    if prospective_origin_is_new_for_revision(current, metadata) {
                        let source = session_import_source_instance(&value)?;
                        if session_import_revision_has_facts(
                            &self.source_watermarks,
                            &self.source_ranges,
                            &source,
                            &metadata.source_revision,
                        ) {
                            return Err(StoreError::InvalidInput);
                        }
                    }
                }
                let next = crate::session_import::apply_session_event(
                    self.session_imports.get(&value.source_key()),
                    &value,
                    seq,
                )
                .map_err(|_| StoreError::InvalidInput)?;
                self.session_imports.insert(value.source_key(), next);
            }
            _ => {}
        }
        self.frontier = self.frontier.max(seq);
        Ok(())
    }

    fn validate_relations(&self) -> Result<(), StoreError> {
        self.inventory
            .validate_relations(&self.repositories, &self.worktrees)?;
        for current in self.session_imports.values() {
            validate_prospective_origin_context(
                &current.metadata,
                &self.worktree_snapshots,
                &self.worktrees,
                &self.repositories,
            )?;
        }
        self.inventory
            .validate_procedure_refs(self.proposal_revisions.values().map(|(value, _)| value))?;
        validate_source_local_relations(
            &self.source_observations,
            &self.source_receipts,
            &self.host_occurrences,
            &self.operations,
        )?;
        validate_capture_relations(
            &self.execution_lanes,
            &self.capture_receipts,
            &self.capture_gaps,
            &self.capture_outages,
            &self.source_close_reconciliations,
            &self.source_ranges,
            &self.operations.keys().copied().collect(),
        )?;
        crate::repository::validate_repository_relations(
            &self.repositories,
            &self.worktrees,
            &self.worktree_snapshots,
            &self.worktree_transitions,
            &self.integration_events,
        )?;
        validate_work_identity_relations(
            &self.tasks,
            &self.workstreams,
            &self.repositories,
            &self.worktrees,
        )?;
        validate_work_binding_relations(
            &self.work_bindings,
            &self.operations,
            &self.scope_effects,
            &self.tasks,
            &self.workstreams,
            &self.attempts,
            &self.competing_groups,
            &self.episodes,
            &self.experiment_runs,
        )?;
        validate_attempt_relations(
            &self.attempts,
            &self.attempt_revisions,
            &self.competing_groups,
            &self.tasks,
            &self.workstreams,
            &self.execution_lanes,
            &self.worktree_snapshots,
            &self.worktree_transitions,
            &self.integration_events,
            &self.work_bindings,
        )?;
        validate_episode_relations(
            &self.episodes,
            &self.episode_revisions,
            &self.checkpoints,
            &self.corrections,
            &self.tasks,
            &self.workstreams,
            &self.attempts,
            &self.attempt_revisions,
            &self.competing_groups,
            &self.work_bindings,
            &self.operation_bursts,
            &self.operation_burst_revisions,
            &self.operation_revisions,
            &self.host_occurrence_revisions,
            &self.source_observations,
            &self.scope_effects,
            &self.execution_lanes,
            &self.capture_receipt_revisions,
            &self.capture_gaps,
            &self.capture_outages,
            &self.worktree_snapshots,
            &self.worktree_transitions,
            &self.integration_events,
        )?;
        recovery::validate_relations(recovery::RecoveryRelationInputs {
            requests: &self.recovery_requests,
            bundles: &self.recovery_bundles,
            applications: &self.recovery_applications,
            application_revisions: &self.recovery_application_revisions,
            worktrees: &self.worktrees,
            snapshots: &self.worktree_snapshots,
            operation_revisions: &self.operation_revisions,
            execution_lane_revisions: &self.execution_lane_revisions,
            capture_receipt_revisions: &self.capture_receipt_revisions,
            scope_effects: &self.scope_effects,
            source_observations: &self.source_observations,
            source_receipts: &self.source_receipts,
            attempt_revisions: &self.attempt_revisions,
            competing_group_revisions: &self.competing_group_revisions,
        })?;
        autoresearch::validate_relations(autoresearch::AutoresearchRelationInputs {
            runs: &self.experiment_runs,
            run_revisions: &self.experiment_run_revisions,
            results: &self.result_evidence,
            artifacts: &self.work_artifacts,
            attempts: &self.attempts,
            tasks: &self.tasks,
            workstreams: &self.workstreams,
            operations: &self.operations,
            episodes: &self.episodes,
            snapshots: &self.worktree_snapshots,
            repositories: &self.repositories,
            worktrees: &self.worktrees,
            source_receipts: &self.source_receipts,
            source_observations: &self.source_observations,
        })?;
        let deleted_revision_ids = self
            .deletions
            .events()
            .flat_map(|event| event.exact_revision_ids.iter().copied())
            .collect::<BTreeSet<_>>();
        semantic::validate_relations(semantic::SemanticRelationInputs {
            atom_revisions: &self.atom_revisions,
            deleted_revision_ids: &deleted_revision_ids,
            proposal_revisions: &self.proposal_revisions,
            source_observations: &self.source_observations,
            source_receipts: &self.source_receipts,
            evidence_surfaces: &self.evidence_surfaces,
            tasks: &self.tasks,
            repositories: &self.repositories,
            worktrees: &self.worktrees,
            results: &self.result_evidence,
            artifacts: &self.work_artifacts,
            procedure: &self.procedure,
            scenario_core: &self.scenario_core,
            semantic_digests: self.synthesis.digests(),
            deletions: &self.deletions,
        })?;
        self.validate_procedure_relations()?;
        validate_recall_relations(
            self.recall_ledger.values(),
            &self.execution_lanes,
            &self.tasks,
            &self.workstreams,
            &self.episode_revisions,
            &self.atom_revisions,
        )?;
        Ok(())
    }
}

pub(crate) fn proposal_targets_deleted(
    proposal: &RevisionProposal,
    atom_ids: &BTreeSet<AtomId>,
    procedure_ids: &BTreeSet<ProcedureId>,
    membership_ids: &BTreeSet<evertrace_domain::ids::CoreMembershipId>,
) -> bool {
    let direct = match proposal.target_id {
        Some(ProposalTargetId::Atom(id)) => atom_ids.contains(&id),
        Some(ProposalTargetId::Procedure(id)) => procedure_ids.contains(&id),
        Some(ProposalTargetId::CoreMembership(id)) => membership_ids.contains(&id),
        None => false,
    };
    direct
        || proposal.acceptance.as_ref().is_some_and(|acceptance| {
            match &acceptance.accepted_target {
                AcceptedProposalTarget::Atom { atom_id, .. } => atom_ids.contains(atom_id),
                AcceptedProposalTarget::Procedure { procedure_id, .. } => {
                    procedure_ids.contains(procedure_id)
                }
                AcceptedProposalTarget::CoreMembership {
                    core_membership_id, ..
                } => membership_ids.contains(core_membership_id),
            }
        })
}

fn validate_recall_ledger_relations(state: &ReducerState) -> Result<(), StoreError> {
    validate_recall_relations(
        state.recall_ledger.values(),
        &state.execution_lanes,
        &state.tasks,
        &state.workstreams,
        &state.episode_revisions,
        &state.atom_revisions,
    )
}

fn validate_recall_relations<'a>(
    needs: impl Iterator<Item = &'a evertrace_domain::recall::RecallNeed>,
    execution_lanes: &BTreeMap<ExecutionLaneId, (ExecutionLane, u64)>,
    tasks: &BTreeMap<TaskId, (Task, u64)>,
    workstreams: &BTreeMap<WorkstreamId, (Workstream, u64)>,
    episode_revisions: &BTreeMap<evertrace_domain::revision::RevisionId, (WorkEpisode, u64)>,
    atom_revisions: &BTreeMap<evertrace_domain::revision::RevisionId, (Atom, u64)>,
) -> Result<(), StoreError> {
    for need in needs {
        let lane = execution_lanes
            .get(&need.execution_lane_id)
            .ok_or(StoreError::StoreCorrupt)?;
        tasks.get(&need.task_id).ok_or(StoreError::StoreCorrupt)?;
        let workstream = workstreams
            .get(&need.workstream_id)
            .ok_or(StoreError::StoreCorrupt)?;
        let episode = episode_revisions
            .get(&need.episode_revision_id)
            .ok_or(StoreError::StoreCorrupt)?;
        if lane.0.host_session_id != need.session_id
            || workstream.0.task_id != need.task_id
            || !workstream
                .0
                .execution_lane_ids
                .contains(&need.execution_lane_id)
            || episode.0.task_id != need.task_id
            || episode.0.workstream_id != need.workstream_id
            || !episode
                .0
                .execution_lane_ids
                .contains(&need.execution_lane_id)
            || !episode.0.session_ids.contains(&need.session_id)
            || need.source_revision_ids.iter().any(|revision| {
                !atom_revisions.contains_key(revision) && !episode_revisions.contains_key(revision)
            })
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    Ok(())
}

fn ordered_command_batches(rows: &[JournalRow]) -> Result<Vec<Vec<&JournalRow>>, StoreError> {
    validate_journal_rows(rows)?;
    let mut by_command = BTreeMap::new();
    for row in rows {
        by_command
            .entry(row.command_id)
            .or_insert_with(Vec::new)
            .push(row);
    }
    let mut batches = by_command
        .into_values()
        .map(|mut batch| {
            batch.sort_by_key(|row| row.ordinal);
            let first_seq = batch
                .first()
                .map(|row| row.seq)
                .ok_or(StoreError::StoreCorrupt)?;
            if batch
                .iter()
                .enumerate()
                .any(|(ordinal, row)| row.seq != first_seq.saturating_add(ordinal as u64))
            {
                return Err(StoreError::StoreCorrupt);
            }
            Ok((first_seq, batch))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    batches.sort_by_key(|(first_seq, _)| *first_seq);
    Ok(batches.into_iter().map(|(_, batch)| batch).collect())
}

fn insert_unique_transition<K: Ord, V>(
    values: &mut BTreeMap<K, V>,
    key: K,
    value: V,
) -> Result<(), StoreError> {
    if values.insert(key, value).is_some() {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

fn record_known_source(
    ranges: &mut BTreeMap<String, KnownSourceRange>,
    receipt: &SourceReceipt,
) -> Result<(), StoreError> {
    let source_ref = source_revision_ref(&receipt.source_instance_id, &receipt.source_revision);
    let entry = ranges
        .entry(source_ref)
        .or_insert_with(|| KnownSourceRange {
            sequences: BTreeSet::new(),
            receipt_ids: BTreeMap::new(),
            sequence_origin: receipt.source_sequence_origin,
            close_watermark: receipt.close_watermark,
            eligible_event_manifest_refs: BTreeSet::new(),
        });
    entry.sequences.insert(receipt.source_sequence);
    if crate::session_import::is_session_import_source(receipt.source_instance_id.as_str()) {
        entry
            .receipt_ids
            .entry(receipt.source_sequence)
            .or_default()
            .insert(receipt.source_receipt_id);
    }
    if let Some(origin) = receipt.source_sequence_origin {
        if entry
            .sequence_origin
            .is_some_and(|current| current != origin)
        {
            return Err(StoreError::StoreCorrupt);
        }
        entry.sequence_origin = Some(origin);
    }
    entry
        .eligible_event_manifest_refs
        .insert(receipt.eligible_event_manifest_ref.clone());
    if let Some(close) = receipt.close_watermark {
        if entry.last_sequence().is_some_and(|last| close < last)
            || entry
                .close_watermark
                .is_some_and(|current| current != close)
        {
            return Err(StoreError::StoreCorrupt);
        }
        entry.close_watermark = Some(close);
    }
    if entry
        .close_watermark
        .is_some_and(|close| entry.last_sequence().is_some_and(|last| last > close))
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn current_source_ranges(
    receipts: &SourceReceiptFacts,
) -> Result<BTreeMap<String, KnownSourceRange>, StoreError> {
    let mut ranges = BTreeMap::new();
    for (receipt, _) in receipts.values() {
        record_known_source(&mut ranges, receipt)?;
    }
    Ok(ranges)
}

fn validate_capture_relations(
    lanes: &BTreeMap<ExecutionLaneId, (ExecutionLane, u64)>,
    receipts: &BTreeMap<ExecutionLaneId, (CaptureReceipt, u64)>,
    gaps: &BTreeMap<String, (CaptureGapMarkerEvidence, u64)>,
    outages: &BTreeMap<CaptureOutageIntervalId, (CaptureOutageInterval, u64)>,
    reconciliations: &BTreeMap<String, (SourceCloseReconciliation, u64)>,
    source_ranges: &BTreeMap<String, KnownSourceRange>,
    operation_ids: &BTreeSet<OperationId>,
) -> Result<(), StoreError> {
    if lanes.len() != receipts.len() {
        return Err(StoreError::StoreCorrupt);
    }
    let known_close_refs = source_ranges
        .iter()
        .filter_map(|(source_ref, range)| {
            range
                .close_watermark
                .map(|close| format!("{source_ref}:{close}"))
        })
        .collect::<BTreeSet<_>>();
    for (lane_id, (lane, _)) in lanes {
        let receipt = receipts.get(lane_id).ok_or(StoreError::StoreCorrupt)?;
        if receipt.0.capture_receipt_revision_id != lane.active_capture_receipt_revision_id
            || receipt.0.execution_lane_id != *lane_id
            || receipt.0.predecessor_revision_id == Some(receipt.0.capture_receipt_revision_id)
            || lane
                .operation_ids
                .iter()
                .any(|id| !operation_ids.contains(id))
            || receipt
                .0
                .source_revision_refs
                .iter()
                .any(|reference| !source_ranges.contains_key(reference))
            || receipt
                .0
                .source_close_watermark_refs
                .iter()
                .any(|reference| !known_close_refs.contains(reference))
            || receipt
                .0
                .capture_gap_marker_refs
                .iter()
                .any(|reference| !gaps.contains_key(reference))
            || receipt
                .0
                .capture_outage_interval_refs
                .iter()
                .any(|id| !outages.contains_key(id))
        {
            return Err(StoreError::StoreCorrupt);
        }
        if let Some(parent_id) = lane.parent_lane_id {
            let parent = lanes.get(&parent_id).ok_or(StoreError::StoreCorrupt)?;
            if parent.0.host_session_id != lane.host_session_id || parent_id == *lane_id {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for reference in &receipt.0.source_close_reconciliation_refs {
            let reconciliation = reconciliations
                .get(reference)
                .ok_or(StoreError::StoreCorrupt)?;
            if reconciliation.0.execution_lane_id != *lane_id {
                return Err(StoreError::StoreCorrupt);
            }
        }
        if receipt.0.source_coverage == SourceCoverage::Complete
            && !receipt
                .0
                .source_close_reconciliation_refs
                .iter()
                .any(|reference| {
                    reconciliations.get(reference).is_some_and(|(proof, _)| {
                        proof_matches_complete_refs(
                            proof,
                            &receipt.0.source_revision_refs,
                            &receipt.0.source_close_watermark_refs,
                            &receipt.0.eligible_event_manifest_refs,
                        )
                    })
                })
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    for reconciliation in reconciliations.values().map(|(value, _)| value) {
        reconciliation
            .validate()
            .map_err(|_| StoreError::StoreCorrupt)?;
        if !lanes.contains_key(&reconciliation.execution_lane_id)
            || reconciliation
                .unresolved_gap_refs
                .iter()
                .any(|reference| !gaps.contains_key(reference))
            || reconciliation
                .unresolved_outage_interval_refs
                .iter()
                .any(|id| !outages.contains_key(id))
        {
            return Err(StoreError::StoreCorrupt);
        }
        for source in &reconciliation.sources {
            let known = source_ranges
                .get(&source.source_revision_ref())
                .ok_or(StoreError::StoreCorrupt)?;
            validate_reconciliation_source(source, known)?;
            if let Some(independent) = &source.independent_reconciliation {
                let independent_ref = source_revision_ref(
                    &independent.source_instance_id,
                    &independent.source_revision,
                );
                let known_independent = source_ranges
                    .get(&independent_ref)
                    .ok_or(StoreError::StoreCorrupt)?;
                if !known_independent.covers(independent.first_sequence, independent.last_sequence)
                    || known_independent.close_watermark != Some(independent.last_sequence)
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
        }
    }
    Ok(())
}

fn validate_reconciliation_source(
    source: &crate::command::SourceCloseRange,
    known: &KnownSourceRange,
) -> Result<(), StoreError> {
    if known.first_sequence() != Some(source.first_sequence)
        || known
            .contiguous_through()
            .is_none_or(|frontier| frontier < source.observed_through_sequence)
        || known.close_watermark != Some(source.close_watermark)
        || known.eligible_event_manifest_refs
            != source
                .eligible_event_manifest_refs
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn proof_matches_complete_refs(
    proof: &SourceCloseReconciliation,
    source_revision_refs: &[String],
    source_close_watermark_refs: &[String],
    eligible_event_manifest_refs: &[String],
) -> bool {
    if proof.decision() != SourceCloseDecision::Passed {
        return false;
    }
    let proof_source_refs = proof
        .source_revision_refs()
        .into_iter()
        .collect::<BTreeSet<_>>();
    let receipt_source_refs = source_revision_refs
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let proof_close_refs = proof
        .close_watermark_refs()
        .into_iter()
        .collect::<BTreeSet<_>>();
    let receipt_close_refs = source_close_watermark_refs
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let proof_manifest_refs = proof
        .sources
        .iter()
        .flat_map(|source| source.eligible_event_manifest_refs.iter().cloned())
        .collect::<BTreeSet<_>>();
    let receipt_manifest_refs = eligible_event_manifest_refs
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    proof_source_refs == receipt_source_refs
        && proof_close_refs == receipt_close_refs
        && proof_manifest_refs == receipt_manifest_refs
}

pub fn reduce_journal(rows: &[JournalRow]) -> Result<ProjectionSnapshot, StoreError> {
    let batches = ordered_command_batches(rows)?;
    let mut state = ReducerState::default();
    let mut admission = JournalAdmissionState::default();
    let mut frontier = 0;
    for batch in batches {
        admission = admission.apply_row_batch_owned(&batch)?;
        for row in &batch {
            apply_event(&mut state, row, &batch)?;
            frontier = frontier.max(row.seq);
        }
        state.rebuild_revision_currents()?;
        state.validate_evidence_relations()?;
    }
    state.into_snapshot(frontier)
}

pub fn object_deletion_preview(
    snapshot: &ProjectionSnapshot,
    target: ObjectDeletionTarget,
) -> Result<crate::purge::ObjectDeletionPreview, StoreError> {
    if snapshot.frontier == 0 {
        return Err(StoreError::InvalidInput);
    }
    let state = ReducerState::from_current_rows(&snapshot.rows, snapshot.frontier)?;
    derive_object_deletion_preview_from_inputs(state.object_deletion_inputs(), target)
}

pub fn repository_scope_purge_preview(
    snapshot: &ProjectionSnapshot,
    repository_id: RepositoryId,
    expected_repository_revision: u32,
) -> Result<crate::purge::RepositoryScopePurgePreview, StoreError> {
    repository_scope_purge_plan(
        snapshot,
        repository_id,
        expected_repository_revision,
        crate::purge::RepositoryPurgePlan::CURRENT,
    )
}

/// Rebuild the identical physical plan used at confirmation, not today's preview.
pub fn accepted_repository_scope_purge_preview(
    snapshot: &ProjectionSnapshot,
    progress: &evertrace_domain::purge::ScopePurgeProgress,
    job: &DurableJob,
) -> Result<crate::purge::RepositoryScopePurgePreview, StoreError> {
    if job.kind != crate::purge::REPOSITORY_SCOPE_PURGE_JOB_KIND
        || snapshot.frontier != progress.confirmation_frontier
        || job.job_id != progress.purge_job_id
        || job.target_generation != progress.deletion_generation
        || job.target_watermark != progress.confirmation_frontier
    {
        return Err(StoreError::InvalidInput);
    }
    let plan = crate::purge::RepositoryPurgePlan::for_revision(&job.algorithm_revision)?;
    repository_scope_purge_plan(
        snapshot,
        progress.target.repository_id(),
        progress.target.repository_revision(),
        plan,
    )
}

fn repository_scope_purge_plan(
    snapshot: &ProjectionSnapshot,
    repository_id: RepositoryId,
    expected_repository_revision: u32,
    plan: crate::purge::RepositoryPurgePlan,
) -> Result<crate::purge::RepositoryScopePurgePreview, StoreError> {
    if snapshot.frontier == 0 {
        return Err(StoreError::InvalidInput);
    }
    let state = ReducerState::from_current_rows(&snapshot.rows, snapshot.frontier)?;
    derive_repository_scope_purge_plan(
        state.repository_scope_preview_inputs(),
        repository_id,
        expected_repository_revision,
        false,
        plan,
    )
}

fn apply_event(
    state: &mut ReducerState,
    row: &JournalRow,
    command: &[&JournalRow],
) -> Result<(), StoreError> {
    let payload = row.payload()?;
    payload.validate().map_err(|_| StoreError::StoreCorrupt)?;
    // The complete batch was checked by admission before event reduction.
    if row.algorithm_revision == crate::restore::LEDGER_REVISION {
        match payload {
            JournalPayload::ObjectDeletionLedgerRecorded(value) => {
                state.deletions.import_restore(*value, row.seq)?;
            }
            JournalPayload::ScopePurgeProgressRecorded(value) => {
                let repository_id = value.target.repository_id();
                if let Some((repository, _)) = state.repositories.get(&repository_id) {
                    let closure = derive_repository_scope_purge_preview(
                        state.repository_scope_preview_inputs(),
                        repository_id,
                        repository.repository_revision,
                        true,
                    )?
                    .closure;
                    state.repository_closures.insert(repository_id, closure);
                }
                state.scope_purges.import_restore(*value, row.seq)?;
            }
            _ => return Err(StoreError::StoreCorrupt),
        }
        return Ok(());
    }
    match payload {
        JournalPayload::MigrationApplied(value) => {
            state.migrations.insert(
                value.migration_id.clone(),
                (JournalPayload::MigrationApplied(value), row.seq),
            );
        }
        JournalPayload::DirtyTarget(value) => {
            state.dirty.insert(value.stable_key(), (value, row.seq));
        }
        JournalPayload::OutboxEnqueued(value) => {
            if let Some((existing, _)) = state.outbox.get(&value.outbox_id)
                && existing != &value
            {
                return Err(StoreError::StoreCorrupt);
            }
            state
                .outbox
                .insert(value.outbox_id.clone(), (value, row.seq));
        }
        JournalPayload::JobState(value) => {
            if let Some((current, _)) = state.jobs.get(&value.job_id) {
                validate_job_successor(current, &value, row.occurred_at_us)?;
            } else if value.state != JobStatus::Queued {
                return Err(StoreError::StoreCorrupt);
            }
            state.jobs.insert(value.job_id, (value, row.seq));
        }
        JournalPayload::JobLease(value) => {
            let (job, source_seq) = state
                .jobs
                .get_mut(&value.job_id)
                .ok_or(StoreError::StoreCorrupt)?;
            if job.target_generation != value.target_generation
                || job.state != JobStatus::Queued
                || job.terminal.is_some()
                || job.attempt.checked_add(1) != Some(value.attempt)
                || value.lease_until_us <= row.occurred_at_us
            {
                return Err(StoreError::StoreCorrupt);
            }
            job.state = JobStatus::Leased;
            job.attempt = value.attempt;
            job.lease_until_us = Some(value.lease_until_us);
            *source_seq = row.seq;
        }
        JournalPayload::WatermarkAdvanced(value) => {
            let key = value.kind.as_str().to_owned();
            if state
                .watermarks
                .get(&key)
                .is_some_and(|(current, _)| value.value < current.value)
            {
                return Err(StoreError::StoreCorrupt);
            }
            state.watermarks.insert(key, (value, row.seq));
        }
        JournalPayload::ConfigAudit(value) => {
            if value.is_applied() {
                state.config = Some((JournalPayload::ConfigAudit(value.clone()), row.seq));
            }
            if value.reload.is_some() {
                state.config_attempt = Some((JournalPayload::ConfigAudit(value), row.seq));
            }
        }
        JournalPayload::StaleGenerationAudit(value) => {
            state.stale_audits.insert(
                row.event_id.clone(),
                (JournalPayload::StaleGenerationAudit(value), row.seq),
            );
        }
        JournalPayload::SourceRevisionRecorded(value) => {
            let key = source_revision_key(&value.source_instance_id, &value.source_revision);
            if let Some((existing, _)) = state.source_revisions.get(&key) {
                if existing != &value {
                    return Err(StoreError::StoreCorrupt);
                }
            } else {
                state.source_revisions.insert(key, (value, row.seq));
            }
        }
        JournalPayload::SourceReceiptRecorded(value) => {
            let value = *value;
            if state
                .source_receipts
                .insert(value.source_receipt_id, (Arc::new(value), row.seq))
                .is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        JournalPayload::SourceObservationRecorded(value) => {
            let value = *value;
            let receipt = state
                .source_receipts
                .get(&value.source_receipt_ref)
                .ok_or(StoreError::StoreCorrupt)?;
            if receipt.0.source_observation_id != value.source_observation_id
                || receipt.0.source_instance_id != value.source_instance_id
                || receipt.0.source_revision != value.source_revision
                || receipt.0.source_record_identity != value.source_record_identity
            {
                return Err(StoreError::StoreCorrupt);
            }
            if state
                .source_observations
                .insert(value.source_observation_id, (Arc::new(value), row.seq))
                .is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        JournalPayload::SourceIngestWatermark(value) => {
            validate_source_ingest_watermark(state, &value, command)?;
            let key = value.stable_key();
            let replace = state
                .source_watermarks
                .get(&key)
                .is_none_or(|(current, _)| {
                    current != &value && value.source_sequence >= current.source_sequence
                });
            if replace {
                state.source_watermarks.insert(key, (value, row.seq));
            }
        }
        JournalPayload::EvidenceSurfaceRecorded(value) => {
            let value = *value;
            if !state
                .source_observations
                .contains_key(&value.source_observation_revision_ref)
                || state
                    .evidence_surfaces
                    .insert(
                        value.source_observation_revision_ref,
                        (Arc::new(value), row.seq),
                    )
                    .is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        JournalPayload::HostOccurrenceNormalized(value) => {
            let value = *value;
            replace_occurrence(&mut state.host_occurrences, value.clone(), row.seq)?;
            let key = (value.host_occurrence_id, value.normalization_revision);
            match state.host_occurrence_revisions.entry(key) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert((value, row.seq));
                }
                std::collections::btree_map::Entry::Occupied(entry) if entry.get().0 == value => {}
                std::collections::btree_map::Entry::Occupied(_) => {
                    return Err(StoreError::StoreCorrupt);
                }
            }
        }
        JournalPayload::OperationDerived(value) => {
            let value = *value;
            replace_operation(&mut state.operations, value.clone(), row.seq)?;
            let key = (value.operation_id, value.operation_revision);
            match state.operation_revisions.entry(key) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert((value, row.seq));
                }
                std::collections::btree_map::Entry::Occupied(entry) if entry.get().0 == value => {}
                std::collections::btree_map::Entry::Occupied(_) => {
                    return Err(StoreError::StoreCorrupt);
                }
            }
        }
        JournalPayload::ScopeEffectDerived(value) => {
            let value = *value;
            if let Some((existing, _)) = state.scope_effects.get(&value.scope_effect_id)
                && existing != &value
            {
                return Err(StoreError::StoreCorrupt);
            }
            state
                .scope_effects
                .insert(value.scope_effect_id, (value, row.seq));
        }
        JournalPayload::NormalizationWatermark(value) => {
            if !state
                .source_observations
                .contains_key(&value.source_observation_id)
                || state
                    .normalization_watermarks
                    .get(&value.source_observation_id)
                    .is_some_and(|(current, _)| current.resolver_version != value.resolver_version)
            {
                return Err(StoreError::StoreCorrupt);
            }
            state
                .normalization_watermarks
                .insert(value.source_observation_id, (value, row.seq));
        }
        JournalPayload::ExecutionLaneRecorded(value) => {
            let value = *value;
            replace_lane(&mut state.execution_lanes, value.clone(), row.seq)?;
            if state
                .execution_lane_revisions
                .insert(
                    (value.execution_lane_id, value.lane_revision),
                    (value, row.seq),
                )
                .is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        JournalPayload::CaptureReceiptRecorded(value) => {
            record_capture_receipt(
                &mut state.capture_receipts,
                &mut state.capture_receipt_revisions,
                *value,
                row.seq,
            )?;
        }
        JournalPayload::CaptureGapMarkerRecorded(value) => {
            replace_gap(&mut state.capture_gaps, *value, row.seq)?;
        }
        JournalPayload::CaptureOutageIntervalRecorded(value) => {
            replace_outage(&mut state.capture_outages, *value, row.seq)?;
        }
        JournalPayload::SourceCloseReconciliation(value) => {
            if state
                .source_close_reconciliations
                .contains_key(&value.reconciliation_ref)
            {
                return Err(StoreError::StoreCorrupt);
            }
            state
                .source_close_reconciliations
                .insert(value.reconciliation_ref.clone(), (value, row.seq));
        }
        JournalPayload::RepositoryInstanceRecorded(value) => {
            crate::repository::replace_repository(&mut state.repositories, *value, row.seq)?;
        }
        JournalPayload::CapabilityInventoryRecorded(value) => {
            state.inventory.record(*value, row.seq)?;
        }
        JournalPayload::WorktreeInstanceRecorded(value) => {
            crate::repository::replace_worktree(&mut state.worktrees, *value, row.seq)?;
        }
        JournalPayload::WorktreeSnapshotRecorded(value) => {
            crate::repository::replace_snapshot(&mut state.worktree_snapshots, *value, row.seq)?;
        }
        JournalPayload::WorktreeTransitionRecorded(value) => {
            crate::repository::replace_transition(
                &mut state.worktree_transitions,
                *value,
                row.seq,
            )?;
        }
        JournalPayload::IntegrationEventRecorded(value) => {
            crate::repository::replace_integration(&mut state.integration_events, *value, row.seq)?;
        }
        JournalPayload::TaskRecorded(value) => {
            replace_task(&mut state.tasks, *value, row.seq)?;
        }
        JournalPayload::WorkstreamRecorded(value) => {
            replace_workstream(&mut state.workstreams, *value, row.seq)?;
        }
        JournalPayload::WorkBindingRecorded(value) => {
            replace_work_binding(&mut state.work_bindings, *value, row.seq)?;
        }
        JournalPayload::AttemptRecorded(value) => record_attempt(
            &mut state.attempts,
            &mut state.attempt_revisions,
            *value,
            row.seq,
        )?,
        JournalPayload::CompetingAttemptGroupRecorded(value) => record_competing_group(
            &mut state.competing_groups,
            &mut state.competing_group_revisions,
            *value,
            row.seq,
        )?,
        JournalPayload::OperationBurstRecorded(value) => record_operation_burst(
            &mut state.operation_bursts,
            &mut state.operation_burst_revisions,
            *value,
            row.seq,
        )?,
        JournalPayload::WorkEpisodeRecorded(value) => record_episode(
            &mut state.episodes,
            &mut state.episode_revisions,
            *value,
            row.seq,
        )?,
        JournalPayload::WorkCheckpointRecorded(value) => {
            record_checkpoint(&mut state.checkpoints, *value, row.seq)?;
        }
        JournalPayload::SegmentationCorrectionRecorded(value) => {
            record_correction(&mut state.corrections, *value, row.seq)?;
        }
        JournalPayload::RecoveryCaptureRequestRecorded(value) => recovery::record_request(
            &mut state.recovery_requests,
            &mut state.recovery_request_revisions,
            *value,
            row.seq,
            StoreError::StoreCorrupt,
        )?,
        JournalPayload::RecoveryBundleRecorded(value) => recovery::record_bundle(
            &mut state.recovery_bundles,
            *value,
            row.seq,
            StoreError::StoreCorrupt,
        )?,
        JournalPayload::RecoveryApplicationRecorded(value) => recovery::record_application(
            &mut state.recovery_applications,
            &mut state.recovery_application_revisions,
            *value,
            row.seq,
            StoreError::StoreCorrupt,
        )?,
        JournalPayload::ExperimentRunRecorded(value) => record_run(
            &mut state.experiment_runs,
            Some(&mut state.experiment_run_revisions),
            *value,
            row.seq,
            StoreError::StoreCorrupt,
        )?,
        JournalPayload::ResultEvidenceRecorded(value) => record_result(
            &mut state.result_evidence,
            Some(&mut state.result_evidence_revisions),
            *value,
            row.seq,
            StoreError::StoreCorrupt,
        )?,
        JournalPayload::WorkArtifactRecorded(value) => record_artifact(
            &mut state.work_artifacts,
            Some(&mut state.artifact_revisions),
            *value,
            row.seq,
            StoreError::StoreCorrupt,
        )?,
        JournalPayload::AtomRecorded(value) => semantic::record_atom_event(
            &mut state.atoms,
            &mut state.atom_revisions,
            &state.deletions,
            *value,
            row.seq,
            StoreError::StoreCorrupt,
        )?,
        JournalPayload::RevisionProposalRecorded(value) => semantic::record_proposal(
            &mut state.proposals,
            &mut state.proposal_revisions,
            *value,
            row.seq,
            StoreError::StoreCorrupt,
        )?,
        payload @ (JournalPayload::ProcedureRevisionRecorded(_)
        | JournalPayload::ProcedureStateRecorded(_)
        | JournalPayload::ProcedureUsageRecorded(_)
        | JournalPayload::ProcedureNegativeEvidenceRecorded(_)
        | JournalPayload::ProcedureNegativeReviewRecorded(_)) => {
            state.procedure.apply(payload, row.seq)?;
        }
        payload @ (JournalPayload::ScenarioRecorded(_)
        | JournalPayload::CoreMembershipRecorded(_)
        | JournalPayload::GlobalSupportContractRecorded(_)
        | JournalPayload::GlobalSupportValidationRecorded(_)) => {
            state.scenario_core.apply(payload, row.seq)?;
        }
        payload @ (JournalPayload::SemanticDigestRecorded(_)
        | JournalPayload::SemanticDerivationRunRecorded(_)) => {
            state.synthesis.apply(payload, row.seq)?;
        }
        JournalPayload::ObjectDeletionLedgerRecorded(value) => {
            state
                .deletions
                .apply(*value, row.seq, StoreError::StoreCorrupt)?;
        }
        JournalPayload::ScopePurgeProgressRecorded(value) => {
            if value.stage == ScopePurgeStage::Pending {
                let mut plan = None;
                for event in command
                    .iter()
                    .filter(|event| event.event_type == "job_state_v1")
                {
                    if let JournalPayload::JobState(job) = event.payload()?
                        && job.job_id == value.purge_job_id
                    {
                        plan = Some(crate::purge::RepositoryPurgePlan::for_revision(
                            &job.algorithm_revision,
                        )?);
                        break;
                    }
                }
                let preview = derive_repository_scope_purge_plan(
                    state.repository_scope_preview_inputs(),
                    value.target.repository_id(),
                    value.target.repository_revision(),
                    false,
                    plan.ok_or(StoreError::StoreCorrupt)?,
                )?;
                state
                    .repository_closures
                    .insert(value.target.repository_id(), preview.closure);
            }
            state
                .scope_purges
                .apply(*value, row.seq, StoreError::StoreCorrupt)?;
        }
        JournalPayload::RecallLedgerRecorded(value) => {
            state.recall_ledger.apply(*value, row.seq)?;
        }
        JournalPayload::SessionImportEventRecorded(value) => {
            if let crate::SessionImportEventKind::MetadataObserved { metadata } = &value.event
                && metadata
                    .repository_read_restrictions
                    .as_ref()
                    .is_some_and(|ids| ids.iter().any(|id| !state.repositories.contains_key(id)))
            {
                return Err(StoreError::StoreCorrupt);
            }
            if let crate::SessionImportEventKind::MetadataObserved { metadata } = &value.event {
                validate_prospective_origin_context(
                    metadata,
                    &state.worktree_snapshots,
                    &state.worktrees,
                    &state.repositories,
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
                let current = state.session_imports.get(&value.source_key());
                if prospective_origin_is_new_for_revision(current, metadata) {
                    let source = session_import_source_instance(&value)
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    let mut prior_receipt = false;
                    for candidate in command.iter().filter(|candidate| candidate.seq < row.seq) {
                        match candidate.payload()? {
                            JournalPayload::SourceReceiptRecorded(receipt)
                                if receipt.source_instance_id == source
                                    && receipt.source_revision == metadata.source_revision =>
                            {
                                prior_receipt = true;
                                break;
                            }
                            _ => {}
                        }
                    }
                    if session_import_revision_has_watermark(
                        &state.source_watermarks,
                        &source,
                        &metadata.source_revision,
                    ) || prior_receipt
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
            }
            let next = crate::session_import::apply_session_event(
                state.session_imports.get(&value.source_key()),
                &value,
                row.seq,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            state.session_imports.insert(value.source_key(), next);
        }
    }
    Ok(())
}

fn validate_job_successor(
    current: &DurableJob,
    next: &DurableJob,
    occurred_at_us: i64,
) -> Result<(), StoreError> {
    if current.job_id != next.job_id
        || current.idempotency_key != next.idempotency_key
        || current.target_revision != next.target_revision
        || current.target_watermark != next.target_watermark
        || current.target_generation != next.target_generation
        || current.kind != next.kind
        || current.algorithm_revision != next.algorithm_revision
        || current.model_id != next.model_id
        || current.priority != next.priority
        || current.config_hash != next.config_hash
        || current.budget != next.budget
        || next.attempt < current.attempt
    {
        return Err(StoreError::StoreCorrupt);
    }
    let queued_cancellation = current.state == JobStatus::Queued
        && next.state == JobStatus::Failed
        && next.attempt == current.attempt
        && current.lease_until_us.is_none()
        && next.lease_until_us.is_none()
        && matches!(
            next.terminal.as_deref().map(|terminal| terminal.reason),
            Some(
                JobTerminalReason::Revoked
                    | JobTerminalReason::SourceReplaced
                    | JobTerminalReason::SourceUnavailable
                    | JobTerminalReason::Unsupported
                    | JobTerminalReason::StaleGeneration
            )
        );
    let valid = match (current.state, next.state) {
        (JobStatus::Queued, JobStatus::Queued) => {
            let mut expected = current.clone();
            expected.backoff_until_us = next.backoff_until_us;
            matches!(
                current.kind.as_str(),
                "semantic_synthesis_v1"
                    | "procedure_review_v1"
                    | crate::command::PHASE_REFINEMENT_JOB_KIND
            ) && next == &expected
                && current.lease_until_us.is_none()
                && current.terminal.is_none()
                && current
                    .backoff_until_us
                    .is_none_or(|deadline| deadline <= occurred_at_us)
                && next
                    .backoff_until_us
                    .is_some_and(|deadline| deadline > occurred_at_us)
        }
        (JobStatus::Leased, JobStatus::Succeeded | JobStatus::Failed) => {
            next.attempt == current.attempt
        }
        (JobStatus::Leased, JobStatus::Queued) => next.attempt >= current.attempt,
        (JobStatus::Failed, JobStatus::Queued) => {
            next.attempt > current.attempt
                && current
                    .backoff_until_us
                    .is_none_or(|deadline| deadline <= occurred_at_us)
        }
        _ => queued_cancellation,
    };
    if !valid {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn session_import_source_instance(
    event: &crate::SessionImportEvent,
) -> Result<SourceInstanceId, StoreError> {
    SourceInstanceId::parse(
        event
            .source_instance_id
            .clone()
            .unwrap_or_else(|| format!("codex-session:{}", event.session_id)),
    )
    .map_err(|_| StoreError::InvalidInput)
}

fn session_import_current_for_source<'a>(
    current: &'a BTreeMap<String, crate::session_import::SessionImportCurrent>,
    source: &str,
) -> Option<&'a crate::session_import::SessionImportCurrent> {
    let key = source.strip_prefix("codex-session:").unwrap_or(source);
    current
        .get(key)
        .filter(|value| value.source_instance() == source)
}

fn prospective_origin_is_new_for_revision(
    current: Option<&crate::session_import::SessionImportCurrent>,
    metadata: &crate::session_import::SessionMetadata,
) -> bool {
    metadata.prospective_origin.is_some()
        && current.is_none_or(|value| {
            value.metadata.source_revision != metadata.source_revision
                || value.metadata.prospective_origin.is_none()
        })
}

fn session_import_revision_has_facts(
    watermarks: &BTreeMap<String, SourceWatermarks>,
    ranges: &BTreeMap<String, KnownSourceRange>,
    source: &SourceInstanceId,
    revision: &SourceRevision,
) -> bool {
    let source_ref = source_revision_ref(source, revision);
    watermarks
        .get(source.as_str())
        .is_some_and(|state| state.revisions.contains_key(revision))
        || ranges
            .get(&source_ref)
            .is_some_and(|range| !range.sequences.is_empty())
}

fn session_import_revision_has_watermark(
    watermarks: &BTreeMap<String, (SourceIngestWatermark, u64)>,
    source: &SourceInstanceId,
    revision: &SourceRevision,
) -> bool {
    let key = SourceIngestWatermark {
        source_instance_id: source.clone(),
        source_revision: revision.clone(),
        source_sequence: 0,
        confirmed_prefix_digest: None,
        earlier_prefix: None,
    }
    .stable_key();
    watermarks.contains_key(&key)
}

fn validate_prospective_origin_context(
    metadata: &crate::session_import::SessionMetadata,
    snapshots: &BTreeMap<WorktreeSnapshotId, (WorktreeSnapshot, u64)>,
    worktrees: &BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
    repositories: &BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
) -> Result<(), StoreError> {
    let Some(origin) = &metadata.prospective_origin else {
        return Ok(());
    };
    let snapshot = snapshots
        .get(&origin.snapshot_ref)
        .map(|(value, _)| value)
        .ok_or(StoreError::InvalidInput)?;
    let worktree = worktrees
        .get(&snapshot.worktree_instance_id)
        .map(|(value, _)| value)
        .ok_or(StoreError::InvalidInput)?;
    let repository = repositories
        .get(&worktree.repository_instance_id)
        .map(|(value, _)| value)
        .ok_or(StoreError::InvalidInput)?;
    // These are durable references, not a new live path attestation. Normal
    // S11 moves/removal must not corrupt already admitted source metadata.
    if repository.repository_id != worktree.repository_instance_id
        || !metadata
            .repository_read_restrictions
            .as_ref()
            .is_some_and(|ids| ids.binary_search(&repository.repository_id).is_ok())
        || !metadata.repository_candidate(repository)
        || !worktree
            .path_history
            .iter()
            .any(|path| metadata.workspace_matches_path(&path.path))
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

fn validate_split_receipt_scope(
    watermark: &SourceIngestWatermark,
    receipt: Option<&SourceReceipt>,
    current: Option<&crate::SessionImportCurrent>,
    snapshots: &BTreeMap<WorktreeSnapshotId, (WorktreeSnapshot, u64)>,
    worktrees: &BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
) -> Result<(), StoreError> {
    let Some(receipt) = receipt.filter(|_| watermark.earlier_prefix.is_some()) else {
        return Ok(());
    };
    let current = current
        .filter(|value| value.metadata.source_revision == watermark.source_revision)
        .ok_or(StoreError::StoreCorrupt)?;
    let snapshot = current
        .metadata
        .prospective_origin
        .as_ref()
        .and_then(|origin| snapshots.get(&origin.snapshot_ref))
        .map(|(value, _)| value);
    let worktree = snapshot
        .and_then(|value| worktrees.get(&value.worktree_instance_id))
        .map(|(value, _)| value);
    let scope = current
        .import_scope(
            receipt
                .source_byte_range
                .as_ref()
                .ok_or(StoreError::StoreCorrupt)?,
            snapshot,
            worktree,
        )
        .map_err(|_| StoreError::StoreCorrupt)?;
    if (receipt.repository_instance_id, receipt.worktree_instance_id) != scope {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn validate_source_ingest_watermark(
    state: &ReducerState,
    watermark: &SourceIngestWatermark,
    command: &[&JournalRow],
) -> Result<(), StoreError> {
    let current = state
        .source_watermarks
        .get(&watermark.stable_key())
        .map(|(value, _)| value);
    let mut receipt = None;
    for row in command {
        let JournalPayload::SourceReceiptRecorded(value) = row.payload()? else {
            continue;
        };
        if value.source_instance_id == watermark.source_instance_id
            && value.source_revision == watermark.source_revision
            && receipt.replace(*value).is_some()
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    let metadata = session_import_current_for_source(
        &state.session_imports,
        watermark.source_instance_id.as_str(),
    );
    validate_split_receipt_scope(
        watermark,
        receipt.as_ref(),
        metadata,
        &state.worktree_snapshots,
        &state.worktrees,
    )?;
    validate_source_ingest_watermark_transition(current, watermark, receipt.as_ref(), metadata)
}

fn validate_source_ingest_watermark_admission(
    state: &JournalAdmissionState,
    watermark: &SourceIngestWatermark,
    command: &[&JournalRow],
) -> Result<(), StoreError> {
    let current = state
        .source_watermarks
        .get(watermark.source_instance_id.as_str())
        .and_then(|values| values.revisions.get(&watermark.source_revision));
    let mut receipt = None;
    for row in command {
        let JournalPayload::SourceReceiptRecorded(value) = row.payload()? else {
            continue;
        };
        if value.source_instance_id == watermark.source_instance_id
            && value.source_revision == watermark.source_revision
            && receipt.replace(*value).is_some()
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    let metadata = session_import_current_for_source(
        &state.session_imports,
        watermark.source_instance_id.as_str(),
    );
    validate_split_receipt_scope(
        watermark,
        receipt.as_ref(),
        metadata,
        &state.worktree_snapshots,
        &state.worktrees,
    )?;
    validate_source_ingest_watermark_transition(current, watermark, receipt.as_ref(), metadata)
}

fn validate_source_ingest_watermark_transition(
    current: Option<&SourceIngestWatermark>,
    watermark: &SourceIngestWatermark,
    receipt: Option<&SourceReceipt>,
    metadata: Option<&crate::session_import::SessionImportCurrent>,
) -> Result<(), StoreError> {
    let codex = validate_confirmed_session_prefix(watermark)?;
    if let Some(current) = current {
        validate_confirmed_session_prefix(current)?;
        if current.source_instance_id != watermark.source_instance_id
            || current.source_revision != watermark.source_revision
        {
            return Err(StoreError::StoreCorrupt);
        }
        if codex && (current.earlier_prefix.is_some() || watermark.earlier_prefix.is_some()) {
            if watermark.source_sequence < current.source_sequence {
                return Err(StoreError::StoreCorrupt);
            }
            if watermark == current && receipt.is_none() {
                return Ok(());
            }
        } else {
            match watermark.source_sequence.cmp(&current.source_sequence) {
                std::cmp::Ordering::Less if codex => return Err(StoreError::StoreCorrupt),
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => {
                    if watermark == current && receipt.is_none() {
                        return Ok(());
                    }
                    if codex {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                std::cmp::Ordering::Greater => {}
            }
        }
    }
    let receipt = receipt.ok_or(StoreError::StoreCorrupt)?;
    if receipt.source_instance_id != watermark.source_instance_id
        || receipt.source_revision != watermark.source_revision
    {
        return Err(StoreError::StoreCorrupt);
    }
    if !codex {
        if receipt.source_sequence != watermark.source_sequence {
            return Err(StoreError::StoreCorrupt);
        }
        return Ok(());
    }
    let range = receipt
        .source_byte_range
        .as_ref()
        .ok_or(StoreError::StoreCorrupt)?;
    if receipt.source_sequence != range.end || range.end <= range.start {
        return Err(StoreError::StoreCorrupt);
    }
    let source_is_current =
        metadata.is_some_and(|value| value.metadata.source_revision == watermark.source_revision);
    let origin = metadata
        .filter(|value| value.metadata.source_revision == watermark.source_revision)
        .and_then(|value| value.metadata.prospective_origin.as_ref());
    let (previous_digest, expected_digest) = match (
        &watermark.earlier_prefix,
        current.and_then(|value| value.earlier_prefix.as_ref()),
    ) {
        (None, None) => {
            if origin.is_some() || current.is_some_and(|value| value.earlier_prefix.is_some()) {
                return Err(StoreError::StoreCorrupt);
            }
            let previous = if let Some(current) = current {
                if range.start != current.source_sequence {
                    return Err(StoreError::StoreCorrupt);
                }
                Some(
                    current
                        .confirmed_prefix_digest
                        .clone()
                        .ok_or(StoreError::StoreCorrupt)?,
                )
            } else {
                if range.start != 0 {
                    return Err(StoreError::StoreCorrupt);
                }
                None
            };
            if range.end != watermark.source_sequence {
                return Err(StoreError::StoreCorrupt);
            }
            (previous, watermark.confirmed_prefix_digest.as_deref())
        }
        (Some(prefix), None) => {
            if current.is_some()
                || !source_is_current
                || !origin.is_some_and(|value| value.record_start == Some(prefix.fence_byte))
            {
                return Err(StoreError::StoreCorrupt);
            }
            if range.start == prefix.fence_byte && range.end > range.start {
                if prefix.through_byte != 0
                    || prefix.digest.is_some()
                    || watermark.source_sequence != range.end
                {
                    return Err(StoreError::StoreCorrupt);
                }
                (None, watermark.confirmed_prefix_digest.as_deref())
            } else if range.start == 0 && range.end <= prefix.fence_byte {
                if watermark.source_sequence != prefix.fence_byte
                    || prefix.through_byte != range.end
                    || prefix.digest.is_none()
                {
                    return Err(StoreError::StoreCorrupt);
                }
                if watermark.confirmed_prefix_digest.is_some() {
                    return Err(StoreError::StoreCorrupt);
                }
                (None, prefix.digest.as_deref())
            } else {
                return Err(StoreError::StoreCorrupt);
            }
        }
        (Some(next_prefix), Some(previous_prefix)) => {
            if !source_is_current
                || !origin
                    .is_some_and(|value| value.record_start == Some(previous_prefix.fence_byte))
                || next_prefix.fence_byte != previous_prefix.fence_byte
            {
                return Err(StoreError::StoreCorrupt);
            }
            let suffix_advanced = watermark.source_sequence > current.unwrap().source_sequence;
            let prefix_advanced = next_prefix.through_byte > previous_prefix.through_byte;
            if suffix_advanced == prefix_advanced {
                return Err(StoreError::StoreCorrupt);
            }
            if suffix_advanced {
                if range.start != current.unwrap().source_sequence
                    || range.start < previous_prefix.fence_byte
                    || range.end != watermark.source_sequence
                    || next_prefix.through_byte != previous_prefix.through_byte
                    || next_prefix.digest != previous_prefix.digest
                {
                    return Err(StoreError::StoreCorrupt);
                }
                (
                    current.unwrap().confirmed_prefix_digest.clone(),
                    watermark.confirmed_prefix_digest.as_deref(),
                )
            } else {
                if range.start != previous_prefix.through_byte
                    || range.end != next_prefix.through_byte
                    || range.end > previous_prefix.fence_byte
                    || watermark.source_sequence != current.unwrap().source_sequence
                    || watermark.confirmed_prefix_digest != current.unwrap().confirmed_prefix_digest
                {
                    return Err(StoreError::StoreCorrupt);
                }
                (
                    previous_prefix.digest.clone(),
                    next_prefix.digest.as_deref(),
                )
            }
        }
        (None, Some(_)) => return Err(StoreError::StoreCorrupt),
    };
    let digest = session_import_prefix_digest(watermark, range, previous_digest, &receipt.cas_ref)?;
    if expected_digest != Some(digest.as_str()) {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn session_import_prefix_digest(
    watermark: &SourceIngestWatermark,
    range: &evertrace_domain::evidence::EvidenceByteRange,
    previous: Option<String>,
    cas_ref: &str,
) -> Result<String, StoreError> {
    let digest = sha256(
        "session_import_confirmed_prefix",
        1,
        &CanonicalValue::Sequence(vec![
            CanonicalValue::String(watermark.source_instance_id.as_str().to_owned()),
            CanonicalValue::String(watermark.source_revision.as_str().to_owned()),
            CanonicalValue::Integer(i128::from(range.start)),
            CanonicalValue::Integer(i128::from(range.end)),
            previous.map_or(CanonicalValue::Null, CanonicalValue::String),
            CanonicalValue::String(cas_ref.to_owned()),
        ]),
    )
    .map_err(|_| StoreError::StoreCorrupt)?;
    Ok(hex(&digest))
}

fn validate_confirmed_session_prefix(
    watermark: &SourceIngestWatermark,
) -> Result<bool, StoreError> {
    let codex =
        crate::session_import::is_session_import_source(watermark.source_instance_id.as_str());
    let valid_digest = |digest: &str| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    };
    if watermark
        .confirmed_prefix_digest
        .as_deref()
        .is_some_and(|digest| !valid_digest(digest))
    {
        return Err(StoreError::StoreCorrupt);
    }
    match (codex, watermark.earlier_prefix.as_ref()) {
        (false, None) if watermark.confirmed_prefix_digest.is_none() => Ok(false),
        (false, _) => Err(StoreError::StoreCorrupt),
        (true, None) if watermark.confirmed_prefix_digest.is_some() => Ok(true),
        (true, Some(prefix)) => {
            if prefix.through_byte > prefix.fence_byte
                || prefix.fence_byte > watermark.source_sequence
                || prefix
                    .digest
                    .as_deref()
                    .is_some_and(|digest| !valid_digest(digest))
                || (prefix.through_byte == 0) != prefix.digest.is_none()
                || (prefix.fence_byte == watermark.source_sequence)
                    != watermark.confirmed_prefix_digest.is_none()
            {
                return Err(StoreError::StoreCorrupt);
            }
            Ok(true)
        }
        _ => Err(StoreError::StoreCorrupt),
    }
}

fn replace_occurrence(
    values: &mut BTreeMap<HostOccurrenceId, (HostOccurrence, u64)>,
    value: HostOccurrence,
    seq: u64,
) -> Result<(), StoreError> {
    if let Some((current, _)) = values.get(&value.host_occurrence_id)
        && current != &value
        && (value.normalization_revision != current.normalization_revision + 1
            || value.previous_normalization_revision != Some(current.normalization_revision))
    {
        return Err(StoreError::StoreCorrupt);
    }
    values.insert(value.host_occurrence_id, (value, seq));
    Ok(())
}

fn replace_task(
    values: &mut BTreeMap<TaskId, (Task, u64)>,
    value: Task,
    seq: u64,
) -> Result<(), StoreError> {
    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
    match values.get(&value.task_id) {
        None => {
            if value.predecessor_revision_id.is_some() {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Some((current, _)) if current == &value => {}
        Some((current, _)) => {
            if value.revision_id == current.revision_id
                || value.predecessor_revision_id != Some(current.revision_id)
                || value.created_at_us != current.created_at_us
                || value.source_watermark <= current.source_watermark
                || current.lifecycle.is_terminal()
                || value.continuation_of_task_id != current.continuation_of_task_id
                || value.split_from_task_id != current.split_from_task_id
                || value.merged_from_task_ids != current.merged_from_task_ids
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
    }
    values.insert(value.task_id, (value, seq));
    Ok(())
}

fn replace_workstream(
    values: &mut BTreeMap<WorkstreamId, (Workstream, u64)>,
    value: Workstream,
    seq: u64,
) -> Result<(), StoreError> {
    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
    match values.get(&value.workstream_id) {
        None => {
            if value.predecessor_revision_id.is_some() {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Some((current, _)) if current == &value => {}
        Some((current, _)) => {
            if value.revision_id == current.revision_id
                || value.predecessor_revision_id != Some(current.revision_id)
                || value.task_id != current.task_id
                || value.repository_instance_id != current.repository_instance_id
                || value.root_goal != current.root_goal
                || value.source_watermark <= current.source_watermark
                || current.status.is_terminal()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
    }
    values.insert(value.workstream_id, (value, seq));
    Ok(())
}

fn replace_work_binding(
    values: &mut BTreeMap<WorkBindingRevisionId, (WorkBindingRevision, u64)>,
    value: WorkBindingRevision,
    seq: u64,
) -> Result<(), StoreError> {
    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
    if let Some((existing, _)) = values.get(&value.work_binding_revision_id) {
        return if existing == &value {
            Ok(())
        } else {
            Err(StoreError::StoreCorrupt)
        };
    }
    values.insert(value.work_binding_revision_id, (value, seq));
    Ok(())
}

fn replace_attempt(
    values: &mut BTreeMap<AttemptId, (Attempt, u64)>,
    value: Attempt,
    seq: u64,
) -> Result<(), StoreError> {
    match values.get(&value.attempt_id) {
        None if value.validate().is_err()
            || value.revision_generation != 1
            || value.predecessor_revision_id.is_some() =>
        {
            return Err(StoreError::StoreCorrupt);
        }
        None => {}
        Some((current, _)) if current == &value => return Ok(()),
        Some((current, _)) => {
            current
                .validate_successor(&value)
                .map_err(|_| StoreError::StoreCorrupt)?;
        }
    }
    values.insert(value.attempt_id, (value, seq));
    Ok(())
}

fn record_attempt(
    current: &mut BTreeMap<AttemptId, (Attempt, u64)>,
    revisions: &mut BTreeMap<evertrace_domain::revision::RevisionId, (Attempt, u64)>,
    value: Attempt,
    seq: u64,
) -> Result<(), StoreError> {
    if let Some((existing, _)) = revisions.get(&value.revision_id) {
        return if existing == &value {
            Ok(())
        } else {
            Err(StoreError::StoreCorrupt)
        };
    }
    replace_attempt(current, value.clone(), seq)?;
    revisions.insert(value.revision_id, (value, seq));
    Ok(())
}

fn replace_competing_group(
    values: &mut BTreeMap<CompetingAttemptGroupId, (CompetingAttemptGroup, u64)>,
    value: CompetingAttemptGroup,
    seq: u64,
) -> Result<(), StoreError> {
    match values.get(&value.competing_group_id) {
        None if value.validate().is_err()
            || value.revision_generation != 1
            || value.predecessor_revision_id.is_some()
            || value.resolution_status != CompetingResolutionStatus::Open =>
        {
            return Err(StoreError::StoreCorrupt);
        }
        None => {}
        Some((current, _)) if current == &value => return Ok(()),
        Some((current, _)) => current
            .validate_successor(&value)
            .map_err(|_| StoreError::StoreCorrupt)?,
    }
    values.insert(value.competing_group_id, (value, seq));
    Ok(())
}

fn record_competing_group(
    current: &mut BTreeMap<CompetingAttemptGroupId, (CompetingAttemptGroup, u64)>,
    revisions: &mut BTreeMap<evertrace_domain::revision::RevisionId, (CompetingAttemptGroup, u64)>,
    value: CompetingAttemptGroup,
    seq: u64,
) -> Result<(), StoreError> {
    if let Some((existing, _)) = revisions.get(&value.revision_id) {
        return if existing == &value {
            Ok(())
        } else {
            Err(StoreError::StoreCorrupt)
        };
    }
    replace_competing_group(current, value.clone(), seq)?;
    revisions.insert(value.revision_id, (value, seq));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_work_binding_relations(
    bindings: &BTreeMap<WorkBindingRevisionId, (WorkBindingRevision, u64)>,
    operations: &BTreeMap<OperationId, (Operation, u64)>,
    scope_effects: &BTreeMap<ScopeEffectId, (ScopeEffect, u64)>,
    tasks: &BTreeMap<TaskId, (Task, u64)>,
    workstreams: &BTreeMap<WorkstreamId, (Workstream, u64)>,
    attempts: &BTreeMap<AttemptId, (Attempt, u64)>,
    groups: &BTreeMap<CompetingAttemptGroupId, (CompetingAttemptGroup, u64)>,
    episodes: &BTreeMap<WorkEpisodeId, (WorkEpisode, u64)>,
    runs: &BTreeMap<ExperimentRunId, (ExperimentRun, u64)>,
) -> Result<(), StoreError> {
    current_binding_lineage(bindings.values().map(|(binding, _)| binding))?;
    for (binding, _) in bindings.values() {
        binding.validate().map_err(|_| StoreError::StoreCorrupt)?;
        let (operation, _) = operations
            .get(&binding.operation_id)
            .ok_or(StoreError::StoreCorrupt)?;
        for scope_id in &binding.scope_effect_refs {
            let (effect, _) = scope_effects
                .get(scope_id)
                .ok_or(StoreError::StoreCorrupt)?;
            if effect.operation_id != binding.operation_id
                || !operation.scope_effect_ids.contains(scope_id)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }

        match (
            binding.primary_binding.task_id,
            binding.primary_binding.workstream_id,
        ) {
            (Some(task_id), Some(workstream_id)) => {
                let (task, _) = tasks.get(&task_id).ok_or(StoreError::StoreCorrupt)?;
                let (workstream, _) = workstreams
                    .get(&workstream_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                if workstream.task_id != task_id
                    || (binding.assignment_status == AssignmentStatus::Resolved
                        && task.identity_confidence == TaskIdentityConfidence::Provisional)
                {
                    return Err(StoreError::StoreCorrupt);
                }
                for scope_id in &binding.scope_effect_refs {
                    let (effect, _) = &scope_effects[scope_id];
                    if effect.repository_instance_id.is_some_and(|repository_id| {
                        workstream.repository_instance_id != Some(repository_id)
                    }) || effect.worktree_instance_id.is_some_and(|worktree_id| {
                        !workstream.worktree_instance_ids.contains(&worktree_id)
                    }) {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                if binding.primary_binding.attempt_id.is_some()
                    || binding.primary_binding.competing_group_id.is_some()
                {
                    if binding.assignment_status != AssignmentStatus::Resolved {
                        return Err(StoreError::StoreCorrupt);
                    }
                    if let Some(attempt_id) = binding.primary_binding.attempt_id {
                        let attempt = &attempts.get(&attempt_id).ok_or(StoreError::StoreCorrupt)?.0;
                        if attempt.task_id != task_id
                            || attempt.workstream_id != workstream_id
                            || !attempt
                                .work_binding_revision_refs
                                .contains(&binding.work_binding_revision_id)
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                    }
                    if let Some(group_id) = binding.primary_binding.competing_group_id {
                        let group = &groups.get(&group_id).ok_or(StoreError::StoreCorrupt)?.0;
                        if group.task_id != task_id
                            || !group.member_workstream_ids.contains(&workstream_id)
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                    }
                }
                if let Some(episode_id) = binding.primary_binding.episode_id {
                    let episode = &episodes.get(&episode_id).ok_or(StoreError::StoreCorrupt)?.0;
                    if binding.assignment_status != AssignmentStatus::Resolved
                        || episode.task_id != task_id
                        || episode.workstream_id != workstream_id
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                if let Some(run_id) = binding.primary_binding.experiment_run_id {
                    let run = &runs.get(&run_id).ok_or(StoreError::StoreCorrupt)?.0;
                    let run_attempt_id = run.attempt_id.ok_or(StoreError::StoreCorrupt)?;
                    let attempt = &attempts
                        .get(&run_attempt_id)
                        .ok_or(StoreError::StoreCorrupt)?
                        .0;
                    if binding.assignment_status != AssignmentStatus::Resolved
                        || binding.primary_binding.attempt_id != Some(run_attempt_id)
                        || run.workstream_id != workstream_id
                        || attempt.task_id != task_id
                        || attempt.workstream_id != workstream_id
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
            }
            (None, None) => {
                if binding.assignment_status == AssignmentStatus::Resolved {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            _ => return Err(StoreError::StoreCorrupt),
        }
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct CompetingSelectedCohort {
    typed_evidence_refs: Vec<String>,
}

fn derive_competing_selected_cohort<'a>(
    attempt: &Attempt,
    mut integration: impl FnMut(&IntegrationEventId) -> Option<&'a IntegrationEvent>,
    mut result: impl FnMut(&ResultEvidenceId) -> Option<&'a ResultEvidence>,
    mut run: impl FnMut(&RevisionId) -> Option<&'a ExperimentRun>,
) -> Option<CompetingSelectedCohort> {
    if attempt.adoption_status != AttemptAdoptionStatus::Integrated
        || attempt.verification != AttemptVerification::Passed
        || attempt.validate().is_err()
    {
        return None;
    }
    let integration_ids = attempt
        .integration_event_refs
        .iter()
        .copied()
        .filter(|id| {
            integration(id).is_some_and(|event| {
                event.validate().is_ok()
                    && event.assessment == LineageAssessment::Proven
                    && event.integrated_attempt_ids.contains(&attempt.attempt_id)
            })
        })
        .collect::<BTreeSet<_>>();
    if integration_ids.is_empty() {
        return None;
    }

    let mut result_ids = BTreeSet::new();
    for result_id in attempt
        .parent_verification_refs
        .iter()
        .filter_map(|reference| reference.parse::<ResultEvidenceId>().ok())
    {
        let Some(result) = result(&result_id) else {
            continue;
        };
        if result.validate().is_err()
            || result.result_evidence_id != result_id
            || result.result_scope != ResultScope::Complete
            || result.completeness != EvidenceCompleteness::Complete
            || result.parser_receipt.status != ParserStatus::Parsed
            || result
                .verifier_receipt
                .as_ref()
                .is_none_or(|receipt| receipt.status != VerifierStatus::Passed)
        {
            continue;
        }
        let Some(run) = run(&result.experiment_run_revision_id) else {
            continue;
        };
        if run.validate().is_err()
            || run.revision_id != result.experiment_run_revision_id
            || run.run_id != result.experiment_run_id
            || run.attempt_binding_status != AttemptBindingStatus::Resolved
            || run.attempt_id != Some(attempt.attempt_id)
            || run.observability != RunObservability::Full
            || run.execution_status != RunExecutionStatus::Completed
            || run.contract_validity != RunContractValidity::Valid
            || run.workstream_id != attempt.workstream_id
            || run.strategy_contract_fingerprint != attempt.strategy_contract_fingerprint
        {
            continue;
        }
        result_ids.insert(result.result_evidence_id);
    }
    if result_ids.is_empty() {
        return None;
    }

    let mut typed_evidence_refs = integration_ids
        .iter()
        .map(ToString::to_string)
        .chain(result_ids.iter().map(ToString::to_string))
        .collect::<Vec<_>>();
    typed_evidence_refs.sort();
    typed_evidence_refs.dedup();
    Some(CompetingSelectedCohort {
        typed_evidence_refs,
    })
}

fn competing_selected_resolution_refs(
    current: &CompetingAttemptGroup,
    cohort: &CompetingSelectedCohort,
) -> Vec<String> {
    let mut refs = current.resolution_evidence_refs.clone();
    refs.extend(cohort.typed_evidence_refs.iter().cloned());
    refs.sort();
    refs.dedup();
    refs
}

fn canonical_mark_new_attempt_child(
    source: &Attempt,
    candidate: &Attempt,
    source_watermark: u64,
) -> Result<Attempt, StoreError> {
    let child = Attempt {
        attempt_id: candidate.attempt_id,
        revision_id: candidate.revision_id,
        predecessor_revision_id: None,
        revision_generation: 1,
        task_id: source.task_id,
        workstream_id: source.workstream_id,
        episode_id: None,
        repository_instance_id: source.repository_instance_id,
        worktree_instance_ids: source.worktree_instance_ids.clone(),
        execution_lane_ids: Vec::new(),
        competing_group_ids: Vec::new(),
        experiment_run_ids: Vec::new(),
        execution_status: AttemptExecutionStatus::Proposed,
        adoption_status: AttemptAdoptionStatus::None,
        verification: AttemptVerification::Unverified,
        lifecycle_status: AttemptLifecycleStatus::Active,
        strategy_contract: source.strategy_contract.clone(),
        strategy_contract_fingerprint: source.strategy_contract_fingerprint,
        resumes_from_attempt_id: Some(source.attempt_id),
        composed_from_attempt_ids: Vec::new(),
        resume_event_refs: vec![source.revision_id.to_string()],
        resume_state_assessment: Some(ResumeStateAssessment::Unknown),
        resume_source_snapshot_id: None,
        resume_target_snapshot_id: None,
        worktree_transition_refs: Vec::new(),
        integration_event_refs: Vec::new(),
        recovery_bundle_refs: Vec::new(),
        recovery_application_refs: Vec::new(),
        work_binding_revision_refs: Vec::new(),
        local_outcome_refs: Vec::new(),
        parent_verification_refs: Vec::new(),
        outcome_refs: Vec::new(),
        outcome_state: AttemptOutcomeState::Unknown,
        interruption_refs: Vec::new(),
        interruption_reason: None,
        explicit_abandon_refs: Vec::new(),
        supersede_evidence_refs: Vec::new(),
        failure_signature: None,
        source_watermark,
    };
    child.validate().map_err(|_| StoreError::StoreCorrupt)?;
    Ok(child)
}

#[allow(clippy::too_many_arguments)]
fn validate_attempt_relations(
    attempts: &BTreeMap<AttemptId, (Attempt, u64)>,
    attempt_revisions: &BTreeMap<evertrace_domain::revision::RevisionId, (Attempt, u64)>,
    groups: &BTreeMap<CompetingAttemptGroupId, (CompetingAttemptGroup, u64)>,
    _tasks: &BTreeMap<TaskId, (Task, u64)>,
    workstreams: &BTreeMap<WorkstreamId, (Workstream, u64)>,
    execution_lanes: &BTreeMap<ExecutionLaneId, (ExecutionLane, u64)>,
    worktree_snapshots: &BTreeMap<WorktreeSnapshotId, (WorktreeSnapshot, u64)>,
    worktree_transitions: &BTreeMap<WorktreeTransitionId, (WorktreeTransition, u64)>,
    integration_events: &BTreeMap<IntegrationEventId, (IntegrationEvent, u64)>,
    work_bindings: &BTreeMap<WorkBindingRevisionId, (WorkBindingRevision, u64)>,
) -> Result<(), StoreError> {
    fn composition_cycle(
        id: AttemptId,
        attempts: &BTreeMap<AttemptId, (Attempt, u64)>,
        visiting: &mut BTreeSet<AttemptId>,
        visited: &mut BTreeSet<AttemptId>,
    ) -> bool {
        if visited.contains(&id) {
            return false;
        }
        if !visiting.insert(id) {
            return true;
        }
        let cyclic = attempts.get(&id).is_some_and(|value| {
            value
                .0
                .composed_from_attempt_ids
                .iter()
                .any(|source| composition_cycle(*source, attempts, visiting, visited))
        });
        visiting.remove(&id);
        visited.insert(id);
        cyclic
    }
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    if attempts
        .keys()
        .copied()
        .any(|id| composition_cycle(id, attempts, &mut visiting, &mut visited))
    {
        return Err(StoreError::StoreCorrupt);
    }
    for (event, _) in integration_events.values() {
        for attempt_id in &event.integrated_attempt_ids {
            let attempt = &attempts.get(attempt_id).ok_or(StoreError::StoreCorrupt)?.0;
            if !attempt
                .integration_event_refs
                .contains(&event.integration_event_id)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
    }
    for (attempt, _) in attempts.values() {
        let workstream = &workstreams
            .get(&attempt.workstream_id)
            .ok_or(StoreError::StoreCorrupt)?
            .0;
        if workstream.task_id != attempt.task_id
            || attempt.repository_instance_id != workstream.repository_instance_id
            || attempt
                .worktree_instance_ids
                .iter()
                .any(|id| !workstream.worktree_instance_ids.contains(id))
            || attempt.execution_lane_ids.iter().any(|id| {
                !execution_lanes.contains_key(id) || !workstream.execution_lane_ids.contains(id)
            })
        {
            return Err(StoreError::StoreCorrupt);
        }
        let lanes = attempt
            .execution_lane_ids
            .iter()
            .map(|id| &execution_lanes[id].0)
            .collect::<Vec<_>>();
        match attempt.execution_status {
            AttemptExecutionStatus::Proposed | AttemptExecutionStatus::Abandoned => {}
            AttemptExecutionStatus::Active => {
                if !lanes
                    .iter()
                    .any(|lane| matches!(lane.status, LaneStatus::Active | LaneStatus::Unresolved))
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            AttemptExecutionStatus::Interrupted => {
                if lanes.iter().any(|lane| {
                    !matches!(
                        lane.status,
                        LaneStatus::Interrupted | LaneStatus::InterruptedUnconfirmed
                    )
                }) {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            AttemptExecutionStatus::Completed => {
                let has_normal_terminal = lanes
                    .iter()
                    .any(|lane| matches!(lane.status, LaneStatus::Returned | LaneStatus::Stopped));
                if lanes
                    .iter()
                    .any(|lane| matches!(lane.status, LaneStatus::Active | LaneStatus::Unresolved))
                    || (!has_normal_terminal
                        && attempt.outcome_state != AttemptOutcomeState::Known
                        && !matches!(
                            attempt.verification,
                            AttemptVerification::Passed | AttemptVerification::Failed
                        ))
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
        }
        if let Some(predecessor_id) = attempt.predecessor_revision_id {
            let predecessor = &attempt_revisions
                .get(&predecessor_id)
                .ok_or(StoreError::StoreCorrupt)?
                .0;
            if predecessor.execution_status == AttemptExecutionStatus::Interrupted
                && attempt.execution_status == AttemptExecutionStatus::Active
            {
                let new_lanes = attempt
                    .execution_lane_ids
                    .iter()
                    .filter(|id| !predecessor.execution_lane_ids.contains(id))
                    .collect::<Vec<_>>();
                if new_lanes.is_empty()
                    || new_lanes
                        .iter()
                        .any(|id| execution_lanes[*id].0.status != LaneStatus::Active)
                {
                    return Err(StoreError::StoreCorrupt);
                }
                let target_id = attempt
                    .resume_target_snapshot_id
                    .ok_or(StoreError::StoreCorrupt)?;
                let target = &worktree_snapshots
                    .get(&target_id)
                    .ok_or(StoreError::StoreCorrupt)?
                    .0;
                if !attempt
                    .worktree_instance_ids
                    .contains(&target.worktree_instance_id)
                    || !workstream
                        .worktree_instance_ids
                        .contains(&target.worktree_instance_id)
                {
                    return Err(StoreError::StoreCorrupt);
                }
                match attempt.resume_state_assessment {
                    Some(ResumeStateAssessment::CompatibleSameInstance) => {
                        if let Some(source_id) = attempt.resume_source_snapshot_id {
                            let source = &worktree_snapshots
                                .get(&source_id)
                                .ok_or(StoreError::StoreCorrupt)?
                                .0;
                            if source.worktree_instance_id != target.worktree_instance_id {
                                return Err(StoreError::StoreCorrupt);
                            }
                        } else if !predecessor
                            .worktree_instance_ids
                            .contains(&target.worktree_instance_id)
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                    }
                    Some(ResumeStateAssessment::CompatibleLineageTransfer) => {
                        let source_id = attempt
                            .resume_source_snapshot_id
                            .ok_or(StoreError::StoreCorrupt)?;
                        let source = &worktree_snapshots
                            .get(&source_id)
                            .ok_or(StoreError::StoreCorrupt)?
                            .0;
                        let topology = attempt.worktree_transition_refs.iter().any(|id| {
                            worktree_transitions.get(id).is_some_and(|value| {
                                value.0.from_worktree_instance_id == source.worktree_instance_id
                                    && value.0.from_snapshot_id == Some(source_id)
                                    && value.0.to_worktree_instance_id
                                        == target.worktree_instance_id
                                    && value.0.to_snapshot_id == Some(target_id)
                            })
                        });
                        if !predecessor
                            .worktree_instance_ids
                            .contains(&source.worktree_instance_id)
                            || !topology
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                    }
                    _ => return Err(StoreError::StoreCorrupt),
                }
            }
        }
        for snapshot_id in [
            attempt.resume_source_snapshot_id,
            attempt.resume_target_snapshot_id,
        ]
        .into_iter()
        .flatten()
        {
            let snapshot = &worktree_snapshots
                .get(&snapshot_id)
                .ok_or(StoreError::StoreCorrupt)?
                .0;
            if !attempt
                .worktree_instance_ids
                .contains(&snapshot.worktree_instance_id)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        if attempt
            .worktree_transition_refs
            .iter()
            .any(|id| !worktree_transitions.contains_key(id))
            || attempt.integration_event_refs.iter().any(|id| {
                integration_events.get(id).is_none_or(|event| {
                    !event.0.integrated_attempt_ids.contains(&attempt.attempt_id)
                })
            })
        {
            return Err(StoreError::StoreCorrupt);
        }
        for binding_id in &attempt.work_binding_revision_refs {
            let binding = &work_bindings
                .get(binding_id)
                .ok_or(StoreError::StoreCorrupt)?
                .0;
            if binding.assignment_status != AssignmentStatus::Resolved
                || binding.primary_binding.task_id != Some(attempt.task_id)
                || binding.primary_binding.workstream_id != Some(attempt.workstream_id)
                || binding.primary_binding.attempt_id != Some(attempt.attempt_id)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for source in attempt
            .composed_from_attempt_ids
            .iter()
            .chain(attempt.resumes_from_attempt_id.iter())
        {
            let source_attempt = &attempts.get(source).ok_or(StoreError::StoreCorrupt)?.0;
            if source_attempt.task_id != attempt.task_id
                || (attempt.composed_from_attempt_ids.contains(source)
                    && source_attempt.strategy_contract_fingerprint
                        == attempt.strategy_contract_fingerprint)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for group_id in &attempt.competing_group_ids {
            let group = &groups.get(group_id).ok_or(StoreError::StoreCorrupt)?.0;
            if !group.member_attempt_ids.contains(&attempt.attempt_id) {
                return Err(StoreError::StoreCorrupt);
            }
        }
    }
    for (group, _) in groups.values() {
        if group.origin_workstream_id.is_some_and(|id| {
            workstreams
                .get(&id)
                .is_none_or(|value| value.0.task_id != group.task_id)
        }) {
            return Err(StoreError::StoreCorrupt);
        }
        for member_id in &group.member_attempt_ids {
            let attempt = &attempts.get(member_id).ok_or(StoreError::StoreCorrupt)?.0;
            if attempt.task_id != group.task_id
                || !group.member_workstream_ids.contains(&attempt.workstream_id)
                || !attempt
                    .competing_group_ids
                    .contains(&group.competing_group_id)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        if group.member_workstream_ids.iter().any(|id| {
            workstreams
                .get(id)
                .is_none_or(|value| value.0.task_id != group.task_id)
        }) {
            return Err(StoreError::StoreCorrupt);
        }
        for candidate in &group.candidate_snapshot_refs {
            let attempt = &attempts
                .get(&candidate.attempt_id)
                .ok_or(StoreError::StoreCorrupt)?
                .0;
            let snapshot = &worktree_snapshots
                .get(&candidate.snapshot_id)
                .ok_or(StoreError::StoreCorrupt)?
                .0;
            if !group.member_attempt_ids.contains(&candidate.attempt_id)
                || attempt.workstream_id != candidate.workstream_id
                || !attempt
                    .worktree_instance_ids
                    .contains(&snapshot.worktree_instance_id)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        if let Some(selected) = group.selected_attempt_id {
            let attempt = &attempts[&selected].0;
            if attempt.adoption_status != AttemptAdoptionStatus::Integrated
                || attempt.verification != AttemptVerification::Passed
                || !attempt
                    .parent_verification_refs
                    .iter()
                    .any(|evidence| group.resolution_evidence_refs.contains(evidence))
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        if group.resolution_status == CompetingResolutionStatus::PartiallyIntegrated
            && group.partially_integrated_attempt_ids.iter().any(|id| {
                attempts.get(id).is_none_or(|value| {
                    !matches!(
                        value.0.adoption_status,
                        AttemptAdoptionStatus::PartiallyIntegrated
                            | AttemptAdoptionStatus::Integrated
                    )
                })
            })
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    Ok(())
}

fn validate_work_identity_relations(
    tasks: &BTreeMap<TaskId, (Task, u64)>,
    workstreams: &BTreeMap<WorkstreamId, (Workstream, u64)>,
    repositories: &BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
    worktrees: &BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
) -> Result<(), StoreError> {
    for (task, _) in tasks.values() {
        for referenced in task
            .continuation_of_task_id
            .iter()
            .chain(task.split_from_task_id.iter())
            .chain(task.split_into_task_ids.iter())
            .chain(task.merged_from_task_ids.iter())
            .chain(task.merged_into_task_id.iter())
        {
            if !tasks.contains_key(referenced) {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for membership in &task.scope_memberships {
            if let Some(repository_id) = membership.repository_instance_id {
                if !repositories.contains_key(&repository_id) {
                    return Err(StoreError::StoreCorrupt);
                }
                for worktree_id in &membership.worktree_instance_ids {
                    let (worktree, _) =
                        worktrees.get(worktree_id).ok_or(StoreError::StoreCorrupt)?;
                    if worktree.repository_instance_id != repository_id {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
            }
        }
    }
    for (workstream, _) in workstreams.values() {
        let (task, _) = tasks
            .get(&workstream.task_id)
            .ok_or(StoreError::StoreCorrupt)?;
        if let Some(repository_id) = workstream.repository_instance_id {
            let membership = task
                .scope_memberships
                .iter()
                .find(|membership| membership.repository_instance_id == Some(repository_id))
                .ok_or(StoreError::StoreCorrupt)?;
            if workstream
                .worktree_instance_ids
                .iter()
                .any(|id| !membership.worktree_instance_ids.contains(id))
            {
                return Err(StoreError::StoreCorrupt);
            }
            for worktree_id in &workstream.worktree_instance_ids {
                let (worktree, _) = worktrees.get(worktree_id).ok_or(StoreError::StoreCorrupt)?;
                if worktree.repository_instance_id != repository_id {
                    return Err(StoreError::StoreCorrupt);
                }
            }
        }
        for dependency_id in workstream
            .dependency_workstream_ids
            .iter()
            .chain(workstream.parent_workstream_id.iter())
        {
            let (dependency, _) = workstreams
                .get(dependency_id)
                .ok_or(StoreError::StoreCorrupt)?;
            if dependency.task_id != workstream.task_id {
                return Err(StoreError::StoreCorrupt);
            }
        }
    }
    fn visit(
        id: WorkstreamId,
        workstreams: &BTreeMap<WorkstreamId, (Workstream, u64)>,
        visiting: &mut BTreeSet<WorkstreamId>,
        visited: &mut BTreeSet<WorkstreamId>,
    ) -> Result<(), StoreError> {
        if visited.contains(&id) {
            return Ok(());
        }
        if !visiting.insert(id) {
            return Err(StoreError::StoreCorrupt);
        }
        let (workstream, _) = workstreams.get(&id).ok_or(StoreError::StoreCorrupt)?;
        for dependency in &workstream.dependency_workstream_ids {
            visit(*dependency, workstreams, visiting, visited)?;
        }
        visiting.remove(&id);
        visited.insert(id);
        Ok(())
    }
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for id in workstreams.keys() {
        visit(*id, workstreams, &mut visiting, &mut visited)?;
    }
    Ok(())
}

fn replace_operation(
    values: &mut BTreeMap<OperationId, (Operation, u64)>,
    value: Operation,
    seq: u64,
) -> Result<(), StoreError> {
    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
    if let Some((current, _)) = values.get(&value.operation_id)
        && let Some(previous) = &current.source_local_pairing
        && (current.host_occurrence_id != value.host_occurrence_id
            || value.source_local_pairing.as_ref().is_none_or(|next| {
                next.namespace != previous.namespace || next.request_id != previous.request_id
            }))
    {
        return Err(StoreError::StoreCorrupt);
    }
    match values.get(&value.operation_id) {
        None if value.operation_revision != 1 || value.previous_operation_revision.is_some() => {
            return Err(StoreError::StoreCorrupt);
        }
        Some((current, _))
            if current != &value
                && (current.operation_revision.checked_add(1)
                    != Some(value.operation_revision)
                    || value.previous_operation_revision != Some(current.operation_revision)) =>
        {
            return Err(StoreError::StoreCorrupt);
        }
        _ => {}
    }
    values.insert(value.operation_id, (value, seq));
    Ok(())
}

fn replace_lane(
    values: &mut BTreeMap<ExecutionLaneId, (ExecutionLane, u64)>,
    value: ExecutionLane,
    seq: u64,
) -> Result<(), StoreError> {
    if let Some((current, _)) = values.get(&value.execution_lane_id)
        && (value.lane_revision != current.lane_revision + 1
            || value.predecessor_revision != Some(current.lane_revision))
    {
        return Err(StoreError::StoreCorrupt);
    }
    values.insert(value.execution_lane_id, (value, seq));
    Ok(())
}

fn replace_capture_receipt(
    values: &mut BTreeMap<ExecutionLaneId, (CaptureReceipt, u64)>,
    value: CaptureReceipt,
    seq: u64,
) -> Result<(), StoreError> {
    match values.get(&value.execution_lane_id) {
        None if value.predecessor_revision_id.is_some() => {
            return Err(StoreError::StoreCorrupt);
        }
        Some((current, _))
            if value.capture_receipt_revision_id == current.capture_receipt_revision_id
                || value.predecessor_revision_id != Some(current.capture_receipt_revision_id) =>
        {
            return Err(StoreError::StoreCorrupt);
        }
        _ => {}
    }
    values.insert(value.execution_lane_id, (value, seq));
    Ok(())
}

fn record_capture_receipt(
    current: &mut BTreeMap<ExecutionLaneId, (CaptureReceipt, u64)>,
    revisions: &mut BTreeMap<evertrace_domain::ids::CaptureReceiptId, (CaptureReceipt, u64)>,
    value: CaptureReceipt,
    seq: u64,
) -> Result<(), StoreError> {
    if let Some((existing, _)) = revisions.get(&value.capture_receipt_revision_id) {
        return if existing == &value {
            Ok(())
        } else {
            Err(StoreError::StoreCorrupt)
        };
    }
    replace_capture_receipt(current, value.clone(), seq)?;
    revisions.insert(value.capture_receipt_revision_id, (value, seq));
    Ok(())
}

fn replace_gap(
    values: &mut BTreeMap<String, (CaptureGapMarkerEvidence, u64)>,
    value: CaptureGapMarkerEvidence,
    seq: u64,
) -> Result<(), StoreError> {
    if let Some((current, _)) = values.get(&value.marker_id)
        && (value.reconciliation_revision != current.reconciliation_revision + 1
            || value.predecessor_revision != Some(current.reconciliation_revision))
    {
        return Err(StoreError::StoreCorrupt);
    }
    values.insert(value.marker_id.clone(), (value, seq));
    Ok(())
}

fn replace_outage(
    values: &mut BTreeMap<CaptureOutageIntervalId, (CaptureOutageInterval, u64)>,
    value: CaptureOutageInterval,
    seq: u64,
) -> Result<(), StoreError> {
    if let Some((current, _)) = values.get(&value.capture_outage_interval_id)
        && (value.reconciliation_revision != current.reconciliation_revision + 1
            || value.predecessor_revision != Some(current.reconciliation_revision))
    {
        return Err(StoreError::StoreCorrupt);
    }
    values.insert(value.capture_outage_interval_id, (value, seq));
    Ok(())
}

impl ReducerState {
    fn rebuild_revision_currents(&mut self) -> Result<(), StoreError> {
        self.host_occurrences.clear();
        let mut occurrences = self
            .host_occurrence_revisions
            .values()
            .cloned()
            .collect::<Vec<_>>();
        occurrences
            .sort_by_key(|(value, _)| (value.host_occurrence_id, value.normalization_revision));
        for (value, seq) in occurrences {
            replace_occurrence(&mut self.host_occurrences, value, seq)?;
        }
        self.operations.clear();
        let mut operations = self
            .operation_revisions
            .values()
            .cloned()
            .collect::<Vec<_>>();
        operations.sort_by_key(|(value, _)| (value.operation_id, value.operation_revision));
        for (value, seq) in operations {
            replace_operation(&mut self.operations, value, seq)?;
        }
        self.attempts.clear();
        let mut attempts = self.attempt_revisions.values().cloned().collect::<Vec<_>>();
        attempts.sort_by_key(|(value, _)| (value.attempt_id, value.revision_generation));
        for (value, seq) in attempts {
            replace_attempt(&mut self.attempts, value, seq)?;
        }
        self.competing_groups.clear();
        let mut groups = self
            .competing_group_revisions
            .values()
            .cloned()
            .collect::<Vec<_>>();
        groups.sort_by_key(|(value, _)| (value.competing_group_id, value.revision_generation));
        for (value, seq) in groups {
            replace_competing_group(&mut self.competing_groups, value, seq)?;
        }
        self.operation_bursts.clear();
        let mut bursts = self
            .operation_burst_revisions
            .values()
            .cloned()
            .collect::<Vec<_>>();
        bursts.sort_by_key(|(value, _)| (value.operation_burst_id, value.revision_generation));
        for (value, seq) in bursts {
            if let Some((current, _)) = self.operation_bursts.get(&value.operation_burst_id) {
                current
                    .validate_successor(&value)
                    .map_err(|_| StoreError::StoreCorrupt)?;
            } else {
                value.validate().map_err(|_| StoreError::StoreCorrupt)?;
            }
            self.operation_bursts
                .insert(value.operation_burst_id, (value, seq));
        }
        self.episodes.clear();
        let mut episodes = self.episode_revisions.values().cloned().collect::<Vec<_>>();
        episodes.sort_by_key(|(value, _)| (value.episode_id, value.revision_generation));
        for (value, seq) in episodes {
            match self.episodes.get(&value.episode_id) {
                None => {
                    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
                }
                Some((current, _)) => {
                    current
                        .validate_successor(&value)
                        .map_err(|_| StoreError::StoreCorrupt)?;
                }
            }
            self.episodes.insert(value.episode_id, (value, seq));
        }
        recovery::rebuild_requests(
            &mut self.recovery_requests,
            &self.recovery_request_revisions,
            StoreError::StoreCorrupt,
        )?;
        recovery::rebuild_applications(
            &mut self.recovery_applications,
            &self.recovery_application_revisions,
            StoreError::StoreCorrupt,
        )?;
        autoresearch::rebuild_runs(&mut self.experiment_runs, &self.experiment_run_revisions)?;
        autoresearch::rebuild_results(&mut self.result_evidence, &self.result_evidence_revisions)?;
        autoresearch::rebuild_artifacts(&mut self.work_artifacts, &self.artifact_revisions)?;
        semantic::rebuild_atoms(&mut self.atoms, &self.atom_revisions)?;
        semantic::rebuild_proposals(&mut self.proposals, &self.proposal_revisions)?;
        self.procedure.rebuild()?;
        self.scenario_core.rebuild()?;
        self.synthesis.rebuild(
            &self.episodes,
            &self.episode_revisions,
            &self.source_receipts,
            &self.source_observations,
        )?;
        Ok(())
    }

    fn from_current_rows(rows: &[ObjectRow], checkpoint_frontier: u64) -> Result<Self, StoreError> {
        let state = Self::decode_current_rows(rows, checkpoint_frontier, None)?;
        let canonical = state.clone().into_snapshot(checkpoint_frontier)?;
        if canonical.rows != rows {
            return Err(StoreError::Projection);
        }
        Ok(state)
    }

    fn decode_current_rows(
        rows: &[ObjectRow],
        checkpoint_frontier: u64,
        source_facts: Option<&SourceFactsRef<'_>>,
    ) -> Result<Self, StoreError> {
        let checkpoints = rows
            .iter()
            .filter(|row| row.row_kind == ObjectRowKind::Checkpoint)
            .collect::<Vec<_>>();
        if checkpoints.len() != 1
            || checkpoints[0].row_id != OBJECTS_CHECKPOINT_ID
            || checkpoints[0].source_event_seq != checkpoint_frontier
            || checkpoints[0].projection_generation != PROJECTION_GENERATION
        {
            return Err(StoreError::StoreCorrupt);
        }

        let mut state = Self::default();
        for row in rows
            .iter()
            .filter(|row| row.row_kind == ObjectRowKind::Data)
        {
            if row.source_event_seq > checkpoint_frontier
                || row.projection_generation != PROJECTION_GENERATION
            {
                return Err(StoreError::StoreCorrupt);
            }
            if recall_projection::contract(row)?.is_some() {
                continue;
            }
            if let Some(value) = crate::session_import::restore_current(row)? {
                if state
                    .session_imports
                    .insert(value.source_key(), value)
                    .is_some()
                {
                    return Err(StoreError::StoreCorrupt);
                }
                continue;
            }
            if l3_core_projection(row)?.is_some() {
                continue;
            }
            if synthesis::restore_wiki_projection(row)?.is_some() {
                continue;
            }
            if procedure_effect::restore(row)?.is_some() {
                continue;
            }
            if let Some(need) = recall_ledger::need(row)? {
                state.recall_ledger.restore(row, need)?;
                continue;
            }
            let payload_json = row
                .payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?;
            let payload: JournalPayload =
                serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
            payload.validate().map_err(|_| StoreError::StoreCorrupt)?;
            if !payload
                .matches_canonical_json(payload_json)
                .map_err(|_| StoreError::StoreCorrupt)?
            {
                return Err(StoreError::StoreCorrupt);
            }
            state.restore_row(row, payload)?;
        }
        if let Some(source_facts) = source_facts {
            if rows.iter().any(|row| {
                matches!(
                    row.object_kind.as_deref(),
                    Some("source_receipt" | "source_observation" | "evidence_surface")
                )
            }) {
                return Err(StoreError::StoreCorrupt);
            }
            state.restore_source_prefix(source_facts, checkpoint_frontier)?;
        }
        state.deletions.validate_restored()?;
        if state.session_imports.values().any(|current| {
            current
                .metadata
                .repository_read_restrictions
                .as_ref()
                .is_some_and(|ids| ids.iter().any(|id| !state.repositories.contains_key(id)))
        }) {
            return Err(StoreError::StoreCorrupt);
        }
        state.scope_purges.validate_restored()?;
        state.rebuild_revision_currents()?;
        Ok(state)
    }

    /// The output rows this closed capture command can have changed, taken
    /// from the final reduced state with the complete projection's own row
    /// constructors. The command payload is never a substitute for the final
    /// winner (for example a smaller source watermark that does not replace
    /// the persisted one).
    fn capture_delta_rows(
        &self,
        payloads: &[JournalPayload],
    ) -> Result<Vec<ObjectRow>, StoreError> {
        let mut rows = Vec::new();
        for payload in payloads {
            let row = match payload {
                JournalPayload::SourceReceiptRecorded(value) => {
                    let (value, seq) = self
                        .source_receipts
                        .get(&value.source_receipt_id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    source_receipt_row(value.as_ref(), *seq)?
                }
                JournalPayload::SourceObservationRecorded(value) => {
                    let (value, seq) = self
                        .source_observations
                        .get(&value.source_observation_id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    source_observation_row(value.as_ref(), *seq)?
                }
                JournalPayload::EvidenceSurfaceRecorded(value) => {
                    let (value, seq) = self
                        .evidence_surfaces
                        .get(&value.source_observation_revision_ref)
                        .ok_or(StoreError::StoreCorrupt)?;
                    surface_row(value.source_observation_revision_ref, value.as_ref(), *seq)?
                }
                JournalPayload::SourceIngestWatermark(value) => {
                    let key = value.stable_key();
                    let (value, seq) = self
                        .source_watermarks
                        .get(&key)
                        .ok_or(StoreError::StoreCorrupt)?;
                    runtime_row(
                        format!("runtime:watermark:source:{key}"),
                        ObjectRowClass::Runtime,
                        &JournalPayload::SourceIngestWatermark(value.clone()),
                        *seq,
                    )?
                }
                JournalPayload::DirtyTarget(value) => {
                    let key = value.stable_key();
                    let (value, seq) = self.dirty.get(&key).ok_or(StoreError::StoreCorrupt)?;
                    runtime_row(
                        format!("runtime:dirty:{key}"),
                        ObjectRowClass::Runtime,
                        &JournalPayload::DirtyTarget(value.clone()),
                        *seq,
                    )?
                }
                _ => return Err(StoreError::StoreCorrupt),
            };
            rows.push(row);
        }
        rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
        rows.dedup_by(|left, right| left.row_id == right.row_id);
        Ok(rows)
    }

    fn restore_source_prefix(
        &mut self,
        facts: &SourceFactsRef<'_>,
        checkpoint_frontier: u64,
    ) -> Result<(), StoreError> {
        for (value, seq) in facts
            .source_receipts
            .values()
            .filter(|(_, seq)| *seq <= checkpoint_frontier)
        {
            JournalPayloadRef::Receipt(value.as_ref())
                .validate()
                .map_err(|_| StoreError::StoreCorrupt)?;
            let fields = source_receipt_parts(value.as_ref()).0;
            let row = evidence_object_row_fields(fields, *seq);
            if self.restore_source_receipt(&row, Arc::clone(value))? {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for (value, seq) in facts
            .source_observations
            .values()
            .filter(|(_, seq)| *seq <= checkpoint_frontier)
        {
            JournalPayloadRef::Observation(value.as_ref())
                .validate()
                .map_err(|_| StoreError::StoreCorrupt)?;
            let fields = source_observation_parts(value.as_ref()).0;
            let row = evidence_object_row_fields(fields, *seq);
            if self.restore_source_observation(&row, Arc::clone(value))? {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for (value, seq) in facts
            .evidence_surfaces
            .values()
            .filter(|(_, seq)| *seq <= checkpoint_frontier)
        {
            JournalPayloadRef::Surface(value.as_ref())
                .validate()
                .map_err(|_| StoreError::StoreCorrupt)?;
            let (row, _) =
                surface_row_parts(value.source_observation_revision_ref, value.as_ref(), *seq);
            if self.restore_evidence_surface(&row, Arc::clone(value))? {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Ok(())
    }

    fn restore_source_receipt(
        &mut self,
        row: &ObjectRow,
        value: Arc<SourceReceipt>,
    ) -> Result<bool, StoreError> {
        let id = value.source_receipt_id;
        let fields = evidence_fields(
            format!("object:evidence:source_receipt:{id}"),
            "source_receipt",
            id.to_string(),
            id.to_string(),
            value.repository_instance_id.map(|id| id.to_string()),
            value.worktree_instance_id.map(|id| id.to_string()),
            value.task_id.map(|id| id.to_string()),
        );
        require_evidence_object_row(row, &fields)?;
        Ok(self
            .source_receipts
            .insert(id, (value, row.source_event_seq))
            .is_some())
    }

    fn restore_source_observation(
        &mut self,
        row: &ObjectRow,
        value: Arc<SourceObservation>,
    ) -> Result<bool, StoreError> {
        let id = value.source_observation_id;
        let fields = evidence_fields(
            format!("object:evidence:source_observation:{id}"),
            "source_observation",
            id.to_string(),
            id.to_string(),
            None,
            None,
            None,
        );
        require_evidence_object_row(row, &fields)?;
        Ok(self
            .source_observations
            .insert(id, (value, row.source_event_seq))
            .is_some())
    }

    fn restore_evidence_surface(
        &mut self,
        row: &ObjectRow,
        value: Arc<EvidenceSurface>,
    ) -> Result<bool, StoreError> {
        let id = value.source_observation_revision_ref;
        require_surface_row(row, value.as_ref())?;
        Ok(self
            .evidence_surfaces
            .insert(id, (value, row.source_event_seq))
            .is_some())
    }

    fn restore_row(&mut self, row: &ObjectRow, payload: JournalPayload) -> Result<(), StoreError> {
        let duplicate = match payload {
            JournalPayload::MigrationApplied(value) => {
                require_row(
                    row,
                    ObjectRowClass::Projection,
                    &format!("projection:migration:{}", value.migration_id),
                )?;
                self.migrations
                    .insert(
                        value.migration_id.clone(),
                        (
                            JournalPayload::MigrationApplied(value),
                            row.source_event_seq,
                        ),
                    )
                    .is_some()
            }
            JournalPayload::SegmentationCorrectionRecorded(value) => {
                let value = *value;
                let id = value.correction_revision_id.to_string();
                require_work_identity_row(
                    row,
                    "segmentation_correction",
                    &id,
                    &id,
                    None,
                    None,
                    None,
                    None,
                    value.kind.as_str(),
                )?;
                self.corrections
                    .insert(value.correction_revision_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::AttemptRecorded(value) => {
                let value = *value;
                let mut normalized = row.clone();
                normalized.row_id = format!("object:work:attempt:{}", value.attempt_id);
                require_work_identity_row(
                    &normalized,
                    "attempt",
                    &value.attempt_id.to_string(),
                    &value.revision_id.to_string(),
                    Some(&value.task_id.to_string()),
                    Some(&value.workstream_id.to_string()),
                    value
                        .repository_instance_id
                        .map(|id| id.to_string())
                        .as_deref(),
                    value
                        .worktree_instance_ids
                        .first()
                        .map(ToString::to_string)
                        .as_deref(),
                    value.lifecycle_status.as_str(),
                )?;
                self.attempt_revisions
                    .insert(value.revision_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::CompetingAttemptGroupRecorded(value) => {
                let value = *value;
                let mut normalized = row.clone();
                normalized.row_id = format!(
                    "object:work:competing_attempt_group:{}",
                    value.competing_group_id
                );
                require_work_identity_row(
                    &normalized,
                    "competing_attempt_group",
                    &value.competing_group_id.to_string(),
                    &value.revision_id.to_string(),
                    Some(&value.task_id.to_string()),
                    value
                        .origin_workstream_id
                        .map(|id| id.to_string())
                        .as_deref(),
                    None,
                    None,
                    value.resolution_status.as_str(),
                )?;
                self.competing_group_revisions
                    .insert(value.revision_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::OperationBurstRecorded(value) => {
                let value = *value;
                let mut normalized = row.clone();
                normalized.row_id =
                    format!("object:work:operation_burst:{}", value.operation_burst_id);
                require_work_identity_row(
                    &normalized,
                    "operation_burst",
                    &value.operation_burst_id.to_string(),
                    &value.revision_id.to_string(),
                    None,
                    None,
                    None,
                    None,
                    value.lifecycle.as_str(),
                )?;
                self.operation_burst_revisions
                    .insert(value.revision_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::WorkEpisodeRecorded(value) => {
                let value = *value;
                let mut normalized = row.clone();
                normalized.row_id = format!("object:work:work_episode:{}", value.episode_id);
                require_work_identity_row(
                    &normalized,
                    "work_episode",
                    &value.episode_id.to_string(),
                    &value.revision_id.to_string(),
                    Some(&value.task_id.to_string()),
                    Some(&value.workstream_id.to_string()),
                    value
                        .repository_instance_id
                        .map(|id| id.to_string())
                        .as_deref(),
                    value
                        .worktree_instance_id
                        .map(|id| id.to_string())
                        .as_deref(),
                    value.lifecycle_status.as_str(),
                )?;
                self.episode_revisions
                    .insert(value.revision_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::WorkCheckpointRecorded(value) => {
                let value = *value;
                let key = value.stable_key();
                require_work_identity_row(
                    row,
                    "work_checkpoint",
                    &key,
                    &value.episode_revision_id.to_string(),
                    None,
                    None,
                    None,
                    None,
                    "derived",
                )?;
                self.checkpoints
                    .insert(key, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::TaskRecorded(value) => {
                let value = *value;
                require_work_identity_row(
                    row,
                    "task",
                    &value.task_id.to_string(),
                    &value.revision_id.to_string(),
                    Some(&value.task_id.to_string()),
                    None,
                    None,
                    None,
                    value.lifecycle.as_str(),
                )?;
                self.tasks
                    .insert(value.task_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::WorkstreamRecorded(value) => {
                let value = *value;
                require_work_identity_row(
                    row,
                    "workstream",
                    &value.workstream_id.to_string(),
                    &value.revision_id.to_string(),
                    Some(&value.task_id.to_string()),
                    Some(&value.workstream_id.to_string()),
                    value
                        .repository_instance_id
                        .as_ref()
                        .map(ToString::to_string)
                        .as_deref(),
                    value
                        .active_worktree_instance_id
                        .as_ref()
                        .map(ToString::to_string)
                        .as_deref(),
                    value.status.as_str(),
                )?;
                self.workstreams
                    .insert(value.workstream_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::WorkBindingRecorded(value) => {
                let value = *value;
                require_work_identity_row(
                    row,
                    "work_binding",
                    &value.work_binding_revision_id.to_string(),
                    &value.work_binding_revision_id.to_string(),
                    value
                        .primary_binding
                        .task_id
                        .map(|id| id.to_string())
                        .as_deref(),
                    value
                        .primary_binding
                        .workstream_id
                        .map(|id| id.to_string())
                        .as_deref(),
                    None,
                    None,
                    value.assignment_status.as_str(),
                )?;
                self.work_bindings
                    .insert(
                        value.work_binding_revision_id,
                        (value, row.source_event_seq),
                    )
                    .is_some()
            }
            JournalPayload::DirtyTarget(value) => {
                let key = value.stable_key();
                require_row(
                    row,
                    ObjectRowClass::Runtime,
                    &format!("runtime:dirty:{key}"),
                )?;
                self.dirty
                    .insert(key, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::OutboxEnqueued(value) => {
                require_row(
                    row,
                    ObjectRowClass::Runtime,
                    &format!("runtime:outbox:{}", value.outbox_id),
                )?;
                self.outbox
                    .insert(value.outbox_id.clone(), (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::JobState(value) => {
                require_row(
                    row,
                    ObjectRowClass::Runtime,
                    &format!("runtime:job:{}", value.job_id),
                )?;
                self.jobs
                    .insert(value.job_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::JobLease(_) => return Err(StoreError::StoreCorrupt),
            JournalPayload::WatermarkAdvanced(value) => {
                let key = value.kind.as_str().to_owned();
                require_row(
                    row,
                    ObjectRowClass::Runtime,
                    &format!("runtime:watermark:{key}"),
                )?;
                self.watermarks
                    .insert(key, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::ConfigAudit(value) => {
                if row.row_id == "runtime:config:attempt" && value.reload.is_some() {
                    require_row(row, ObjectRowClass::Runtime, "runtime:config:attempt")?;
                    self.config_attempt
                        .replace((JournalPayload::ConfigAudit(value), row.source_event_seq))
                        .is_some()
                } else {
                    require_row(row, ObjectRowClass::Runtime, "runtime:config:current")?;
                    if !value.is_applied() {
                        return Err(StoreError::StoreCorrupt);
                    }
                    self.config
                        .replace((JournalPayload::ConfigAudit(value), row.source_event_seq))
                        .is_some()
                }
            }
            JournalPayload::StaleGenerationAudit(value) => {
                let event_id = row
                    .row_id
                    .strip_prefix("projection:audit:stale:")
                    .filter(|value| valid_event_id(value))
                    .ok_or(StoreError::StoreCorrupt)?;
                require_row(
                    row,
                    ObjectRowClass::Projection,
                    &format!("projection:audit:stale:{event_id}"),
                )?;
                self.stale_audits
                    .insert(
                        event_id.to_owned(),
                        (
                            JournalPayload::StaleGenerationAudit(value),
                            row.source_event_seq,
                        ),
                    )
                    .is_some()
            }
            JournalPayload::SourceRevisionRecorded(value) => {
                let key = source_revision_key(&value.source_instance_id, &value.source_revision);
                let fields = evidence_fields(
                    format!("object:evidence:source_revision:{key}"),
                    "source_revision",
                    key.clone(),
                    value.source_revision.as_str().to_owned(),
                    None,
                    None,
                    None,
                );
                require_evidence_object_row(row, &fields)?;
                self.source_revisions
                    .insert(key, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::SourceReceiptRecorded(value) => {
                self.restore_source_receipt(row, Arc::new(*value))?
            }
            JournalPayload::SourceObservationRecorded(value) => {
                self.restore_source_observation(row, Arc::new(*value))?
            }
            JournalPayload::SourceIngestWatermark(value) => {
                let key = value.stable_key();
                require_row(
                    row,
                    ObjectRowClass::Runtime,
                    &format!("runtime:watermark:source:{key}"),
                )?;
                self.source_watermarks
                    .insert(key, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::EvidenceSurfaceRecorded(value) => {
                self.restore_evidence_surface(row, Arc::new(*value))?
            }
            JournalPayload::HostOccurrenceNormalized(value) => {
                let value = *value;
                if row.row_id
                    != format!(
                        "object:evidence:host_occurrence:{}@{}",
                        value.host_occurrence_id, value.normalization_revision
                    )
                {
                    return Err(StoreError::StoreCorrupt);
                }
                let mut canonical = row.clone();
                canonical.row_id = format!(
                    "object:evidence:host_occurrence:{}",
                    value.host_occurrence_id
                );
                require_physical_row(
                    &canonical,
                    ObjectFamily::Evidence,
                    "host_occurrence",
                    &value.host_occurrence_id.to_string(),
                    &format!(
                        "{}@{}",
                        value.host_occurrence_id, value.normalization_revision
                    ),
                )?;
                self.host_occurrence_revisions
                    .insert(
                        (value.host_occurrence_id, value.normalization_revision),
                        (value, row.source_event_seq),
                    )
                    .is_some()
            }
            JournalPayload::OperationDerived(value) => {
                let value = *value;
                if row.row_id
                    != format!(
                        "object:work:operation:{}@{}",
                        value.operation_id, value.operation_revision
                    )
                {
                    return Err(StoreError::StoreCorrupt);
                }
                let mut canonical = row.clone();
                canonical.row_id = format!("object:work:operation:{}", value.operation_id);
                require_physical_row(
                    &canonical,
                    ObjectFamily::Work,
                    "operation",
                    &value.operation_id.to_string(),
                    &format!("{}@{}", value.operation_id, value.operation_revision),
                )?;
                self.operation_revisions
                    .insert(
                        (value.operation_id, value.operation_revision),
                        (value, row.source_event_seq),
                    )
                    .is_some()
            }
            JournalPayload::ScopeEffectDerived(value) => {
                let value = *value;
                require_physical_row(
                    row,
                    ObjectFamily::Work,
                    "scope_effect",
                    &value.scope_effect_id.to_string(),
                    &value.scope_effect_id.to_string(),
                )?;
                self.scope_effects
                    .insert(value.scope_effect_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::NormalizationWatermark(value) => {
                require_row(
                    row,
                    ObjectRowClass::Runtime,
                    &format!(
                        "runtime:watermark:normalization:{}",
                        value.source_observation_id
                    ),
                )?;
                self.normalization_watermarks
                    .insert(value.source_observation_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::ExecutionLaneRecorded(value) => {
                let value = *value;
                require_physical_row(
                    row,
                    ObjectFamily::Work,
                    "execution_lane",
                    &value.execution_lane_id.to_string(),
                    &format!("{}@{}", value.execution_lane_id, value.lane_revision),
                )?;
                let duplicate_revision = self
                    .execution_lane_revisions
                    .insert(
                        (value.execution_lane_id, value.lane_revision),
                        (value.clone(), row.source_event_seq),
                    )
                    .is_some();
                self.execution_lanes
                    .insert(value.execution_lane_id, (value, row.source_event_seq))
                    .is_some()
                    || duplicate_revision
            }
            JournalPayload::CaptureReceiptRecorded(value) => {
                let value = *value;
                let revision_id = value.capture_receipt_revision_id;
                let duplicate_revision = self
                    .capture_receipt_revisions
                    .insert(revision_id, (value.clone(), row.source_event_seq))
                    .is_some();
                match row.object_kind.as_deref() {
                    Some("capture_receipt") => {
                        require_physical_row(
                            row,
                            ObjectFamily::Evidence,
                            "capture_receipt",
                            &value.execution_lane_id.to_string(),
                            &revision_id.to_string(),
                        )?;
                        duplicate_revision
                            || self
                                .capture_receipts
                                .insert(value.execution_lane_id, (value, row.source_event_seq))
                                .is_some()
                    }
                    Some("capture_receipt_revision") => {
                        require_physical_row(
                            row,
                            ObjectFamily::Evidence,
                            "capture_receipt_revision",
                            &revision_id.to_string(),
                            &revision_id.to_string(),
                        )?;
                        duplicate_revision
                    }
                    _ => return Err(StoreError::StoreCorrupt),
                }
            }
            JournalPayload::CaptureGapMarkerRecorded(value) => {
                let value = *value;
                require_physical_row(
                    row,
                    ObjectFamily::Evidence,
                    "capture_gap_marker",
                    &value.marker_id,
                    &format!("{}@{}", value.marker_id, value.reconciliation_revision),
                )?;
                self.capture_gaps
                    .insert(value.marker_id.clone(), (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::CaptureOutageIntervalRecorded(value) => {
                let value = *value;
                require_physical_row(
                    row,
                    ObjectFamily::Evidence,
                    "capture_outage_interval",
                    &value.capture_outage_interval_id.to_string(),
                    &format!(
                        "{}@{}",
                        value.capture_outage_interval_id, value.reconciliation_revision
                    ),
                )?;
                self.capture_outages
                    .insert(
                        value.capture_outage_interval_id,
                        (value, row.source_event_seq),
                    )
                    .is_some()
            }
            JournalPayload::SourceCloseReconciliation(value) => {
                require_row(
                    row,
                    ObjectRowClass::Runtime,
                    &format!("runtime:reconciliation:{}", value.reconciliation_ref),
                )?;
                self.source_close_reconciliations
                    .insert(
                        value.reconciliation_ref.clone(),
                        (value, row.source_event_seq),
                    )
                    .is_some()
            }
            JournalPayload::RepositoryInstanceRecorded(value) => {
                let value = *value;
                require_physical_row(
                    row,
                    ObjectFamily::Work,
                    "repository",
                    &value.repository_id.to_string(),
                    &format!("{}@{}", value.repository_id, value.repository_revision),
                )?;
                self.repositories
                    .insert(value.repository_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::CapabilityInventoryRecorded(value) => {
                self.inventory.restore(*value, row)?;
                false
            }
            JournalPayload::WorktreeInstanceRecorded(value) => {
                let value = *value;
                require_physical_row(
                    row,
                    ObjectFamily::Work,
                    "worktree",
                    &value.worktree_instance_id.to_string(),
                    &format!("{}@{}", value.worktree_instance_id, value.worktree_revision),
                )?;
                self.worktrees
                    .insert(value.worktree_instance_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::WorktreeSnapshotRecorded(value) => {
                let value = *value;
                require_physical_row(
                    row,
                    ObjectFamily::Work,
                    "worktree_snapshot",
                    &value.worktree_snapshot_id.to_string(),
                    &value.worktree_snapshot_id.to_string(),
                )?;
                self.worktree_snapshots
                    .insert(value.worktree_snapshot_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::WorktreeTransitionRecorded(value) => {
                let value = *value;
                require_physical_row(
                    row,
                    ObjectFamily::Work,
                    "worktree_transition",
                    &value.worktree_transition_id.to_string(),
                    &format!(
                        "{}@{}",
                        value.worktree_transition_id, value.transition_revision
                    ),
                )?;
                self.worktree_transitions
                    .insert(value.worktree_transition_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::IntegrationEventRecorded(value) => {
                let value = *value;
                require_physical_row(
                    row,
                    ObjectFamily::Work,
                    "integration_event",
                    &value.integration_event_id.to_string(),
                    &value.integration_event_id.to_string(),
                )?;
                self.integration_events
                    .insert(value.integration_event_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::RecoveryCaptureRequestRecorded(value) => {
                let value = *value;
                recovery::require_revision_row(
                    row,
                    "recovery_capture_request_revision",
                    &value.recovery_capture_request_id.to_string(),
                    &value.request_revision_id.to_string(),
                )?;
                recovery::record_request(
                    &mut self.recovery_requests,
                    &mut self.recovery_request_revisions,
                    value,
                    row.source_event_seq,
                    StoreError::StoreCorrupt,
                )?;
                false
            }
            JournalPayload::RecoveryBundleRecorded(value) => {
                recovery::require_revision_row(
                    row,
                    "recovery_bundle",
                    &value.recovery_bundle_id.to_string(),
                    &value.recovery_bundle_id.to_string(),
                )?;
                recovery::record_bundle(
                    &mut self.recovery_bundles,
                    *value,
                    row.source_event_seq,
                    StoreError::StoreCorrupt,
                )?;
                false
            }
            JournalPayload::RecoveryApplicationRecorded(value) => {
                let value = *value;
                recovery::require_revision_row(
                    row,
                    "recovery_application_revision",
                    &value.recovery_application_id.to_string(),
                    &value.revision_id.to_string(),
                )?;
                recovery::record_application(
                    &mut self.recovery_applications,
                    &mut self.recovery_application_revisions,
                    value,
                    row.source_event_seq,
                    StoreError::StoreCorrupt,
                )?;
                false
            }
            JournalPayload::ExperimentRunRecorded(value) => {
                let value = *value;
                let mut normalized = row.clone();
                normalized.row_id = format!("object:work:experiment_run:{}", value.run_id);
                require_work_identity_row(
                    &normalized,
                    "experiment_run",
                    &value.run_id.to_string(),
                    &value.revision_id.to_string(),
                    None,
                    Some(&value.workstream_id.to_string()),
                    None,
                    None,
                    value.execution_status.as_str(),
                )?;
                self.experiment_run_revisions
                    .insert(value.revision_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::ResultEvidenceRecorded(value) => {
                let value = *value;
                let mut normalized = row.clone();
                normalized.row_id =
                    format!("object:work:result_evidence:{}", value.result_evidence_id);
                require_work_identity_row(
                    &normalized,
                    "result_evidence",
                    &value.result_evidence_id.to_string(),
                    &value.revision_id.to_string(),
                    None,
                    None,
                    None,
                    None,
                    value.completeness.as_str(),
                )?;
                self.result_evidence_revisions
                    .insert(value.revision_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::WorkArtifactRecorded(value) => {
                let value = *value;
                let mut normalized = row.clone();
                normalized.row_id = format!("object:work:work_artifact:{}", value.work_artifact_id);
                require_work_identity_row(
                    &normalized,
                    "work_artifact",
                    &value.work_artifact_id.to_string(),
                    &value.revision.revision_id.to_string(),
                    value
                        .revision
                        .scope
                        .task_id()
                        .map(|id| id.to_string())
                        .as_deref(),
                    None,
                    value
                        .revision
                        .scope
                        .repository_id()
                        .map(|id| id.to_string())
                        .as_deref(),
                    value
                        .revision
                        .scope
                        .worktree_id()
                        .map(|id| id.to_string())
                        .as_deref(),
                    value.revision.payload_status.as_str(),
                )?;
                self.artifact_revisions
                    .insert(value.revision.revision_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::AtomRecorded(value) => {
                let value = *value;
                require_semantic_atom_row(row, &value)?;
                self.atom_revisions
                    .insert(value.revision_id, (value, row.source_event_seq))
                    .is_some()
            }
            JournalPayload::RevisionProposalRecorded(value) => {
                let value = *value;
                require_semantic_proposal_row(row, &value)?;
                self.proposal_revisions
                    .insert(value.proposal_revision_id, (value, row.source_event_seq))
                    .is_some()
            }
            payload @ (JournalPayload::ProcedureRevisionRecorded(_)
            | JournalPayload::ProcedureStateRecorded(_)
            | JournalPayload::ProcedureUsageRecorded(_)
            | JournalPayload::ProcedureNegativeEvidenceRecorded(_)
            | JournalPayload::ProcedureNegativeReviewRecorded(_)) => {
                self.procedure.restore(payload, row.source_event_seq)?;
                false
            }
            payload @ (JournalPayload::ScenarioRecorded(_)
            | JournalPayload::CoreMembershipRecorded(_)
            | JournalPayload::GlobalSupportContractRecorded(_)
            | JournalPayload::GlobalSupportValidationRecorded(_)) => {
                self.scenario_core.restore(payload, row.source_event_seq)?;
                false
            }
            payload @ (JournalPayload::SemanticDigestRecorded(_)
            | JournalPayload::SemanticDerivationRunRecorded(_)) => {
                self.synthesis.restore(payload, row.source_event_seq)?;
                false
            }
            JournalPayload::ObjectDeletionLedgerRecorded(value) => {
                self.deletions.restore(row, *value)?;
                false
            }
            JournalPayload::ScopePurgeProgressRecorded(value) => {
                self.scope_purges.restore(row, *value)?;
                false
            }
            JournalPayload::RecallLedgerRecorded(_) => return Err(StoreError::StoreCorrupt),
            JournalPayload::SessionImportEventRecorded(_) => {
                return Err(StoreError::StoreCorrupt);
            }
        };
        if duplicate {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }

    fn into_snapshot(self, frontier: u64) -> Result<ProjectionSnapshot, StoreError> {
        self.validate_evidence_relations()?;
        let mut rows = self.into_rows()?;
        rows.push(ObjectRow::checkpoint(frontier, PROJECTION_GENERATION));
        rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
        Ok(ProjectionSnapshot { frontier, rows })
    }

    fn can_emit_current_facts(&self) -> bool {
        self.deletions.events().next().is_none()
            && self.scope_purges.events().next().is_none()
            && self.repository_closures.is_empty()
    }

    fn preserves_source_prefix(&self, facts: &SourceFactsRef<'_>, checkpoint: u64) -> bool {
        fn preserves<K: Ord, T>(
            old: &BTreeMap<K, (Arc<T>, u64)>,
            current: &BTreeMap<K, (Arc<T>, u64)>,
            checkpoint: u64,
        ) -> bool {
            old.iter()
                .filter(|(_, (_, seq))| *seq <= checkpoint)
                .all(|(key, (value, seq))| {
                    current.get(key).is_some_and(|(current, current_seq)| {
                        current_seq == seq && Arc::ptr_eq(value, current)
                    })
                })
        }

        preserves(facts.source_receipts, &self.source_receipts, checkpoint)
            && preserves(
                facts.source_observations,
                &self.source_observations,
                checkpoint,
            )
            && preserves(facts.evidence_surfaces, &self.evidence_surfaces, checkpoint)
    }

    fn into_current_facts(mut self, frontier: u64) -> Result<CurrentFacts, StoreError> {
        self.validate_evidence_relations()?;
        if !self.can_emit_current_facts() {
            return Err(StoreError::Projection);
        }
        let source_receipts = std::mem::take(&mut self.source_receipts);
        let source_observations = std::mem::take(&mut self.source_observations);
        let evidence_surfaces = std::mem::take(&mut self.evidence_surfaces);
        let mut other_rows = self.into_rows_with_source_rows(false)?;
        other_rows.push(ObjectRow::checkpoint(frontier, PROJECTION_GENERATION));
        other_rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
        let facts = CurrentFacts {
            frontier,
            other_rows,
            source_receipts,
            source_observations,
            evidence_surfaces,
        };
        facts.validate_frontier()?;
        Ok(facts)
    }

    fn into_rows(self) -> Result<Vec<ObjectRow>, StoreError> {
        self.into_rows_with_source_rows(true)
    }

    fn into_rows_with_source_rows(
        mut self,
        include_source_rows: bool,
    ) -> Result<Vec<ObjectRow>, StoreError> {
        self.close_deleted_product_state();
        let repository_closures = self
            .repository_closures
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let mut rows = Vec::new();
        rows.extend(recall_projection::rows(&self.atoms, |atom| {
            self.scenario_core.atom_support_eligible(atom.revision_id)
        })?);
        rows.extend(self.recall_ledger.clone().rows(PROJECTION_GENERATION)?);
        rows.extend(
            self.session_imports
                .values()
                .map(|value| crate::session_import::current_row(value, PROJECTION_GENERATION))
                .collect::<Result<Vec<_>, _>>()?,
        );
        rows.extend(synthesis::wiki_rows(
            &self.atoms,
            &self.proposals,
            &self.episodes,
            &self.synthesis,
            &self.scenario_core,
        )?);
        rows.extend(
            self.procedure
                .rows(PROJECTION_GENERATION, &self.scenario_core)?,
        );
        rows.extend(self.procedure.effect_rows(
            &self.episode_revisions,
            &self.worktree_snapshots,
            &self.worktrees,
            &self.result_evidence_revisions,
            &self.artifact_revisions,
            PROJECTION_GENERATION,
        )?);
        rows.extend(
            self.scenario_core
                .rows(&self.atom_revisions, PROJECTION_GENERATION)?,
        );
        rows.extend(self.synthesis.rows()?);
        let mut payload_blocks = crate::objects::RowPayloadBlockBuilder::default();
        let mut payload_scratch = Vec::new();
        for (migration, (payload, seq)) in self.migrations {
            rows.push(runtime_row(
                format!("projection:migration:{migration}"),
                ObjectRowClass::Projection,
                &payload,
                seq,
            )?);
        }
        for (key, (value, seq)) in self.dirty {
            rows.push(runtime_row(
                format!("runtime:dirty:{key}"),
                ObjectRowClass::Runtime,
                &JournalPayload::DirtyTarget(value),
                seq,
            )?);
        }
        for (id, (value, seq)) in self.outbox {
            rows.push(runtime_row(
                format!("runtime:outbox:{id}"),
                ObjectRowClass::Runtime,
                &JournalPayload::OutboxEnqueued(value),
                seq,
            )?);
        }
        for (id, (value, seq)) in self.jobs {
            rows.push(runtime_row(
                format!("runtime:job:{id}"),
                ObjectRowClass::Runtime,
                &JournalPayload::JobState(value),
                seq,
            )?);
        }
        for (kind, (value, seq)) in self.watermarks {
            rows.push(runtime_row(
                format!("runtime:watermark:{kind}"),
                ObjectRowClass::Runtime,
                &JournalPayload::WatermarkAdvanced(value),
                seq,
            )?);
        }
        if let Some((payload, seq)) = self.config {
            rows.push(runtime_row(
                "runtime:config:current".into(),
                ObjectRowClass::Runtime,
                &payload,
                seq,
            )?);
        }
        if let Some((payload, seq)) = self.config_attempt {
            rows.push(runtime_row(
                "runtime:config:attempt".into(),
                ObjectRowClass::Runtime,
                &payload,
                seq,
            )?);
        }
        for (event_id, (payload, seq)) in self.stale_audits {
            rows.push(runtime_row(
                format!("projection:audit:stale:{event_id}"),
                ObjectRowClass::Projection,
                &payload,
                seq,
            )?);
        }
        for (key, (value, seq)) in self.source_revisions {
            let fields = evidence_fields(
                format!("object:evidence:source_revision:{key}"),
                "source_revision",
                key,
                value.source_revision.as_str().to_owned(),
                None,
                None,
                None,
            );
            rows.push(evidence_object_row(
                fields,
                &JournalPayload::SourceRevisionRecorded(value),
                seq,
            )?);
        }
        if include_source_rows {
            for (_, (value, seq)) in self.source_receipts {
                let (fields, payload) = source_receipt_parts(value.as_ref());
                push_canonical_row(
                    &mut rows,
                    &mut payload_blocks,
                    evidence_object_row_fields(fields, seq),
                    &payload,
                    &mut payload_scratch,
                )?;
            }
            for (_, (value, seq)) in self.source_observations {
                let (fields, payload) = source_observation_parts(value.as_ref());
                push_canonical_row(
                    &mut rows,
                    &mut payload_blocks,
                    evidence_object_row_fields(fields, seq),
                    &payload,
                    &mut payload_scratch,
                )?;
            }
        }
        for (key, (value, seq)) in self.source_watermarks {
            rows.push(runtime_row(
                format!("runtime:watermark:source:{key}"),
                ObjectRowClass::Runtime,
                &JournalPayload::SourceIngestWatermark(value),
                seq,
            )?);
        }
        if include_source_rows {
            for (id, (value, seq)) in self.evidence_surfaces {
                let (row, payload) = surface_row_parts(id, value.as_ref(), seq);
                push_canonical_row(
                    &mut rows,
                    &mut payload_blocks,
                    row,
                    &payload,
                    &mut payload_scratch,
                )?;
            }
        }
        for ((id, revision), (value, seq)) in self.host_occurrence_revisions {
            let mut row = physical_object_row(
                ObjectFamily::Evidence,
                "host_occurrence",
                id.to_string(),
                format!("{id}@{revision}"),
                &JournalPayload::HostOccurrenceNormalized(Box::new(value)),
                seq,
            )?;
            row.row_id = format!("object:evidence:host_occurrence:{id}@{revision}");
            rows.push(row);
        }
        for ((id, revision), (value, seq)) in self.operation_revisions {
            let mut row = physical_object_row(
                ObjectFamily::Work,
                "operation",
                id.to_string(),
                format!("{id}@{revision}"),
                &JournalPayload::OperationDerived(Box::new(value)),
                seq,
            )?;
            row.row_id = format!("object:work:operation:{id}@{revision}");
            rows.push(row);
        }
        for (id, (value, seq)) in self.scope_effects {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "scope_effect",
                id.to_string(),
                id.to_string(),
                &JournalPayload::ScopeEffectDerived(Box::new(value)),
                seq,
            )?);
        }
        for (id, (value, seq)) in self.normalization_watermarks {
            rows.push(runtime_row(
                format!("runtime:watermark:normalization:{id}"),
                ObjectRowClass::Runtime,
                &JournalPayload::NormalizationWatermark(value),
                seq,
            )?);
        }
        for (value, seq) in self.execution_lanes.into_values() {
            rows.push(inbox_work_row(
                &JournalPayload::ExecutionLaneRecorded(Box::new(value)),
                seq,
            )?);
        }
        let current_capture_revision_ids = self
            .capture_receipts
            .values()
            .map(|(value, _)| value.capture_receipt_revision_id)
            .collect::<BTreeSet<_>>();
        for (value, seq) in self.capture_receipts.into_values() {
            rows.push(inbox_work_row(
                &JournalPayload::CaptureReceiptRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (revision_id, (value, seq)) in self.capture_receipt_revisions {
            if current_capture_revision_ids.contains(&revision_id) {
                continue;
            }
            rows.push(physical_object_row(
                ObjectFamily::Evidence,
                "capture_receipt_revision",
                revision_id.to_string(),
                revision_id.to_string(),
                &JournalPayload::CaptureReceiptRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (marker_id, (value, seq)) in self.capture_gaps {
            rows.push(physical_object_row(
                ObjectFamily::Evidence,
                "capture_gap_marker",
                marker_id.clone(),
                format!("{}@{}", marker_id, value.reconciliation_revision),
                &JournalPayload::CaptureGapMarkerRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (id, (value, seq)) in self.capture_outages {
            rows.push(physical_object_row(
                ObjectFamily::Evidence,
                "capture_outage_interval",
                id.to_string(),
                format!("{}@{}", id, value.reconciliation_revision),
                &JournalPayload::CaptureOutageIntervalRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (reference, (value, seq)) in self.source_close_reconciliations {
            rows.push(runtime_row(
                format!("runtime:reconciliation:{reference}"),
                ObjectRowClass::Runtime,
                &JournalPayload::SourceCloseReconciliation(value),
                seq,
            )?);
        }
        for (id, (value, seq)) in self.repositories {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "repository",
                id.to_string(),
                format!("{}@{}", id, value.repository_revision),
                &JournalPayload::RepositoryInstanceRecorded(Box::new(value)),
                seq,
            )?);
        }
        rows.extend(self.inventory.rows()?);
        for (id, (value, seq)) in self.worktrees {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "worktree",
                id.to_string(),
                format!("{}@{}", id, value.worktree_revision),
                &JournalPayload::WorktreeInstanceRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (id, (value, seq)) in self.worktree_snapshots {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "worktree_snapshot",
                id.to_string(),
                id.to_string(),
                &JournalPayload::WorktreeSnapshotRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (value, seq) in self.worktree_transitions.into_values() {
            rows.push(inbox_work_row(
                &JournalPayload::WorktreeTransitionRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (id, (value, seq)) in self.integration_events {
            rows.push(physical_object_row(
                ObjectFamily::Work,
                "integration_event",
                id.to_string(),
                id.to_string(),
                &JournalPayload::IntegrationEventRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (id, (value, seq)) in self.tasks {
            rows.push(work_identity_row(
                "task",
                id.to_string(),
                value.revision_id.to_string(),
                value.lifecycle.as_str(),
                Some(value.task_id.to_string()),
                None,
                None,
                None,
                &JournalPayload::TaskRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (id, (value, seq)) in self.workstreams {
            rows.push(work_identity_row(
                "workstream",
                id.to_string(),
                value.revision_id.to_string(),
                value.status.as_str(),
                Some(value.task_id.to_string()),
                Some(value.workstream_id.to_string()),
                value.repository_instance_id.map(|id| id.to_string()),
                value.active_worktree_instance_id.map(|id| id.to_string()),
                &JournalPayload::WorkstreamRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (value, seq) in self.work_bindings.into_values() {
            rows.push(inbox_work_row(
                &JournalPayload::WorkBindingRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (value, seq) in self.attempt_revisions.into_values() {
            rows.push(inbox_work_row(
                &JournalPayload::AttemptRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (value, seq) in self.competing_group_revisions.into_values() {
            rows.push(inbox_work_row(
                &JournalPayload::CompetingAttemptGroupRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (_revision_id, (value, seq)) in self.operation_burst_revisions {
            let mut row = work_identity_row(
                "operation_burst",
                value.operation_burst_id.to_string(),
                value.revision_id.to_string(),
                value.lifecycle.as_str(),
                None,
                None,
                None,
                None,
                &JournalPayload::OperationBurstRecorded(Box::new(value)),
                seq,
            )?;
            row.row_id = format!(
                "object:work:operation_burst:{}",
                row.current_revision_id
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?
            );
            rows.push(row);
        }
        for (value, seq) in self.episode_revisions.into_values() {
            rows.push(inbox_work_row(
                &JournalPayload::WorkEpisodeRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (key, (value, seq)) in self.checkpoints {
            rows.push(work_identity_row(
                "work_checkpoint",
                key,
                value.episode_revision_id.to_string(),
                "derived",
                None,
                None,
                None,
                None,
                &JournalPayload::WorkCheckpointRecorded(Box::new(value)),
                seq,
            )?);
        }
        for (id, (value, seq)) in self.corrections {
            rows.push(work_identity_row(
                "segmentation_correction",
                id.to_string(),
                id.to_string(),
                value.kind.as_str(),
                None,
                None,
                None,
                None,
                &JournalPayload::SegmentationCorrectionRecorded(Box::new(value)),
                seq,
            )?);
        }
        rows.extend(recovery::revision_rows(
            self.recovery_request_revisions,
            self.recovery_bundles,
            self.recovery_application_revisions,
        )?);
        for (value, seq) in self.experiment_run_revisions.into_values() {
            rows.push(experiment_run_row(value, seq)?);
        }
        for (value, seq) in self.result_evidence_revisions.into_values() {
            rows.push(result_evidence_row(value, seq)?);
        }
        for (_revision_id, (value, seq)) in self.artifact_revisions {
            let mut row = work_identity_row(
                "work_artifact",
                value.work_artifact_id.to_string(),
                value.revision.revision_id.to_string(),
                value.revision.payload_status.as_str(),
                value.revision.scope.task_id().map(|id| id.to_string()),
                None,
                value
                    .revision
                    .scope
                    .repository_id()
                    .map(|id| id.to_string()),
                value.revision.scope.worktree_id().map(|id| id.to_string()),
                &JournalPayload::WorkArtifactRecorded(Box::new(value)),
                seq,
            )?;
            row.row_id = format!(
                "object:work:work_artifact:{}",
                row.current_revision_id
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?
            );
            rows.push(row);
        }
        for (_revision_id, (value, seq)) in self.atom_revisions {
            let mut row = semantic_atom_row(
                &value,
                &JournalPayload::AtomRecorded(Box::new(value.clone())),
                seq,
            )?;
            row.support_state = self
                .scenario_core
                .atom_support_state(value.revision_id)
                .map(str::to_owned);
            rows.push(row);
        }
        for (_revision_id, (value, seq)) in self.proposal_revisions {
            rows.push(semantic_proposal_row(
                &value,
                &JournalPayload::RevisionProposalRecorded(Box::new(value.clone())),
                seq,
            )?);
        }
        rows.extend(self.deletions.rows()?);
        rows.extend(self.scope_purges.rows()?);
        drop(payload_scratch);
        payload_blocks.finish(&mut rows)?;
        filter_product_rows(
            rows,
            &self.deletions,
            &self.scope_purges,
            repository_closures.iter(),
        )
    }

    fn close_deleted_product_state(&mut self) {
        let deleted = product_deletion_ids(&self.deletions);
        let deleted_proposal_ids = proposal_ids_for_deletion(
            self.proposal_revisions.values().map(|(value, _)| value),
            &deleted,
        );
        let ProductDeletionIds {
            revision_ids,
            atom_ids,
            procedure_ids,
            membership_ids,
        } = deleted;
        if revision_ids.is_empty() {
            return;
        }
        self.atoms.retain(|id, _| !atom_ids.contains(id));
        self.atom_revisions.retain(|revision, (atom, _)| {
            !revision_ids.contains(revision) && !atom_ids.contains(&atom.atom_id)
        });
        self.procedure.forget(&procedure_ids, &revision_ids);
        let owned_support_contracts = self
            .scenario_core
            .deletion_owned_contracts(&revision_ids, &membership_ids);
        let owned_outbox_ids = self
            .outbox
            .values()
            .filter(|(outbox, _)| {
                outbox.dirty.target_kind == DirtyTargetKind::RuntimeJob
                    && outbox
                        .dirty
                        .target_id
                        .parse::<RevisionId>()
                        .is_ok_and(|id| owned_support_contracts.contains(&id))
            })
            .map(|(outbox, _)| outbox.outbox_id.clone())
            .collect::<BTreeSet<_>>();
        self.dirty.retain(|_, (dirty, _)| {
            let owned = dirty
                .target_id
                .parse::<RevisionId>()
                .is_ok_and(|id| owned_support_contracts.contains(&id));
            dirty.target_kind != DirtyTargetKind::RuntimeJob || !owned
        });
        self.outbox.retain(|id, _| !owned_outbox_ids.contains(id));
        self.jobs
            .retain(|_, (job, _)| !owned_outbox_ids.contains(&job.idempotency_key));
        self.scenario_core.forget(&revision_ids, &membership_ids);

        self.proposals
            .retain(|id, _| !deleted_proposal_ids.contains(id));
        self.proposal_revisions
            .retain(|_, (proposal, _)| !deleted_proposal_ids.contains(&proposal.proposal_id));
    }

    fn validate_evidence_relations(&self) -> Result<(), StoreError> {
        self.inventory
            .validate_relations(&self.repositories, &self.worktrees)?;
        for current in self.session_imports.values() {
            validate_prospective_origin_context(
                &current.metadata,
                &self.worktree_snapshots,
                &self.worktrees,
                &self.repositories,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
        }
        self.inventory
            .validate_procedure_refs(self.proposal_revisions.values().map(|(value, _)| value))?;
        validate_source_local_relations(
            &self.source_observations,
            &self.source_receipts,
            &self.host_occurrences,
            &self.operations,
        )?;
        self.scenario_core.validate(
            &self.atom_revisions,
            &self.proposal_revisions,
            &self.procedure,
        )?;
        let source_ranges = current_source_ranges(&self.source_receipts)?;
        validate_capture_relations(
            &self.execution_lanes,
            &self.capture_receipts,
            &self.capture_gaps,
            &self.capture_outages,
            &self.source_close_reconciliations,
            &source_ranges,
            &self.operations.keys().copied().collect(),
        )?;
        for (observation, _) in self.source_observations.values() {
            let receipt = self
                .source_receipts
                .get(&observation.source_receipt_ref)
                .ok_or(StoreError::StoreCorrupt)?;
            if receipt.0.source_observation_id != observation.source_observation_id {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for (surface, _) in self.evidence_surfaces.values() {
            if !self
                .source_observations
                .contains_key(&surface.source_observation_revision_ref)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for (occurrence, _) in self.host_occurrences.values() {
            if occurrence
                .source_observation_refs
                .iter()
                .any(|id| !self.source_observations.contains_key(id))
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        let mut declared_scope_effects = 0_usize;
        for (operation, _) in self.operations.values() {
            let Some((occurrence, _)) = self.host_occurrences.get(&operation.host_occurrence_id)
            else {
                return Err(StoreError::StoreCorrupt);
            };
            if operation
                .input_source_observation_refs
                .iter()
                .chain(&operation.result_source_observation_refs)
                .any(|id| !occurrence.source_observation_refs.contains(id))
            {
                return Err(StoreError::StoreCorrupt);
            }
            if operation.scope_effect_ids.iter().any(|id| {
                self.scope_effects.get(id).is_none_or(|(effect, _)| {
                    effect.scope_effect_id != *id || effect.operation_id != operation.operation_id
                })
            }) {
                return Err(StoreError::StoreCorrupt);
            }
            declared_scope_effects = declared_scope_effects
                .checked_add(operation.scope_effect_ids.len())
                .ok_or(StoreError::StoreCorrupt)?;
        }
        // Validated operations have unique declared IDs. Each ID resolves to its
        // own operation, so equal total counts exclude undeclared effects
        // without an effects scan per operation.
        if declared_scope_effects != self.scope_effects.len() {
            return Err(StoreError::StoreCorrupt);
        }
        for (effect, _) in self.scope_effects.values() {
            let Some((operation, _)) = self.operations.get(&effect.operation_id) else {
                return Err(StoreError::StoreCorrupt);
            };
            let occurrence = self
                .host_occurrences
                .get(&operation.host_occurrence_id)
                .ok_or(StoreError::StoreCorrupt)?;
            if effect
                .evidence_refs
                .iter()
                .any(|id| !occurrence.0.source_observation_refs.contains(id))
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        for watermark in self.normalization_watermarks.keys() {
            if !self.source_observations.contains_key(watermark) {
                return Err(StoreError::StoreCorrupt);
            }
        }
        crate::repository::validate_repository_relations(
            &self.repositories,
            &self.worktrees,
            &self.worktree_snapshots,
            &self.worktree_transitions,
            &self.integration_events,
        )?;
        validate_work_identity_relations(
            &self.tasks,
            &self.workstreams,
            &self.repositories,
            &self.worktrees,
        )?;
        validate_work_binding_relations(
            &self.work_bindings,
            &self.operations,
            &self.scope_effects,
            &self.tasks,
            &self.workstreams,
            &self.attempts,
            &self.competing_groups,
            &self.episodes,
            &self.experiment_runs,
        )?;
        validate_attempt_relations(
            &self.attempts,
            &self.attempt_revisions,
            &self.competing_groups,
            &self.tasks,
            &self.workstreams,
            &self.execution_lanes,
            &self.worktree_snapshots,
            &self.worktree_transitions,
            &self.integration_events,
            &self.work_bindings,
        )?;
        validate_episode_relations(
            &self.episodes,
            &self.episode_revisions,
            &self.checkpoints,
            &self.corrections,
            &self.tasks,
            &self.workstreams,
            &self.attempts,
            &self.attempt_revisions,
            &self.competing_groups,
            &self.work_bindings,
            &self.operation_bursts,
            &self.operation_burst_revisions,
            &self.operation_revisions,
            &self.host_occurrence_revisions,
            &self.source_observations,
            &self.scope_effects,
            &self.execution_lanes,
            &self.capture_receipt_revisions,
            &self.capture_gaps,
            &self.capture_outages,
            &self.worktree_snapshots,
            &self.worktree_transitions,
            &self.integration_events,
        )?;
        recovery::validate_relations(recovery::RecoveryRelationInputs {
            requests: &self.recovery_requests,
            bundles: &self.recovery_bundles,
            applications: &self.recovery_applications,
            application_revisions: &self.recovery_application_revisions,
            worktrees: &self.worktrees,
            snapshots: &self.worktree_snapshots,
            operation_revisions: &self.operation_revisions,
            execution_lane_revisions: &self.execution_lane_revisions,
            capture_receipt_revisions: &self.capture_receipt_revisions,
            scope_effects: &self.scope_effects,
            source_observations: &self.source_observations,
            source_receipts: &self.source_receipts,
            attempt_revisions: &self.attempt_revisions,
            competing_group_revisions: &self.competing_group_revisions,
        })?;
        autoresearch::validate_relations(autoresearch::AutoresearchRelationInputs {
            runs: &self.experiment_runs,
            run_revisions: &self.experiment_run_revisions,
            results: &self.result_evidence,
            artifacts: &self.work_artifacts,
            attempts: &self.attempts,
            tasks: &self.tasks,
            workstreams: &self.workstreams,
            operations: &self.operations,
            episodes: &self.episodes,
            snapshots: &self.worktree_snapshots,
            repositories: &self.repositories,
            worktrees: &self.worktrees,
            source_receipts: &self.source_receipts,
            source_observations: &self.source_observations,
        })?;
        let deleted_revision_ids = self
            .deletions
            .events()
            .flat_map(|event| event.exact_revision_ids.iter().copied())
            .collect::<BTreeSet<_>>();
        semantic::validate_relations(semantic::SemanticRelationInputs {
            atom_revisions: &self.atom_revisions,
            deleted_revision_ids: &deleted_revision_ids,
            proposal_revisions: &self.proposal_revisions,
            source_observations: &self.source_observations,
            source_receipts: &self.source_receipts,
            evidence_surfaces: &self.evidence_surfaces,
            tasks: &self.tasks,
            repositories: &self.repositories,
            worktrees: &self.worktrees,
            results: &self.result_evidence,
            artifacts: &self.work_artifacts,
            procedure: &self.procedure,
            scenario_core: &self.scenario_core,
            semantic_digests: self.synthesis.digests(),
            deletions: &self.deletions,
        })?;
        self.validate_procedure_relations()?;
        validate_recall_ledger_relations(self)?;
        Ok(())
    }

    fn admission_state(&self, frontier: u64) -> Result<JournalAdmissionState, StoreError> {
        let mut import_jobs = BTreeMap::new();
        for (job, _) in self.jobs.values() {
            record_import_job(&mut import_jobs, job);
        }
        let mut source_watermarks = BTreeMap::new();
        for (revision, seq) in self.source_revisions.values() {
            record_import_revision(&mut source_watermarks, revision, *seq);
        }
        for (watermark, _) in self.source_watermarks.values() {
            record_source_watermark(&mut source_watermarks, watermark.clone());
        }
        Ok(JournalAdmissionState {
            repository_closures: BTreeMap::new(),
            session_imports: self.session_imports.clone(),
            import_jobs,
            source_watermarks,
            frontier,
            source_ranges: current_source_ranges(&self.source_receipts)?,
            source_observations: Arc::new(self.source_observations.clone()),
            source_receipts: Arc::new(self.source_receipts.clone()),
            evidence_surfaces: Arc::new(self.evidence_surfaces.clone()),
            host_occurrences: self.host_occurrences.clone(),
            host_occurrence_revisions: self.host_occurrence_revisions.clone(),
            operations: self.operations.clone(),
            operation_revisions: self.operation_revisions.clone(),
            scope_effects: self.scope_effects.clone(),
            execution_lanes: self.execution_lanes.clone(),
            execution_lane_revisions: self.execution_lane_revisions.clone(),
            capture_receipts: self.capture_receipts.clone(),
            capture_receipt_revisions: self.capture_receipt_revisions.clone(),
            capture_gaps: self.capture_gaps.clone(),
            capture_outages: self.capture_outages.clone(),
            source_close_reconciliations: self.source_close_reconciliations.clone(),
            repositories: self.repositories.clone(),
            inventory: self.inventory.clone(),
            worktrees: self.worktrees.clone(),
            worktree_snapshots: self.worktree_snapshots.clone(),
            worktree_transitions: self.worktree_transitions.clone(),
            integration_events: self.integration_events.clone(),
            tasks: self.tasks.clone(),
            workstreams: self.workstreams.clone(),
            work_bindings: self.work_bindings.clone(),
            attempts: self.attempts.clone(),
            competing_groups: self.competing_groups.clone(),
            attempt_revisions: self.attempt_revisions.clone(),
            competing_group_revisions: self.competing_group_revisions.clone(),
            operation_bursts: self.operation_bursts.clone(),
            operation_burst_revisions: self.operation_burst_revisions.clone(),
            episodes: self.episodes.clone(),
            episode_revisions: self.episode_revisions.clone(),
            checkpoints: self.checkpoints.clone(),
            corrections: self.corrections.clone(),
            recovery_requests: self.recovery_requests.clone(),
            recovery_request_revisions: self.recovery_request_revisions.clone(),
            recovery_bundles: self.recovery_bundles.clone(),
            recovery_applications: self.recovery_applications.clone(),
            recovery_application_revisions: self.recovery_application_revisions.clone(),
            experiment_runs: self.experiment_runs.clone(),
            experiment_run_revisions: self.experiment_run_revisions.clone(),
            result_evidence: self.result_evidence.clone(),
            result_evidence_revisions: self.result_evidence_revisions.clone(),
            work_artifacts: self.work_artifacts.clone(),
            artifact_revisions: self.artifact_revisions.clone(),
            atoms: self.atoms.clone(),
            atom_revisions: self.atom_revisions.clone(),
            proposals: self.proposals.clone(),
            proposal_revisions: self.proposal_revisions.clone(),
            recall_ledger: self.recall_ledger.clone(),
            scenario_core: self.scenario_core.clone(),
            procedure: self.procedure.clone(),
            synthesis: self.synthesis.clone(),
            deletions: self.deletions.clone(),
            scope_purges: self.scope_purges.clone(),
            jobs: self
                .jobs
                .iter()
                .map(|(id, (job, _))| (*id, job.clone()))
                .collect(),
        })
    }
}

fn require_row(
    row: &ObjectRow,
    expected_class: ObjectRowClass,
    expected_id: &str,
) -> Result<(), StoreError> {
    if row.row_class != Some(expected_class) || row.row_id != expected_id {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

struct EvidenceRowFields {
    row_id: String,
    object_kind: String,
    object_id: String,
    revision_id: String,
    repository_id: Option<String>,
    worktree_id: Option<String>,
    task_id: Option<String>,
}

fn evidence_fields(
    row_id: String,
    object_kind: &str,
    object_id: String,
    revision_id: String,
    repository_id: Option<String>,
    worktree_id: Option<String>,
    task_id: Option<String>,
) -> EvidenceRowFields {
    EvidenceRowFields {
        row_id,
        object_kind: object_kind.to_owned(),
        object_id,
        revision_id,
        repository_id,
        worktree_id,
        task_id,
    }
}

fn require_evidence_object_row(
    row: &ObjectRow,
    fields: &EvidenceRowFields,
) -> Result<(), StoreError> {
    if row.row_id != fields.row_id
        || row.row_class != Some(ObjectRowClass::Object)
        || row.object_family != Some(ObjectFamily::Evidence)
        || row.object_kind.as_deref() != Some(fields.object_kind.as_str())
        || row.object_id.as_deref() != Some(fields.object_id.as_str())
        || row.current_revision_id.as_deref() != Some(fields.revision_id.as_str())
        || row.lifecycle.as_deref() != Some("immutable")
        || row.authority.as_deref() != Some("none")
        || row.repository_id != fields.repository_id
        || row.worktree_id != fields.worktree_id
        || row.task_id != fields.task_id
        || row.project_id.is_some()
        || row.workstream_id.is_some()
        || row.session_id.is_some()
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn require_physical_row(
    row: &ObjectRow,
    family: ObjectFamily,
    kind: &str,
    object_id: &str,
    revision_id: &str,
) -> Result<(), StoreError> {
    if row.row_id != format!("object:{}:{kind}:{object_id}", family.as_str())
        || row.row_class != Some(ObjectRowClass::Object)
        || row.object_family != Some(family)
        || row.object_kind.as_deref() != Some(kind)
        || row.object_id.as_deref() != Some(object_id)
        || row.current_revision_id.as_deref() != Some(revision_id)
        || row.lifecycle.as_deref() != Some("immutable")
        || row.authority.as_deref() != Some("none")
        || row.project_id.is_some()
        || row.repository_id.is_some()
        || row.worktree_id.is_some()
        || row.task_id.is_some()
        || row.workstream_id.is_some()
        || row.session_id.is_some()
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn require_work_identity_row(
    row: &ObjectRow,
    kind: &str,
    object_id: &str,
    revision_id: &str,
    task_id: Option<&str>,
    workstream_id: Option<&str>,
    repository_id: Option<&str>,
    worktree_id: Option<&str>,
    lifecycle: &str,
) -> Result<(), StoreError> {
    if row.row_id != format!("object:work:{kind}:{object_id}")
        || row.row_class != Some(ObjectRowClass::Object)
        || row.object_family != Some(ObjectFamily::Work)
        || row.object_kind.as_deref() != Some(kind)
        || row.object_id.as_deref() != Some(object_id)
        || row.current_revision_id.as_deref() != Some(revision_id)
        || row.lifecycle.as_deref() != Some(lifecycle)
        || row.authority.as_deref() != Some("none")
        || row.task_id.as_deref() != task_id
        || row.workstream_id.as_deref() != workstream_id
        || row.repository_id.as_deref() != repository_id
        || row.worktree_id.as_deref() != worktree_id
        || row.project_id.is_some()
        || row.session_id.is_some()
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn require_surface_row(row: &ObjectRow, surface: &EvidenceSurface) -> Result<(), StoreError> {
    let revision_id = surface.source_observation_revision_ref.to_string();
    if row.row_id
        != format!(
            "projection:evidence_surface:{}",
            surface.source_observation_revision_ref
        )
        || row.row_class != Some(ObjectRowClass::Projection)
        || row.object_family.is_some()
        || row.object_kind.as_deref() != Some("evidence_surface")
        || row.object_id.is_some()
        || row.current_revision_id.as_deref() != Some(revision_id.as_str())
        || row.authority.as_deref() != Some("none")
        || row.repository_id
            != surface
                .repository_instance_id
                .map(|value| value.to_string())
        || row.worktree_id != surface.worktree_instance_id.map(|value| value.to_string())
        || row.task_id != surface.task_id.map(|value| value.to_string())
        || row.project_id.is_some()
        || row.workstream_id.is_some()
        || row.session_id.is_some()
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn valid_event_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn runtime_row(
    row_id: String,
    row_class: ObjectRowClass,
    payload: &JournalPayload,
    source_event_seq: u64,
) -> Result<ObjectRow, StoreError> {
    Ok(ObjectRow {
        row_id,
        row_kind: ObjectRowKind::Data,
        row_class: Some(row_class),
        object_family: None,
        object_kind: None,
        object_id: None,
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
        payload_json: Some(payload.canonical_json()?.into()),
        source_event_seq,
        projection_generation: PROJECTION_GENERATION,
    })
}

fn push_canonical_row(
    rows: &mut Vec<ObjectRow>,
    payload_blocks: &mut crate::objects::RowPayloadBlockBuilder,
    row: ObjectRow,
    payload: &impl serde::Serialize,
    scratch: &mut Vec<u8>,
) -> Result<(), StoreError> {
    scratch.clear();
    serde_json::to_writer(&mut *scratch, payload).map_err(|_| StoreError::Serialization)?;
    let text = std::str::from_utf8(scratch).map_err(|_| StoreError::Serialization)?;
    payload_blocks.push_text(rows, row, text)?;
    if scratch.capacity() > crate::objects::OBJECT_ROW_PAYLOAD_BLOCK_BYTES {
        *scratch = Vec::new();
    }
    Ok(())
}

fn source_receipt_parts(value: &SourceReceipt) -> (EvidenceRowFields, JournalPayloadRef<'_>) {
    let id = value.source_receipt_id;
    let fields = evidence_fields(
        format!("object:evidence:source_receipt:{id}"),
        "source_receipt",
        id.to_string(),
        id.to_string(),
        value.repository_instance_id.map(|id| id.to_string()),
        value.worktree_instance_id.map(|id| id.to_string()),
        value.task_id.map(|id| id.to_string()),
    );
    (fields, JournalPayloadRef::Receipt(value))
}

fn source_receipt_row(value: &SourceReceipt, seq: u64) -> Result<ObjectRow, StoreError> {
    let (fields, payload) = source_receipt_parts(value);
    evidence_object_row(fields, &payload, seq)
}

fn source_observation_parts(
    value: &SourceObservation,
) -> (EvidenceRowFields, JournalPayloadRef<'_>) {
    let id = value.source_observation_id;
    let fields = evidence_fields(
        format!("object:evidence:source_observation:{id}"),
        "source_observation",
        id.to_string(),
        id.to_string(),
        None,
        None,
        None,
    );
    (fields, JournalPayloadRef::Observation(value))
}

fn source_observation_row(value: &SourceObservation, seq: u64) -> Result<ObjectRow, StoreError> {
    let (fields, payload) = source_observation_parts(value);
    evidence_object_row(fields, &payload, seq)
}

fn evidence_object_row(
    fields: EvidenceRowFields,
    payload: &impl serde::Serialize,
    source_event_seq: u64,
) -> Result<ObjectRow, StoreError> {
    let mut row = evidence_object_row_fields(fields, source_event_seq);
    row.payload_json = Some(
        serde_json::to_string(payload)
            .map_err(|_| StoreError::Serialization)?
            .into(),
    );
    Ok(row)
}

fn evidence_object_row_fields(fields: EvidenceRowFields, source_event_seq: u64) -> ObjectRow {
    ObjectRow {
        row_id: fields.row_id,
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Object),
        object_family: Some(ObjectFamily::Evidence),
        object_kind: Some(fields.object_kind),
        object_id: Some(fields.object_id),
        current_revision_id: Some(fields.revision_id),
        lifecycle: Some("immutable".into()),
        epistemic: Some("observed".into()),
        authority: Some("none".into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: fields.repository_id,
        worktree_id: fields.worktree_id,
        task_id: fields.task_id,
        workstream_id: None,
        session_id: None,
        payload_json: None,
        source_event_seq,
        projection_generation: PROJECTION_GENERATION,
    }
}

fn experiment_run_row(value: ExperimentRun, seq: u64) -> Result<ObjectRow, StoreError> {
    let revision = value.revision_id;
    let mut row = work_identity_row(
        "experiment_run",
        value.run_id.to_string(),
        revision.to_string(),
        value.execution_status.as_str(),
        None,
        Some(value.workstream_id.to_string()),
        None,
        None,
        &JournalPayload::ExperimentRunRecorded(Box::new(value)),
        seq,
    )?;
    row.row_id = format!("object:work:experiment_run:{revision}");
    Ok(row)
}

fn result_evidence_row(value: ResultEvidence, seq: u64) -> Result<ObjectRow, StoreError> {
    let revision = value.revision_id;
    let mut row = work_identity_row(
        "result_evidence",
        value.result_evidence_id.to_string(),
        revision.to_string(),
        value.completeness.as_str(),
        None,
        None,
        None,
        None,
        &JournalPayload::ResultEvidenceRecorded(Box::new(value)),
        seq,
    )?;
    row.row_id = format!("object:work:result_evidence:{revision}");
    Ok(row)
}

fn work_artifact_row(value: &WorkArtifact, seq: u64) -> Result<ObjectRow, StoreError> {
    let revision = &value.revision;
    let mut row = work_identity_row(
        "work_artifact",
        value.work_artifact_id.to_string(),
        revision.revision_id.to_string(),
        revision.payload_status.as_str(),
        revision.scope.task_id().map(|id| id.to_string()),
        None,
        revision.scope.repository_id().map(|id| id.to_string()),
        revision.scope.worktree_id().map(|id| id.to_string()),
        &JournalPayload::WorkArtifactRecorded(Box::new(value.clone())),
        seq,
    )?;
    row.row_id = format!("object:work:work_artifact:{}", revision.revision_id);
    Ok(row)
}

fn physical_object_row(
    family: ObjectFamily,
    kind: &str,
    object_id: String,
    revision_id: String,
    payload: &JournalPayload,
    source_event_seq: u64,
) -> Result<ObjectRow, StoreError> {
    Ok(ObjectRow {
        row_id: format!("object:{}:{kind}:{object_id}", family.as_str()),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Object),
        object_family: Some(family),
        object_kind: Some(kind.into()),
        object_id: Some(object_id),
        current_revision_id: Some(revision_id),
        lifecycle: Some("immutable".into()),
        epistemic: Some("observed".into()),
        authority: Some("none".into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: None,
        worktree_id: None,
        task_id: None,
        workstream_id: None,
        session_id: None,
        payload_json: Some(payload.canonical_json()?.into()),
        source_event_seq,
        projection_generation: PROJECTION_GENERATION,
    })
}

fn inbox_work_row(payload: &JournalPayload, seq: u64) -> Result<ObjectRow, StoreError> {
    let mut row = match payload {
        JournalPayload::ExecutionLaneRecorded(v) => {
            return physical_object_row(
                ObjectFamily::Work,
                "execution_lane",
                v.execution_lane_id.to_string(),
                format!("{}@{}", v.execution_lane_id, v.lane_revision),
                payload,
                seq,
            );
        }
        JournalPayload::CaptureReceiptRecorded(v) => {
            return physical_object_row(
                ObjectFamily::Evidence,
                "capture_receipt",
                v.execution_lane_id.to_string(),
                v.capture_receipt_revision_id.to_string(),
                payload,
                seq,
            );
        }
        JournalPayload::WorktreeTransitionRecorded(v) => {
            return physical_object_row(
                ObjectFamily::Work,
                "worktree_transition",
                v.worktree_transition_id.to_string(),
                format!("{}@{}", v.worktree_transition_id, v.transition_revision),
                payload,
                seq,
            );
        }
        JournalPayload::WorkBindingRecorded(v) => {
            return work_identity_row(
                "work_binding",
                v.work_binding_revision_id.to_string(),
                v.work_binding_revision_id.to_string(),
                v.assignment_status.as_str(),
                v.primary_binding.task_id.map(|id| id.to_string()),
                v.primary_binding.workstream_id.map(|id| id.to_string()),
                None,
                None,
                payload,
                seq,
            );
        }
        JournalPayload::AttemptRecorded(v) => work_identity_row(
            "attempt",
            v.attempt_id.to_string(),
            v.revision_id.to_string(),
            v.lifecycle_status.as_str(),
            Some(v.task_id.to_string()),
            Some(v.workstream_id.to_string()),
            v.repository_instance_id.map(|id| id.to_string()),
            v.worktree_instance_ids.first().map(ToString::to_string),
            payload,
            seq,
        )?,
        JournalPayload::CompetingAttemptGroupRecorded(v) => work_identity_row(
            "competing_attempt_group",
            v.competing_group_id.to_string(),
            v.revision_id.to_string(),
            v.resolution_status.as_str(),
            Some(v.task_id.to_string()),
            v.origin_workstream_id.map(|id| id.to_string()),
            None,
            None,
            payload,
            seq,
        )?,
        JournalPayload::WorkEpisodeRecorded(v) => work_identity_row(
            "work_episode",
            v.episode_id.to_string(),
            v.revision_id.to_string(),
            v.lifecycle_status.as_str(),
            Some(v.task_id.to_string()),
            Some(v.workstream_id.to_string()),
            v.repository_instance_id.map(|id| id.to_string()),
            v.worktree_instance_id.map(|id| id.to_string()),
            payload,
            seq,
        )?,
        _ => return Err(StoreError::StoreCorrupt),
    };
    row.row_id = format!(
        "object:work:{}:{}",
        row.object_kind.as_deref().ok_or(StoreError::StoreCorrupt)?,
        row.current_revision_id
            .as_deref()
            .ok_or(StoreError::StoreCorrupt)?
    );
    Ok(row)
}

fn semantic_atom_row(
    atom: &Atom,
    payload: &JournalPayload,
    source_event_seq: u64,
) -> Result<ObjectRow, StoreError> {
    Ok(ObjectRow {
        row_id: format!("object:atom:atom_revision:{}", atom.revision_id),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Object),
        object_family: Some(ObjectFamily::Atom),
        object_kind: Some("atom_revision".into()),
        object_id: Some(atom.atom_id.to_string()),
        current_revision_id: Some(atom.revision_id.to_string()),
        lifecycle: Some(atom.lifecycle_status.as_str().into()),
        epistemic: Some(atom.epistemic_status.as_str().into()),
        authority: Some(atom.authority.as_str().into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: atom.scope.repository_id().map(|id| id.to_string()),
        worktree_id: atom.scope.worktree_id().map(|id| id.to_string()),
        task_id: atom.scope.task_id().map(|id| id.to_string()),
        workstream_id: None,
        session_id: None,
        payload_json: Some(payload.canonical_json()?.into()),
        source_event_seq,
        projection_generation: PROJECTION_GENERATION,
    })
}

fn semantic_proposal_row(
    proposal: &RevisionProposal,
    payload: &JournalPayload,
    source_event_seq: u64,
) -> Result<ObjectRow, StoreError> {
    Ok(ObjectRow {
        row_id: format!(
            "object:revision_proposal:revision_proposal_revision:{}",
            proposal.proposal_revision_id
        ),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Object),
        object_family: Some(ObjectFamily::RevisionProposal),
        object_kind: Some("revision_proposal_revision".into()),
        object_id: Some(proposal.proposal_id.to_string()),
        current_revision_id: Some(proposal.proposal_revision_id.to_string()),
        lifecycle: Some(proposal.status.as_str().into()),
        epistemic: Some("not_applicable".into()),
        authority: Some("none".into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: None,
        worktree_id: None,
        task_id: None,
        workstream_id: None,
        session_id: None,
        payload_json: Some(payload.canonical_json()?.into()),
        source_event_seq,
        projection_generation: PROJECTION_GENERATION,
    })
}

fn require_semantic_atom_row(row: &ObjectRow, atom: &Atom) -> Result<(), StoreError> {
    let mut expected = semantic_atom_row(
        atom,
        &JournalPayload::AtomRecorded(Box::new(atom.clone())),
        row.source_event_seq,
    )?;
    if row.support_state.as_deref().is_some_and(|value| {
        matches!(
            value,
            "valid" | "revalidation_pending" | "insufficient" | "invalidated"
        )
    }) {
        expected.support_state = row.support_state.clone();
    }
    if row == &expected {
        Ok(())
    } else {
        Err(StoreError::StoreCorrupt)
    }
}

fn require_semantic_proposal_row(
    row: &ObjectRow,
    proposal: &RevisionProposal,
) -> Result<(), StoreError> {
    let expected = semantic_proposal_row(
        proposal,
        &JournalPayload::RevisionProposalRecorded(Box::new(proposal.clone())),
        row.source_event_seq,
    )?;
    if row == &expected {
        Ok(())
    } else {
        Err(StoreError::StoreCorrupt)
    }
}

#[allow(clippy::too_many_arguments)]
fn work_identity_row(
    kind: &str,
    object_id: String,
    revision_id: String,
    lifecycle: &str,
    task_id: Option<String>,
    workstream_id: Option<String>,
    repository_id: Option<String>,
    worktree_id: Option<String>,
    payload: &JournalPayload,
    source_event_seq: u64,
) -> Result<ObjectRow, StoreError> {
    Ok(ObjectRow {
        row_id: format!("object:work:{kind}:{object_id}"),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Object),
        object_family: Some(ObjectFamily::Work),
        object_kind: Some(kind.into()),
        object_id: Some(object_id),
        current_revision_id: Some(revision_id),
        lifecycle: Some(lifecycle.into()),
        epistemic: Some("current".into()),
        authority: Some("none".into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id,
        worktree_id,
        task_id,
        workstream_id,
        session_id: None,
        payload_json: Some(payload.canonical_json()?.into()),
        source_event_seq,
        projection_generation: PROJECTION_GENERATION,
    })
}

fn surface_row(
    id: SourceObservationId,
    surface: &EvidenceSurface,
    source_event_seq: u64,
) -> Result<ObjectRow, StoreError> {
    let (mut row, payload) = surface_row_parts(id, surface, source_event_seq);
    row.payload_json = Some(payload.canonical_json()?.into());
    Ok(row)
}

fn surface_row_parts(
    id: SourceObservationId,
    surface: &EvidenceSurface,
    source_event_seq: u64,
) -> (ObjectRow, JournalPayloadRef<'_>) {
    let repository_id = surface
        .repository_instance_id
        .map(|value| value.to_string());
    let worktree_id = surface.worktree_instance_id.map(|value| value.to_string());
    let task_id = surface.task_id.map(|value| value.to_string());
    let payload = JournalPayloadRef::Surface(surface);
    let row = ObjectRow {
        row_id: format!("projection:evidence_surface:{id}"),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Projection),
        object_family: None,
        object_kind: Some("evidence_surface".into()),
        object_id: None,
        current_revision_id: Some(id.to_string()),
        lifecycle: None,
        epistemic: Some("evidence".into()),
        authority: Some("none".into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id,
        worktree_id,
        task_id,
        workstream_id: None,
        session_id: None,
        payload_json: None,
        source_event_seq,
        projection_generation: PROJECTION_GENERATION,
    };
    (row, payload)
}

pub(crate) fn source_revision_key(
    instance: &SourceInstanceId,
    revision: &SourceRevision,
) -> String {
    let (instance, revision) = (instance.as_str(), revision.as_str());
    format!("{}:{instance}{}:{revision}", instance.len(), revision.len())
}

// Actual journal rows read and validated by one successful objects catch-up.
// The next mandatory projection worker may borrow the identical range during
// the same writer call; this is never retained in the writer or a cache.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct ProjectionJournalDelta {
    journal_epoch: u64,
    checkpoint: u64,
    rows: Vec<JournalRow>,
}

impl ProjectionJournalDelta {
    pub(crate) fn at_epoch(self, journal_epoch: u64) -> Option<Self> {
        (self.journal_epoch == journal_epoch).then_some(self)
    }

    pub(crate) fn frontier(&self) -> Option<u64> {
        self.rows.last().map(|row| row.seq)
    }

    pub(crate) fn rows_after(&self, checkpoint: u64) -> Option<&[JournalRow]> {
        (checkpoint == self.checkpoint).then_some(self.rows.as_slice())
    }

    #[cfg(test)]
    pub(crate) fn for_test(journal_epoch: u64, checkpoint: u64, rows: Vec<JournalRow>) -> Self {
        Self {
            journal_epoch,
            checkpoint,
            rows,
        }
    }
}

#[derive(Clone)]
pub struct ProjectionWorker {
    sqlite: SqliteHandle,
}

pub(crate) enum ProjectionOutput {
    Snapshot(ProjectionSnapshot),
    CurrentFacts(CurrentFacts),
}

/// The objects result of one closed capture successor that committed only this
/// command's changed rows instead of rematerializing every unchanged row. It
/// is explicitly not a complete `ProjectionSnapshot`.
pub(crate) struct CaptureObjectsUpdate {
    pub frontier: u64,
    pub base_frontier: u64,
    pub objects_epoch: u64,
    /// Complete runtime rows, decoded by the writer after L0002 succeeds, at
    /// the same failure boundary as the ordinary complete path.
    pub runtime_rows: Vec<ObjectRow>,
    /// The truly changed data rows (without the checkpoint) for L0002.
    pub changed_rows: Vec<ObjectRow>,
    pub delta: ProjectionJournalDelta,
}

impl ProjectionWorker {
    pub(crate) fn new(sqlite: SqliteHandle) -> Self {
        Self { sqlite }
    }

    pub async fn catch_up(&self) -> Result<ProjectionSnapshot, StoreError> {
        match self.catch_up_inner(false, None, None, None, false).await?.0 {
            ProjectionOutput::Snapshot(snapshot) => Ok(snapshot),
            ProjectionOutput::CurrentFacts(_) => Err(StoreError::StoreCorrupt),
        }
    }

    #[cfg(test)]
    pub(crate) async fn catch_up_validated(
        &self,
        // Old objects epoch/checkpoint and the confirmed committed journal frontier.
        validated_current: Option<(u64, u64, u64)>,
        appended_rows: Option<&[JournalRow]>,
    ) -> Result<(ProjectionSnapshot, u64, Option<ProjectionJournalDelta>), StoreError> {
        let (output, epoch, delta) = self
            .catch_up_inner(false, validated_current, appended_rows, None, false)
            .await?;
        match output {
            ProjectionOutput::Snapshot(snapshot) => Ok((snapshot, epoch, delta)),
            ProjectionOutput::CurrentFacts(_) => Err(StoreError::StoreCorrupt),
        }
    }

    pub(crate) async fn catch_up_validated_with_source_facts(
        &self,
        validated_current: Option<(u64, u64, u64)>,
        appended_rows: Option<&[JournalRow]>,
        source_facts: Option<&SourceFactsRef<'_>>,
    ) -> Result<(ProjectionSnapshot, u64, Option<ProjectionJournalDelta>), StoreError> {
        let (output, epoch, delta) = self
            .catch_up_inner(false, validated_current, appended_rows, source_facts, false)
            .await?;
        match output {
            ProjectionOutput::Snapshot(snapshot) => Ok((snapshot, epoch, delta)),
            ProjectionOutput::CurrentFacts(_) => Err(StoreError::StoreCorrupt),
        }
    }

    pub(crate) async fn catch_up_validated_current_facts(
        &self,
        validated_current: Option<(u64, u64, u64)>,
        appended_rows: Option<&[JournalRow]>,
        source_facts: Option<&SourceFactsRef<'_>>,
    ) -> Result<(CurrentFacts, u64, Option<ProjectionJournalDelta>), StoreError> {
        let (output, epoch, delta) = self
            .catch_up_inner(false, validated_current, appended_rows, source_facts, true)
            .await?;
        match output {
            ProjectionOutput::CurrentFacts(facts) => Ok((facts, epoch, delta)),
            ProjectionOutput::Snapshot(_) => Err(StoreError::StoreCorrupt),
        }
    }

    /// Try the closed capture successor path. `Ok(None)` means the retained
    /// single append is not eligible before any mutation; it is not an error
    /// and the caller must run the ordinary complete algorithm.
    pub(crate) async fn catch_up_capture_delta(
        &self,
        validated_current: (u64, u64, u64),
        appended_rows: &[JournalRow],
        source_facts: Option<&SourceFactsRef<'_>>,
    ) -> Result<Option<CaptureObjectsUpdate>, StoreError> {
        self.catch_up_capture_delta_inner(false, validated_current, appended_rows, source_facts)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn catch_up_capture_delta_with_fault(
        &self,
        validated_current: (u64, u64, u64),
        appended_rows: &[JournalRow],
    ) -> Result<Option<CaptureObjectsUpdate>, StoreError> {
        self.catch_up_capture_delta_inner(true, validated_current, appended_rows, None)
            .await
    }

    async fn catch_up_capture_delta_inner(
        &self,
        inject_before_commit_failure: bool,
        validated_current: (u64, u64, u64),
        appended_rows: &[JournalRow],
        source_facts: Option<&SourceFactsRef<'_>>,
    ) -> Result<Option<CaptureObjectsUpdate>, StoreError> {
        let (current, journal_epoch, current_epoch, checkpoint_frontier, committed_frontier) = {
            let mut state = self.sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            let stamp = state.stamp()?;
            let rows = if source_facts.is_some() {
                state.object_rows_without_source_facts()?
            } else {
                state.object_rows()?
            };
            (
                rows,
                stamp.journal_epoch,
                stamp.objects_epoch,
                stamp.object_checkpoint,
                stamp.frontier,
            )
        };
        let checkpoint = current
            .iter()
            .find(|row| row.row_id == OBJECTS_CHECKPOINT_ID)
            .ok_or(StoreError::StoreCorrupt)?;
        if checkpoint.source_event_seq != checkpoint_frontier {
            return Err(StoreError::StoreCorrupt);
        }
        // The writer's published old input and the actual persisted objects
        // must agree, and the command must end exactly at the physical
        // frontier confirmed by that append.
        let validated_frontier = Some(validated_current)
            .filter(|(epoch, checkpoint, _)| {
                *epoch == current_epoch && *checkpoint == checkpoint_frontier
            })
            .map(|(_, _, frontier)| frontier);
        if validated_frontier != Some(committed_frontier) {
            if source_facts.is_some() {
                return Err(StoreError::StoreCorrupt);
            }
            return Ok(None);
        }
        let frontier = committed_frontier;
        let delta = appended_rows.to_vec();
        validate_delta(checkpoint_frontier, frontier, &delta)?;
        let Some(payloads) = capture_delta_shape(&delta)? else {
            return Ok(None);
        };
        if current
            .iter()
            .any(|row| row.object_kind.as_deref() == Some(synthesis::WIKI_PROJECTION_KIND))
        {
            return Ok(None);
        }
        let mut state =
            ReducerState::decode_current_rows(&current, checkpoint_frontier, source_facts)?;
        // Restored deletion and scope-purge ledgers can still suppress rows;
        // only their absence lets this command's own rows be the whole delta.
        if state.deletions.events().next().is_some() || state.scope_purges.events().next().is_some()
        {
            return Ok(None);
        }
        let mut admission = state.admission_state(checkpoint_frontier)?;
        for batch in ordered_command_batches(&delta)? {
            admission = admission.apply_row_batch_owned(&batch)?;
            for row in &batch {
                apply_event(&mut state, row, &batch)?;
            }
            state.validate_evidence_relations()?;
        }
        state.validate_evidence_relations()?;
        let candidates = state.capture_delta_rows(&payloads)?;
        let current_by_id = current
            .iter()
            .map(|row| (row.row_id.as_str(), row))
            .collect::<BTreeMap<_, _>>();
        let changed_rows = candidates
            .into_iter()
            .filter(|row| current_by_id.get(row.row_id.as_str()).copied() != Some(row))
            .collect::<Vec<_>>();
        let mut committed_rows = changed_rows.clone();
        committed_rows.push(ObjectRow::checkpoint(frontier, PROJECTION_GENERATION));
        committed_rows.sort_by(|left, right| left.row_id.cmp(&right.row_id));
        if inject_before_commit_failure {
            return Err(StoreError::Projection);
        }
        self.commit_rows(&committed_rows, ObjectReconcile::default(), None)?;
        let committed_epoch = self
            .sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .objects_epoch();
        validate_ordinary_commit_version(current_epoch, committed_epoch)?;
        let runtime_rows = runtime_rows_with_upserts(current, &changed_rows);
        Ok(Some(CaptureObjectsUpdate {
            frontier,
            base_frontier: checkpoint_frontier,
            objects_epoch: committed_epoch,
            runtime_rows,
            changed_rows,
            delta: ProjectionJournalDelta {
                journal_epoch,
                checkpoint: checkpoint_frontier,
                rows: delta,
            },
        }))
    }

    async fn catch_up_inner(
        &self,
        inject_before_commit_failure: bool,
        validated_current: Option<(u64, u64, u64)>,
        appended_rows: Option<&[JournalRow]>,
        source_facts: Option<&SourceFactsRef<'_>>,
        return_current_facts: bool,
    ) -> Result<(ProjectionOutput, u64, Option<ProjectionJournalDelta>), StoreError> {
        let (current, journal_epoch, current_epoch, checkpoint_frontier, committed_frontier) = {
            let mut state = self.sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            let stamp = state.stamp()?;
            let rows = if source_facts.is_some() {
                state.object_rows_without_source_facts()?
            } else {
                state.object_rows()?
            };
            (
                rows,
                stamp.journal_epoch,
                stamp.objects_epoch,
                stamp.object_checkpoint,
                stamp.frontier,
            )
        };
        let checkpoint = current
            .iter()
            .find(|row| row.row_id == OBJECTS_CHECKPOINT_ID)
            .ok_or(StoreError::StoreCorrupt)?;
        if checkpoint.source_event_seq != checkpoint_frontier {
            return Err(StoreError::StoreCorrupt);
        }
        let validated_frontier = validated_current
            .filter(|(epoch, checkpoint, _)| {
                *epoch == current_epoch && *checkpoint == checkpoint_frontier
            })
            .map(|(_, _, frontier)| frontier);
        if source_facts.is_some() && validated_frontier.is_none() {
            return Err(StoreError::StoreCorrupt);
        }
        let journal_frontier = if let Some(frontier) = validated_frontier {
            // The writer bound its published admission state to this physical
            // stamp. The complete delta below must end at this exact frontier;
            // reserved sequence numbers are not used as evidence.
            frontier
        } else {
            committed_frontier
        };
        if checkpoint_frontier > journal_frontier {
            return Err(StoreError::StoreCorrupt);
        }
        if checkpoint_frontier == 0 && current.len() == 1 && journal_frontier > 0 {
            let expected = self.full_snapshot().await?;
            if expected.frontier != journal_frontier {
                return Err(StoreError::StoreCorrupt);
            }
            if inject_before_commit_failure {
                return Err(StoreError::Projection);
            }
            self.commit_rows(
                &expected.rows,
                ObjectReconcile {
                    recall: true,
                    core: true,
                    wiki: true,
                    procedure_effect: true,
                    all: true,
                },
                None,
            )?;
            let persisted = self
                .sqlite
                .lock()
                .map_err(|_| StoreError::StoreCorrupt)?
                .object_rows()?;
            if persisted != expected.rows {
                return Err(StoreError::Projection);
            }
            let committed_epoch = self
                .sqlite
                .lock()
                .map_err(|_| StoreError::StoreCorrupt)?
                .objects_epoch();
            let output = if return_current_facts {
                ProjectionOutput::CurrentFacts(CurrentFacts::from_full_snapshot(expected)?)
            } else {
                ProjectionOutput::Snapshot(expected)
            };
            return Ok((output, committed_epoch, None));
        }
        let mut state = if validated_frontier.is_some() {
            // The writer already validated this exact old input before its
            // append. Decode it fully, but do not regenerate the same old rows.
            // Delta admission and the resulting snapshot are still validated.
            ReducerState::decode_current_rows(&current, checkpoint_frontier, source_facts)?
        } else {
            ReducerState::from_current_rows(&current, checkpoint_frontier)?
        };
        let delta = if let Some(rows) = appended_rows.filter(|_| validated_frontier.is_some()) {
            // The exact typed delta acknowledged by the physical journal
            // commit, decoded through the same domain path as a persisted read.
            rows.to_vec()
        } else {
            self.sqlite
                .lock()
                .map_err(|_| StoreError::StoreCorrupt)?
                .rows_after(checkpoint_frontier)?
        };
        validate_delta(checkpoint_frontier, journal_frontier, &delta)?;
        if delta.is_empty() {
            let output = match (return_current_facts, source_facts) {
                (true, Some(facts)) => ProjectionOutput::CurrentFacts(
                    facts.current_facts_with_source_prefix(current, checkpoint_frontier)?,
                ),
                (true, None) => ProjectionOutput::CurrentFacts(CurrentFacts::from_full_snapshot(
                    ProjectionSnapshot {
                        frontier: checkpoint_frontier,
                        rows: current,
                    },
                )?),
                (false, Some(facts)) => ProjectionOutput::Snapshot(
                    facts.snapshot_with_source_prefix(current, checkpoint_frontier)?,
                ),
                (false, None) => ProjectionOutput::Snapshot(ProjectionSnapshot {
                    frontier: checkpoint_frontier,
                    rows: current,
                }),
            };
            return Ok((output, current_epoch, None));
        }
        let reconcile_core = delta.iter().any(|row| {
            matches!(
                row.event_type.as_str(),
                ATOM_RECORDED_EVENT_TYPE
                    | "core_membership_recorded_v1"
                    | "global_support_contract_recorded_v1"
                    | "global_support_validation_recorded_v1"
            )
        });
        let reconcile_recall = reconcile_core;
        let reconcile_wiki = reconcile_core;
        let reconcile_procedure_effect = delta.iter().any(|row| {
            matches!(
                row.event_type.as_str(),
                "procedure_usage_recorded_v1"
                    | "procedure_negative_evidence_recorded_v1"
                    | "procedure_negative_review_recorded_v1"
                    | "worktree_snapshot_recorded_v1"
            )
        });
        let reconcile_all = delta.iter().try_fold(false, |reconcile, row| {
            if row.event_type == "object_deletion_ledger_recorded_v1" {
                return Ok::<_, StoreError>(true);
            }
            if row.event_type != "scope_purge_progress_recorded_v1" {
                return Ok(reconcile);
            }
            let payload: JournalPayload =
                serde_json::from_str(&row.payload_json).map_err(|_| StoreError::StoreCorrupt)?;
            let JournalPayload::ScopePurgeProgressRecorded(progress) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            Ok(reconcile
                || progress.stage == ScopePurgeStage::Pending
                || row.algorithm_revision == crate::restore::LEDGER_REVISION)
        })?;
        let mut admission = state.admission_state(checkpoint_frontier)?;
        for batch in ordered_command_batches(&delta)? {
            admission = admission.apply_row_batch_owned(&batch)?;
            for row in &batch {
                apply_event(&mut state, row, &batch)?;
            }
            state.validate_evidence_relations()?;
        }
        let ordinary_upsert = !reconcile_all
            && !reconcile_recall
            && !reconcile_core
            && !reconcile_wiki
            && !reconcile_procedure_effect;
        let direct_facts = return_current_facts
            && !reconcile_all
            && source_facts.is_some_and(|facts| {
                state.can_emit_current_facts()
                    && state.preserves_source_prefix(facts, checkpoint_frontier)
            });
        if direct_facts {
            let mut facts = state.into_current_facts(journal_frontier)?;
            if ordinary_upsert {
                validate_ordinary_upsert_rows(&current, facts.other_rows())?;
            }
            let current_by_id = current
                .iter()
                .map(|row| (row.row_id.as_str(), row))
                .collect::<BTreeMap<_, _>>();
            let mut changed = incremental_changed_rows(
                facts.other_rows(),
                &current_by_id,
                reconcile_recall,
                reconcile_core,
                reconcile_wiki,
                reconcile_procedure_effect,
                None,
            );
            changed.extend(facts.source_rows_after(checkpoint_frontier)?);
            changed.sort_by(|left, right| left.row_id.cmp(&right.row_id));
            if inject_before_commit_failure {
                return Err(StoreError::Projection);
            }
            self.commit_rows(
                &changed,
                ObjectReconcile {
                    recall: reconcile_recall,
                    core: reconcile_core,
                    wiki: reconcile_wiki,
                    procedure_effect: reconcile_procedure_effect,
                    all: false,
                },
                Some(checkpoint_frontier),
            )?;
            let committed_epoch = self
                .sqlite
                .lock()
                .map_err(|_| StoreError::StoreCorrupt)?
                .objects_epoch();
            if ordinary_upsert {
                validate_ordinary_commit_version(current_epoch, committed_epoch)?;
            } else {
                let persisted = self
                    .sqlite
                    .lock()
                    .map_err(|_| StoreError::StoreCorrupt)?
                    .object_rows_without_source_facts()?;
                // Reconcile touches only non-source families. The old source
                // prefix is physically bound; compare all typed source members,
                // including new independently admitted values, without JSON.
                if persisted.as_slice() != facts.other_rows()
                    || !source_facts.is_some_and(|source| source.matches_current_sources(&facts))
                {
                    return Err(StoreError::Projection);
                }
                facts.other_rows = persisted;
            }
            return Ok((
                ProjectionOutput::CurrentFacts(facts),
                committed_epoch,
                Some(ProjectionJournalDelta {
                    journal_epoch,
                    checkpoint: checkpoint_frontier,
                    rows: delta,
                }),
            ));
        }

        let expected = state.into_snapshot(journal_frontier)?;
        if ordinary_upsert {
            validate_ordinary_upsert_rows(&current, &expected.rows)?;
        }
        let current_by_id = current
            .iter()
            .map(|row| (row.row_id.as_str(), row))
            .collect::<BTreeMap<_, _>>();
        let changed = (!reconcile_all).then(|| {
            incremental_changed_rows(
                &expected.rows,
                &current_by_id,
                reconcile_recall,
                reconcile_core,
                reconcile_wiki,
                reconcile_procedure_effect,
                source_facts
                    .filter(|_| ordinary_upsert)
                    .map(|_| checkpoint_frontier),
            )
        });
        if inject_before_commit_failure {
            return Err(StoreError::Projection);
        }
        // The rows, deletions and checkpoint land in one physical transaction;
        // a no-change commit leaves the family epoch untouched.
        self.commit_rows(
            changed.as_deref().unwrap_or(&expected.rows),
            ObjectReconcile {
                recall: reconcile_recall,
                core: reconcile_core,
                wiki: reconcile_wiki,
                procedure_effect: reconcile_procedure_effect,
                all: reconcile_all,
            },
            source_facts.map(|_| checkpoint_frontier),
        )?;
        let committed_epoch = self
            .sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .objects_epoch();
        if ordinary_upsert {
            validate_ordinary_commit_version(current_epoch, committed_epoch)?;
            // The validated current rows are retained or replaced by changed
            // rows; the same transaction wrote those rows and the checkpoint.
            let output = if return_current_facts {
                ProjectionOutput::CurrentFacts(CurrentFacts::from_full_snapshot(expected)?)
            } else {
                ProjectionOutput::Snapshot(expected)
            };
            return Ok((
                output,
                committed_epoch,
                Some(ProjectionJournalDelta {
                    journal_epoch,
                    checkpoint: checkpoint_frontier,
                    rows: delta,
                }),
            ));
        }
        let persisted_rows = {
            let state = self.sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            match source_facts {
                Some(_) => state.object_rows_without_source_facts()?,
                None => state.object_rows()?,
            }
        };
        let persisted_snapshot = match source_facts {
            Some(facts) => facts.snapshot_with_source_prefix(persisted_rows, expected.frontier)?,
            None => ProjectionSnapshot {
                frontier: expected.frontier,
                rows: persisted_rows,
            },
        };
        if persisted_snapshot.rows != expected.rows {
            return Err(StoreError::Projection);
        }
        let output = if return_current_facts {
            ProjectionOutput::CurrentFacts(CurrentFacts::from_full_snapshot(persisted_snapshot)?)
        } else {
            ProjectionOutput::Snapshot(persisted_snapshot)
        };
        Ok((
            output,
            committed_epoch,
            Some(ProjectionJournalDelta {
                journal_epoch,
                checkpoint: checkpoint_frontier,
                rows: delta,
            }),
        ))
    }

    #[cfg(test)]
    async fn catch_up_with_commit_fault(&self) -> Result<ProjectionSnapshot, StoreError> {
        match self.catch_up_inner(true, None, None, None, false).await?.0 {
            ProjectionOutput::Snapshot(snapshot) => Ok(snapshot),
            ProjectionOutput::CurrentFacts(_) => Err(StoreError::StoreCorrupt),
        }
    }

    pub async fn full_snapshot(&self) -> Result<ProjectionSnapshot, StoreError> {
        let rows = self
            .sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .rows()?;
        reduce_journal(&rows)
    }

    pub(crate) async fn rebuild_for_restore(&self) -> Result<ProjectionSnapshot, StoreError> {
        let expected = self.full_snapshot().await?;
        self.commit_rows(
            &expected.rows,
            ObjectReconcile {
                recall: true,
                core: true,
                wiki: true,
                procedure_effect: true,
                all: true,
            },
            None,
        )?;
        if self
            .sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .object_rows()?
            != expected.rows
        {
            return Err(StoreError::Projection);
        }
        Ok(expected)
    }

    pub async fn project_at_frontier(
        &self,
        frontier: u64,
    ) -> Result<ProjectionSnapshot, StoreError> {
        let rows = self
            .sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .rows_until(frontier)?;
        if frontier > rows.last().map_or(0, |row| row.seq) {
            return Err(StoreError::InvalidInput);
        }
        let end = rows.partition_point(|row| row.seq <= frontier);
        if frontier > 0 && rows.get(end.saturating_sub(1)).map(|row| row.seq) != Some(frontier) {
            return Err(StoreError::StoreCorrupt);
        }
        reduce_journal(&rows[..end])
    }

    fn commit_rows(
        &self,
        rows: &[ObjectRow],
        reconcile: ObjectReconcile,
        source_prefix_checkpoint: Option<u64>,
    ) -> Result<(), StoreError> {
        let checkpoint = rows
            .iter()
            .find(|row| row.row_id == OBJECTS_CHECKPOINT_ID)
            .ok_or(StoreError::StoreCorrupt)?;
        let mut sqlite = self.sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
        match source_prefix_checkpoint {
            Some(frontier) => {
                sqlite.commit_object_rows_with_source_prefix(rows, reconcile, checkpoint, frontier)
            }
            None => sqlite.commit_object_rows(rows, reconcile, checkpoint),
        }
    }
}

fn validate_ordinary_upsert_rows(
    current: &[ObjectRow],
    expected: &[ObjectRow],
) -> Result<(), StoreError> {
    if expected
        .windows(2)
        .any(|pair| pair[0].row_id >= pair[1].row_id)
    {
        return Err(StoreError::Projection);
    }
    // Both inputs are sorted. An upsert cannot remove an old row, so reject
    // any reducer result requiring deletion before touching the native table.
    let mut expected_rows = expected.iter().peekable();
    for row in current {
        while expected_rows
            .peek()
            .is_some_and(|next| next.row_id < row.row_id)
        {
            expected_rows.next();
        }
        if expected_rows.next().map(|next| &next.row_id) != Some(&row.row_id) {
            return Err(StoreError::Projection);
        }
    }
    Ok(())
}

fn validate_ordinary_commit_version(current: u64, committed: u64) -> Result<(), StoreError> {
    if current.checked_add(1) != Some(committed) {
        return Err(StoreError::Projection);
    }
    Ok(())
}

/// Recognize exactly the closed normal capture command: one explicit append
/// receipt, its matching observation, the same source/revision/sequence
/// watermark, at most one matching surface and only that observation's
/// capture dirty targets. Anything else is not eligible and must use the
/// ordinary complete algorithm before selection.
fn capture_delta_shape(rows: &[JournalRow]) -> Result<Option<Vec<JournalPayload>>, StoreError> {
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    if rows.iter().any(|row| row.command_id != first.command_id) {
        return Ok(None);
    }
    let mut receipt: Option<SourceReceipt> = None;
    let mut observation: Option<SourceObservation> = None;
    let mut watermark: Option<SourceIngestWatermark> = None;
    let mut surface: Option<EvidenceSurface> = None;
    let mut dirty_kinds = Vec::new();
    let mut payloads = Vec::with_capacity(rows.len());
    for row in rows {
        if row.algorithm_revision == crate::restore::LEDGER_REVISION {
            return Ok(None);
        }
        let payload = row.payload()?;
        match &payload {
            JournalPayload::SourceReceiptRecorded(value) => {
                if value.source_revision_mode != SourceRevisionMode::Append || receipt.is_some() {
                    return Ok(None);
                }
                receipt = Some(*value.clone());
            }
            JournalPayload::SourceObservationRecorded(value) => {
                if observation.is_some() {
                    return Ok(None);
                }
                observation = Some(*value.clone());
            }
            JournalPayload::SourceIngestWatermark(value) => {
                if watermark.is_some() {
                    return Ok(None);
                }
                watermark = Some(value.clone());
            }
            JournalPayload::EvidenceSurfaceRecorded(value) => {
                if surface.is_some() {
                    return Ok(None);
                }
                surface = Some(*value.clone());
            }
            JournalPayload::DirtyTarget(value) => {
                if !matches!(
                    value.target_kind,
                    DirtyTargetKind::EvidenceSurface
                        | DirtyTargetKind::PhysicalNormalization
                        | DirtyTargetKind::CaptureReconciliation
                ) || dirty_kinds.contains(&value.target_kind)
                {
                    return Ok(None);
                }
                dirty_kinds.push(value.target_kind);
            }
            _ => return Ok(None),
        }
        payloads.push(payload);
    }
    let (Some(receipt), Some(observation), Some(watermark)) = (receipt, observation, watermark)
    else {
        return Ok(None);
    };
    let observation_id = observation.source_observation_id.to_string();
    if receipt.source_observation_id != observation.source_observation_id
        || observation.source_receipt_ref != receipt.source_receipt_id
        || receipt.source_instance_id != observation.source_instance_id
        || receipt.source_revision != observation.source_revision
        || watermark.source_instance_id != receipt.source_instance_id
        || watermark.source_revision != receipt.source_revision
        || watermark.source_sequence != receipt.source_sequence
    {
        return Ok(None);
    }
    if surface.is_some_and(|surface| {
        surface.source_observation_revision_ref != observation.source_observation_id
    }) {
        return Ok(None);
    }
    for payload in &payloads {
        if let JournalPayload::DirtyTarget(value) = payload
            && value.target_id != observation_id
        {
            return Ok(None);
        }
    }
    Ok(Some(payloads))
}

/// Retain the complete runtime set without copying unrelated captured bytes.
/// Its fallible decode stays after L0002 in the writer, not in this merge.
fn runtime_rows_with_upserts(
    current: Vec<ObjectRow>,
    changed_rows: &[ObjectRow],
) -> Vec<ObjectRow> {
    let mut rows = current
        .into_iter()
        .filter(|row| row.row_class == Some(ObjectRowClass::Runtime))
        .map(|row| (row.row_id.clone(), row))
        .collect::<BTreeMap<_, _>>();
    for row in changed_rows
        .iter()
        .filter(|row| row.row_class == Some(ObjectRowClass::Runtime))
    {
        rows.insert(row.row_id.clone(), row.clone());
    }
    rows.into_values().collect()
}

fn incremental_changed_rows(
    expected: &[ObjectRow],
    current_by_id: &BTreeMap<&str, &ObjectRow>,
    reconcile_recall: bool,
    reconcile_core: bool,
    reconcile_wiki: bool,
    reconcile_procedure_effect: bool,
    source_prefix_checkpoint: Option<u64>,
) -> Vec<ObjectRow> {
    expected
        .iter()
        .filter(|row| {
            !source_prefix_checkpoint.is_some_and(|frontier| {
                row.source_event_seq <= frontier
                    && matches!(
                        row.object_kind.as_deref(),
                        Some("source_receipt" | "source_observation" | "evidence_surface")
                    )
            })
        })
        .filter(|row| {
            row.row_id == OBJECTS_CHECKPOINT_ID
                || reconcile_recall
                    && row.object_kind.as_deref()
                        == Some(recall_projection::RECALL_TRIGGER_INDEX_KIND)
                || reconcile_core
                    && row.object_kind.as_deref() == Some(scenario_core::CORE_PROJECTION_KIND)
                || reconcile_wiki
                    && row.object_kind.as_deref() == Some(synthesis::WIKI_PROJECTION_KIND)
                || reconcile_procedure_effect
                    && row.object_kind.as_deref() == Some("procedure_context_effect")
                || current_by_id.get(row.row_id.as_str()).copied() != Some(*row)
        })
        .cloned()
        .collect()
}

pub(crate) fn validate_delta(
    checkpoint_frontier: u64,
    journal_frontier: u64,
    rows: &[JournalRow],
) -> Result<(), StoreError> {
    if rows.is_empty() {
        return if checkpoint_frontier == journal_frontier {
            Ok(())
        } else {
            Err(StoreError::StoreCorrupt)
        };
    }
    if checkpoint_frontier >= journal_frontier
        || rows
            .first()
            .is_none_or(|row| row.seq <= checkpoint_frontier)
        || rows.last().is_none_or(|row| row.seq != journal_frontier)
        || rows.windows(2).any(|pair| pair[0].seq >= pair[1].seq)
    {
        return Err(StoreError::StoreCorrupt);
    }
    validate_journal_rows(rows)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use evertrace_domain::{
        evidence::{
            CaptureCompleteness, CaptureGapMarkerEvidence, CaptureOutageInterval,
            CaptureOutagePositiveSource, ContentTrust, CorrelationAdmission, CorrelationStrength,
            EvidenceByteRange, EvidenceSourceKind, HostCorrelationEvidence, IdentityStrength,
            NormalizationState, ObservationRole, OperationKind, PairingState,
            ReconciliationProvenance, SourceArchiveMode, SourceInstanceId, SourceObservation,
            SourceReceipt, SourceRecordIdentity, SourceRevision, SourceRevisionMode, SourceRole,
        },
        ids::{
            AttemptId, CaptureOutageIntervalId, CasId, CommandId, CompetingAttemptGroupId,
            ExecutionLaneId, ExperimentRunId, HostOccurrenceId, IntegrationEventId, JobId,
            OperationId, ResultEvidenceId, SourceObservationId, SourceReceiptId, TaskId,
            WorkstreamId, WorktreeId, WorktreeSnapshotId,
        },
        repository::{
            FilesystemIdentity, GitObjectFormat, GitRegistrationState, IntegrationKind,
            LineageAssessment, PathObservation, WorktreeKind, WorktreeLifecycle,
        },
        semantic::{MetricValue, ParserReceipt, VerifierReceipt},
        work::{
            AdmissionFailureObservability, AttemptAdoptionStatus, AttemptBindingStatus,
            AttemptExecutionStatus, AttemptLifecycleStatus, AttemptOutcomeState,
            AttemptVerification, ComparisonExecutionBinding, CompetingConflictKind,
            CompetingResolutionStatus, ContractField, LaneLifecycleEvidence, LivenessState,
            MetricDirection, MultiCasMetricPolicy, PrimaryWorkBinding, RunContractValidity,
            RunExecutionStatus, RunObservability, RunOrigin, SeedPolicy, StrategyContract,
            VariableDeclaration,
        },
    };

    use super::*;
    use crate::{
        command::{
            DirtyTargetKind, JobBudget, JobLease, JobTerminalAudit, JobTerminalOutcome,
            JobTerminalReason, JournalCommand, JournalEventDraft, MigrationApplied,
            PreparedCommand, SourceCloseRange, prepare_command,
        },
        journal::rows_for_append,
        writer::JournalWriter,
    };

    #[test]
    fn import_purge_source_fence_uses_instances_across_revisions() {
        let source = "session-rollout:thread:019d0000-0000-7000-8000-000000000029";
        let closure = RepositoryClosureKeys {
            session_ids: ["thread".to_owned(), source.to_owned()]
                .into_iter()
                .collect(),
            ..RepositoryClosureKeys::default()
        };
        assert!(closure.imports_source(&SourceInstanceId::parse("codex-session:thread").unwrap()));
        assert!(closure.imports_source(&SourceInstanceId::parse(source).unwrap()));
        assert!(!closure.imports_source(&SourceInstanceId::parse("thread").unwrap()));
        assert!(!closure.imports_source(&SourceInstanceId::parse("codex-session:other").unwrap()));
    }

    #[test]
    fn import_current_is_source_local_and_selection_wraps_at_actual_cursor() {
        let mut state = JournalAdmissionState::default();
        for index in 0..40 {
            let source = format!("session-{index:02}");
            let current: crate::SessionImportCurrent = serde_json::from_value(serde_json::json!({
                "session_id":source, "revision":1, "access_decision":"approved",
                "body_state":"queued", "source_event_seq":1,
                "metadata": {
                    "source_path":"2026/08/30/rollout-test.jsonl", "source_format":"codex_rollout_jsonl_v1",
                    "started_at_us":null,"ended_at_us":null,"host":null,"model_profile":null,
                    "workspace_hint":null,"repository_hint":null,"worktree_hint":null,
                    "workspace_resolution_kind":"non_repository","resolved_repository_instance_id":null,
                    "resolved_worktree_instance_id":null,"file_size":100,"file_mtime_us":1,
                    "source_fingerprint":"a".repeat(64),"source_revision":"a".repeat(64),
                    "parser_version":1,"metadata_state":"indexed"
                }
            })).unwrap();
            state.session_imports.insert(source.clone(), current);
            state
                .apply_payload(
                    JournalPayload::JobState(DurableJob {
                        job_id: JobId::new_v7(),
                        idempotency_key: format!("session_import:{source}"),
                        target_revision: "a".repeat(64),
                        target_watermark: 0,
                        target_generation: 1,
                        kind: "session_import_v1".into(),
                        algorithm_revision: "session_import_v1".into(),
                        model_id: None,
                        priority: 0,
                        state: JobStatus::Queued,
                        attempt: 0,
                        backoff_until_us: None,
                        config_hash: [28; 32],
                        budget: JobBudget {
                            max_items: 16,
                            max_bytes: Some(65536),
                            max_input_tokens: None,
                            max_output_tokens: None,
                            max_calls: None,
                            max_wall_time_ms: 250,
                        },
                        terminal: None,
                        lease_until_us: None,
                    }),
                    1,
                )
                .unwrap();
        }
        let before = state
            .session_import_context(900, "session-00")
            .unwrap()
            .unwrap();
        // Ordinary source watermarks need no import-only auxiliary index.
        for index in 0..256 {
            state
                .apply_payload(
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: SourceInstanceId::parse(format!(
                            "unrelated-source-{index}"
                        ))
                        .unwrap(),
                        source_revision: SourceRevision::parse("revision-1").unwrap(),
                        source_sequence: 1,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    1,
                )
                .unwrap();
        }
        assert!(state.source_watermarks.is_empty());
        assert_eq!(
            state
                .session_import_context(900, "session-00")
                .unwrap()
                .unwrap(),
            before
        );
        let first = state.session_import_contexts(900, None, 32).unwrap();
        assert!(first.has_more);
        assert_eq!(
            first.contexts.last().unwrap().current.source_key(),
            "session-31"
        );
        let next = state
            .session_import_contexts(900, Some("session-31"), 32)
            .unwrap();
        assert_eq!(next.contexts[0].current.source_key(), "session-32");
        assert!(
            next.contexts
                .iter()
                .any(|value| value.current.source_key() == "session-39")
        );
        let interrupted = state
            .session_import_contexts(900, Some("session-00"), 32)
            .unwrap();
        assert_eq!(interrupted.contexts[0].current.source_key(), "session-01");
        assert_eq!(interrupted.contexts[0].frontier, 900);
    }

    fn split_test_current(
        record_start: Option<u64>,
        closed: bool,
        with_origin: bool,
    ) -> crate::SessionImportCurrent {
        let mut metadata = serde_json::from_value::<crate::SessionMetadata>(serde_json::json!({
            "source_path":"session.jsonl", "source_format":"codex_rollout_jsonl_v1",
            "workspace_resolution_kind":"non_repository", "resolved_repository_instance_id":null,
            "resolved_worktree_instance_id":null, "file_size":20, "file_mtime_us":1,
            "source_fingerprint":"1".repeat(64), "source_revision":"revision-a",
            "parser_version":1, "metadata_state":"indexed"
        }))
        .unwrap();
        if with_origin {
            metadata.repository_read_restrictions = Some(Vec::new());
            metadata.prospective_origin = Some(crate::ProspectiveSourceOrigin {
                snapshot_ref: WorktreeSnapshotId::new_v7(),
                observed_end: 5,
                record_start,
                closed,
            });
        }
        crate::SessionImportCurrent {
            session_id: "session-a".into(),
            source_instance_id: None,
            revision: 1,
            metadata,
            access_decision: None,
            body_state: crate::SessionBodyState::NotImported,
            source_event_seq: 1,
        }
    }

    fn split_test_receipt(start: u64, end: u64) -> SourceReceipt {
        let (repository, worktree) = r105_repository_and_worktree();
        let (mut receipt, _, _) = r105_capture("split-session", end, &repository, &worktree, false);
        let source = SourceInstanceId::parse("codex-session:session-a").unwrap();
        let revision = SourceRevision::parse("revision-a").unwrap();
        let record = SourceRecordIdentity::parse(format!("split-session-{start}-{end}")).unwrap();
        receipt.source_instance_id = source.clone();
        receipt.source_revision = revision.clone();
        receipt.source_record_identity = record.clone();
        receipt.source_sequence = end;
        receipt.source_sequence_origin = Some(0);
        receipt.source_byte_range = Some(EvidenceByteRange { start, end });
        receipt.source_receipt_id =
            evertrace_domain::evidence::source_receipt_id(&source, &revision, &record).unwrap();
        receipt.source_observation_id =
            evertrace_domain::evidence::source_observation_id(&source, &revision, &record).unwrap();
        receipt.validate().unwrap();
        receipt
    }

    fn split_test_observation(receipt: &SourceReceipt) -> SourceObservation {
        let (repository, worktree) = r105_repository_and_worktree();
        let (_, mut observation, _) = r105_capture(
            "split-session",
            receipt.source_sequence,
            &repository,
            &worktree,
            false,
        );
        observation.source_instance_id = receipt.source_instance_id.clone();
        observation.source_revision = receipt.source_revision.clone();
        observation.source_record_identity = receipt.source_record_identity.clone();
        observation.source_observation_id = receipt.source_observation_id;
        observation.source_receipt_ref = receipt.source_receipt_id;
        observation.validate().unwrap();
        observation
    }

    fn split_test_command(
        receipt: &SourceReceipt,
        observation: &SourceObservation,
        watermark: &SourceIngestWatermark,
    ) -> JournalCommand {
        let observation_id = observation.source_observation_id.to_string();
        r105_command(
            2,
            vec![
                JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
                JournalPayload::SourceObservationRecorded(Box::new(observation.clone())),
                JournalPayload::SourceIngestWatermark(watermark.clone()),
                JournalPayload::DirtyTarget(crate::command::DirtyTarget {
                    target_kind: DirtyTargetKind::EvidenceSurface,
                    target_id: observation_id.clone(),
                    algorithm_revision: "r479-test-v1".into(),
                    source_watermark: receipt.source_sequence,
                }),
                JournalPayload::DirtyTarget(crate::command::DirtyTarget {
                    target_kind: DirtyTargetKind::PhysicalNormalization,
                    target_id: observation_id,
                    algorithm_revision: "r479-test-v1".into(),
                    source_watermark: receipt.source_sequence,
                }),
            ],
        )
    }

    fn split_test_watermark(
        source_sequence: u64,
        fence_byte: u64,
        through_byte: u64,
        prefix_digest: Option<String>,
        confirmed_prefix_digest: Option<String>,
    ) -> SourceIngestWatermark {
        SourceIngestWatermark {
            source_instance_id: SourceInstanceId::parse("codex-session:session-a").unwrap(),
            source_revision: SourceRevision::parse("revision-a").unwrap(),
            source_sequence,
            confirmed_prefix_digest,
            earlier_prefix: Some(crate::command::SourceImportEarlierPrefix {
                fence_byte,
                through_byte,
                digest: prefix_digest,
            }),
        }
    }

    #[test]
    fn prospective_origin_admission_uses_exact_snapshot_and_rejects_ingested_revision() {
        let (repository, worktree) = r105_repository_and_worktree();
        let repository_id = repository.repository_id;
        let worktree_id = worktree.worktree_instance_id;
        let snapshot = evertrace_domain::repository::WorktreeSnapshot {
            worktree_snapshot_id: WorktreeSnapshotId::new_v7(),
            worktree_instance_id: worktree.worktree_instance_id,
            head_oid: None,
            tree_oid: None,
            branch_ref: None,
            detached_head: false,
            tracked_diff_digest: None,
            index_digest: None,
            untracked_manifest_digest: None,
            relevant_anchor_digests: vec![],
            dependency_fingerprints: vec![],
            toolchain_fingerprint: None,
            git_operation: evertrace_domain::repository::GitOperation::None,
            captured_at_us: 1,
            evidence_refs: vec![],
            capture_status: evertrace_domain::repository::SnapshotCaptureStatus::Unavailable,
            omission_reasons: vec![],
        };
        let snapshots = BTreeMap::from([(snapshot.worktree_snapshot_id, (snapshot.clone(), 3))]);
        let worktrees = BTreeMap::from([(worktree.worktree_instance_id, (worktree.clone(), 2))]);
        let repositories = BTreeMap::from([(repository.repository_id, (repository.clone(), 1))]);
        let mut metadata = split_test_current(Some(5), false, true).metadata;
        metadata.workspace_hint = Some(repository.current_path.clone());
        metadata.repository_read_restrictions = Some(vec![repository.repository_id]);
        metadata.prospective_origin.as_mut().unwrap().snapshot_ref = snapshot.worktree_snapshot_id;
        assert_eq!(
            validate_prospective_origin_context(&metadata, &snapshots, &worktrees, &repositories,),
            Ok(())
        );
        let mut invalid = metadata.clone();
        invalid.repository_read_restrictions = Some(Vec::new());
        assert_eq!(
            validate_prospective_origin_context(&invalid, &snapshots, &worktrees, &repositories,),
            Err(StoreError::InvalidInput)
        );
        let mut invalid = metadata.clone();
        invalid.workspace_hint = Some("/outside".into());
        assert_eq!(
            validate_prospective_origin_context(&invalid, &snapshots, &worktrees, &repositories,),
            Err(StoreError::InvalidInput)
        );

        let mut removed = worktree.clone();
        removed.worktree_revision += 1;
        removed.predecessor_revision = Some(worktree.worktree_revision);
        removed.lifecycle = evertrace_domain::repository::WorktreeLifecycle::Removed;
        removed.current_path = None;
        removed.terminal_event_ref = Some("removed-worktree".into());
        removed.validate().unwrap();
        let removed_worktrees = BTreeMap::from([(removed.worktree_instance_id, (removed, 5))]);
        assert_eq!(
            validate_prospective_origin_context(
                &metadata,
                &snapshots,
                &removed_worktrees,
                &repositories
            ),
            Ok(())
        );

        let mut baseline = JournalAdmissionState::default();
        baseline
            .repositories
            .insert(repository.repository_id, (repository, 1));
        baseline
            .worktrees
            .insert(worktree.worktree_instance_id, (worktree, 2));
        baseline
            .worktree_snapshots
            .insert(snapshot.worktree_snapshot_id, (snapshot, 3));
        baseline
            .session_imports
            .insert("session-a".into(), split_test_current(None, false, false));
        let event = crate::SessionImportEvent {
            session_id: "session-a".into(),
            source_instance_id: None,
            revision: 2,
            predecessor_revision: Some(1),
            occurred_at_us: 4,
            event: crate::SessionImportEventKind::MetadataObserved {
                metadata: Box::new(metadata),
            },
        };
        let mut race_winner = baseline.clone();
        race_winner
            .apply_payload(
                JournalPayload::SessionImportEventRecorded(Box::new(event.clone())),
                4,
            )
            .unwrap();
        let observed = &race_winner.session_imports["session-a"];
        assert_eq!(observed.metadata.resolved_repository_instance_id, None);
        assert_eq!(observed.metadata.resolved_worktree_instance_id, None);
        assert!(observed.metadata.prospective_origin.is_some());

        let suffix_receipt = split_test_receipt(5, 8);
        let mut suffix = split_test_watermark(8, 5, 0, None, None);
        suffix.confirmed_prefix_digest = Some(
            session_import_prefix_digest(
                &suffix,
                suffix_receipt.source_byte_range.as_ref().unwrap(),
                None,
                &suffix_receipt.cas_ref,
            )
            .unwrap(),
        );
        let history_receipt = split_test_receipt(0, 2);
        let mut history = split_test_watermark(5, 5, 2, None, None);
        history.earlier_prefix.as_mut().unwrap().digest = Some(
            session_import_prefix_digest(
                &history,
                history_receipt.source_byte_range.as_ref().unwrap(),
                None,
                &history_receipt.cas_ref,
            )
            .unwrap(),
        );
        for (mut receipt, watermark) in [(suffix_receipt, suffix), (history_receipt, history)] {
            let historical_prefix = receipt.source_byte_range.as_ref().unwrap().start == 0;
            let mut input = race_winner.clone();
            receipt.repository_instance_id = (!historical_prefix).then_some(repository_id);
            receipt.worktree_instance_id = (!historical_prefix).then_some(worktree_id);
            receipt.validate().unwrap();
            let observation = split_test_observation(&receipt);
            let command = split_test_command(&receipt, &observation, &watermark);
            let prepared = prepare_command(&command).unwrap();
            let rows = rows_for_append(&prepared, 6, 0).unwrap();
            let command_rows = rows.iter().collect::<Vec<_>>();

            if historical_prefix {
                assert!(input.clone().apply_row_batch(&command_rows).is_err());
                input
                    .apply_payload(
                        JournalPayload::SessionImportEventRecorded(Box::new(
                            crate::SessionImportEvent {
                                session_id: "session-a".into(),
                                source_instance_id: None,
                                revision: 3,
                                predecessor_revision: Some(2),
                                occurred_at_us: 5,
                                event: crate::SessionImportEventKind::AccessDecision {
                                    decision: crate::SessionAccessDecision::Approved,
                                    local_request_ref: evertrace_domain::ids::RequestId::new_v7(),
                                    provenance_refs: vec!["local_cli:approve-prefix".into()],
                                },
                            },
                        )),
                        5,
                    )
                    .unwrap();
                let mut forged = receipt.clone();
                forged.repository_instance_id = Some(repository_id);
                forged.worktree_instance_id = Some(worktree_id);
                assert!(
                    validate_split_receipt_scope(
                        &watermark,
                        Some(&forged),
                        input.session_imports.get("session-a"),
                        &input.worktree_snapshots,
                        &input.worktrees
                    )
                    .is_err()
                );
            }
            let admitted = input.clone().apply_row_batch(&command_rows).unwrap();
            assert_eq!(
                admitted.source_watermarks["codex-session:session-a"].revisions
                    [&watermark.source_revision],
                watermark
            );

            let mut replay = ReducerState {
                repositories: input.repositories.clone(),
                worktrees: input.worktrees.clone(),
                worktree_snapshots: input.worktree_snapshots.clone(),
                session_imports: input.session_imports.clone(),
                ..ReducerState::default()
            };
            for row in &rows {
                apply_event(&mut replay, row, &command_rows).unwrap();
            }
            replay.validate_evidence_relations().unwrap();
            assert_eq!(
                replay.source_watermarks[&watermark.stable_key()].0,
                watermark
            );
        }

        let source = SourceInstanceId::parse("codex-session:session-a").unwrap();
        let revision = SourceRevision::parse("revision-a").unwrap();
        let mut watermarked = baseline.clone();
        record_source_watermark(
            &mut watermarked.source_watermarks,
            SourceIngestWatermark {
                source_instance_id: source.clone(),
                source_revision: revision.clone(),
                source_sequence: 1,
                confirmed_prefix_digest: Some("1".repeat(64)),
                earlier_prefix: None,
            },
        );
        assert!(
            watermarked
                .apply_payload(
                    JournalPayload::SessionImportEventRecorded(Box::new(event.clone())),
                    4,
                )
                .is_err()
        );
        let mut receipted = baseline;
        receipted.source_ranges.insert(
            source_revision_ref(&source, &revision),
            KnownSourceRange {
                sequences: [1].into_iter().collect(),
                receipt_ids: BTreeMap::new(),
                sequence_origin: Some(0),
                close_watermark: None,
                eligible_event_manifest_refs: BTreeSet::new(),
            },
        );
        assert!(
            receipted
                .apply_payload(
                    JournalPayload::SessionImportEventRecorded(Box::new(event)),
                    4,
                )
                .is_err()
        );
    }

    #[test]
    fn split_session_watermark_advances_one_contiguous_leg() {
        let current = split_test_current(Some(5), false, true);
        let suffix_receipt = split_test_receipt(5, 8);
        let mut suffix = split_test_watermark(8, 5, 0, None, None);
        suffix.confirmed_prefix_digest = Some(
            session_import_prefix_digest(
                &suffix,
                suffix_receipt.source_byte_range.as_ref().unwrap(),
                None,
                &suffix_receipt.cas_ref,
            )
            .unwrap(),
        );
        assert_eq!(
            validate_source_ingest_watermark_transition(
                None,
                &suffix,
                Some(&suffix_receipt),
                Some(&current),
            ),
            Ok(())
        );
        assert_eq!(
            validate_source_ingest_watermark_transition(None, &suffix, None, Some(&current)),
            Err(StoreError::StoreCorrupt)
        );

        let prefix_receipt = split_test_receipt(0, 2);
        let prefix_digest = session_import_prefix_digest(
            &suffix,
            prefix_receipt.source_byte_range.as_ref().unwrap(),
            None,
            &prefix_receipt.cas_ref,
        )
        .unwrap();
        let after_prefix = split_test_watermark(
            8,
            5,
            2,
            Some(prefix_digest.clone()),
            suffix.confirmed_prefix_digest.clone(),
        );
        assert_eq!(
            validate_source_ingest_watermark_transition(
                Some(&suffix),
                &after_prefix,
                Some(&prefix_receipt),
                Some(&current),
            ),
            Ok(())
        );

        let prefix_advance = split_test_receipt(2, 3);
        let next_prefix_digest = session_import_prefix_digest(
            &after_prefix,
            prefix_advance.source_byte_range.as_ref().unwrap(),
            Some(prefix_digest.clone()),
            &prefix_advance.cas_ref,
        )
        .unwrap();
        let after_second_prefix = split_test_watermark(
            8,
            5,
            3,
            Some(next_prefix_digest),
            suffix.confirmed_prefix_digest.clone(),
        );
        assert_eq!(
            validate_source_ingest_watermark_transition(
                Some(&after_prefix),
                &after_second_prefix,
                Some(&prefix_advance),
                Some(&current),
            ),
            Ok(())
        );

        let forged_previous = "2".repeat(64);
        let forged_next_digest = session_import_prefix_digest(
            &after_prefix,
            prefix_advance.source_byte_range.as_ref().unwrap(),
            Some(forged_previous),
            &prefix_advance.cas_ref,
        )
        .unwrap();
        let forged = split_test_watermark(
            8,
            5,
            3,
            Some(forged_next_digest),
            suffix.confirmed_prefix_digest.clone(),
        );
        assert_eq!(
            validate_source_ingest_watermark_transition(
                Some(&after_prefix),
                &forged,
                Some(&prefix_advance),
                Some(&current),
            ),
            Err(StoreError::StoreCorrupt)
        );

        let suffix_gap = split_test_receipt(9, 10);
        let mut gap = split_test_watermark(10, 5, 2, Some(prefix_digest.clone()), None);
        gap.confirmed_prefix_digest = Some(
            session_import_prefix_digest(
                &gap,
                suffix_gap.source_byte_range.as_ref().unwrap(),
                suffix.confirmed_prefix_digest.clone(),
                &suffix_gap.cas_ref,
            )
            .unwrap(),
        );
        assert_eq!(
            validate_source_ingest_watermark_transition(
                Some(&after_prefix),
                &gap,
                Some(&suffix_gap),
                Some(&current),
            ),
            Err(StoreError::StoreCorrupt)
        );

        let suffix_next = split_test_receipt(8, 10);
        let mut after_suffix = split_test_watermark(10, 5, 2, Some(prefix_digest.clone()), None);
        after_suffix.confirmed_prefix_digest = Some(
            session_import_prefix_digest(
                &after_suffix,
                suffix_next.source_byte_range.as_ref().unwrap(),
                suffix.confirmed_prefix_digest.clone(),
                &suffix_next.cas_ref,
            )
            .unwrap(),
        );
        assert_eq!(
            validate_source_ingest_watermark_transition(
                Some(&after_prefix),
                &after_suffix,
                Some(&suffix_next),
                Some(&current),
            ),
            Ok(())
        );
        let both_legs = split_test_watermark(10, 5, 3, Some("3".repeat(64)), Some("4".repeat(64)));
        assert_eq!(
            validate_source_ingest_watermark_transition(
                Some(&after_prefix),
                &both_legs,
                Some(&suffix_next),
                Some(&current),
            ),
            Err(StoreError::StoreCorrupt)
        );
        let mut cleared = split_test_watermark(10, 5, 0, None, Some("4".repeat(64)));
        cleared.confirmed_prefix_digest = Some(
            session_import_prefix_digest(
                &cleared,
                suffix_next.source_byte_range.as_ref().unwrap(),
                suffix.confirmed_prefix_digest.clone(),
                &suffix_next.cas_ref,
            )
            .unwrap(),
        );
        assert_eq!(
            validate_source_ingest_watermark_transition(
                Some(&after_prefix),
                &cleared,
                Some(&suffix_next),
                Some(&current),
            ),
            Err(StoreError::StoreCorrupt)
        );

        let empty_checkpoint = split_test_watermark(5, 5, 0, None, None);
        assert_eq!(
            validate_source_ingest_watermark_transition(
                None,
                &empty_checkpoint,
                None,
                Some(&current),
            ),
            Err(StoreError::StoreCorrupt)
        );
        let unresolved = split_test_current(None, false, true);
        assert_eq!(
            validate_source_ingest_watermark_transition(
                None,
                &suffix,
                Some(&suffix_receipt),
                Some(&unresolved),
            ),
            Err(StoreError::StoreCorrupt)
        );
        let closed = split_test_current(Some(5), true, true);
        assert!(
            closed
                .import_scope(
                    suffix_receipt.source_byte_range.as_ref().unwrap(),
                    None,
                    None
                )
                .is_err()
        );

        let history_first = split_test_receipt(0, 2);
        let mut first_history = split_test_watermark(5, 5, 2, None, None);
        first_history.earlier_prefix.as_mut().unwrap().digest = Some(
            session_import_prefix_digest(
                &first_history,
                history_first.source_byte_range.as_ref().unwrap(),
                None,
                &history_first.cas_ref,
            )
            .unwrap(),
        );
        assert_eq!(
            validate_source_ingest_watermark_transition(
                None,
                &first_history,
                Some(&history_first),
                Some(&current),
            ),
            Ok(())
        );

        let legacy = split_test_current(None, false, false);
        let legacy_receipt = split_test_receipt(0, 1);
        let mut legacy_watermark = SourceIngestWatermark {
            source_instance_id: legacy_receipt.source_instance_id.clone(),
            source_revision: legacy_receipt.source_revision.clone(),
            source_sequence: 1,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        };
        legacy_watermark.confirmed_prefix_digest = Some(
            session_import_prefix_digest(
                &legacy_watermark,
                legacy_receipt.source_byte_range.as_ref().unwrap(),
                None,
                &legacy_receipt.cas_ref,
            )
            .unwrap(),
        );
        assert_eq!(
            validate_source_ingest_watermark_transition(
                None,
                &legacy_watermark,
                Some(&legacy_receipt),
                Some(&legacy),
            ),
            Ok(())
        );
    }

    #[test]
    fn identical_split_watermark_without_receipt_is_idempotent() {
        let watermark = split_test_watermark(8, 5, 0, None, Some("1".repeat(64)));
        let mut state = ReducerState::default();
        state
            .source_watermarks
            .insert(watermark.stable_key(), (watermark.clone(), 1));
        state
            .session_imports
            .insert("session-a".into(), split_test_current(None, false, false));
        let session_event = |revision| {
            JournalPayload::SessionImportEventRecorded(Box::new(crate::SessionImportEvent {
                session_id: "session-a".into(),
                source_instance_id: None,
                revision,
                predecessor_revision: revision.checked_sub(1),
                occurred_at_us: i64::try_from(revision).unwrap(),
                event: crate::SessionImportEventKind::BodyStateAdvanced {
                    body_state: crate::SessionBodyState::BlockedScopeUnresolved,
                    reason: crate::BodyStateReason::ScopeUnresolved,
                },
            }))
        };

        let command = r105_command(
            2,
            vec![
                JournalPayload::SourceIngestWatermark(watermark.clone()),
                session_event(2),
            ],
        );
        let prepared = prepare_command(&command).unwrap();
        let rows = rows_for_append(&prepared, 2, 0).unwrap();
        let command_rows = rows.iter().collect::<Vec<_>>();
        for row in &rows {
            apply_event(&mut state, row, &command_rows).unwrap();
        }
        assert_eq!(state.source_watermarks[&watermark.stable_key()].1, 1);

        let mut invented = watermark;
        let prefix = invented.earlier_prefix.as_mut().unwrap();
        prefix.through_byte = 1;
        prefix.digest = Some("2".repeat(64));
        let command = r105_command(
            3,
            vec![
                JournalPayload::SourceIngestWatermark(invented),
                session_event(3),
            ],
        );
        let prepared = prepare_command(&command).unwrap();
        let rows = rows_for_append(&prepared, 3, 0).unwrap();
        let command_rows = rows.iter().collect::<Vec<_>>();
        let mut unchanged = state.clone();
        assert_eq!(
            apply_event(&mut unchanged, &rows[0], &command_rows),
            Err(StoreError::StoreCorrupt)
        );
        assert_eq!(state.source_watermarks.len(), 1);
    }

    #[test]
    fn session_prefix_digest_is_required_only_for_codex_sources() {
        let codex = SourceIngestWatermark {
            source_instance_id: SourceInstanceId::parse("codex-session:session-a").unwrap(),
            source_revision: SourceRevision::parse("revision-a").unwrap(),
            source_sequence: 1,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        };
        let old_bytes = serde_json::to_vec(&codex).unwrap();
        assert!(!String::from_utf8_lossy(&old_bytes).contains("earlier_prefix"));
        let decoded: SourceIngestWatermark = serde_json::from_slice(&old_bytes).unwrap();
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), old_bytes);
        assert_eq!(
            validate_confirmed_session_prefix(&codex),
            Err(StoreError::StoreCorrupt)
        );
        let valid_split = split_test_watermark(8, 5, 0, None, Some("1".repeat(64)));
        assert!(
            JournalPayload::SourceIngestWatermark(valid_split.clone())
                .validate()
                .is_ok()
        );
        let mut empty_prefix_with_digest = valid_split.clone();
        empty_prefix_with_digest
            .earlier_prefix
            .as_mut()
            .unwrap()
            .digest = Some("2".repeat(64));
        assert!(
            JournalPayload::SourceIngestWatermark(empty_prefix_with_digest)
                .validate()
                .is_err()
        );
        let mut nonempty_prefix_without_digest = valid_split.clone();
        nonempty_prefix_without_digest
            .earlier_prefix
            .as_mut()
            .unwrap()
            .through_byte = 2;
        assert!(
            JournalPayload::SourceIngestWatermark(nonempty_prefix_without_digest)
                .validate()
                .is_err()
        );
        let missing_prefix_digest = serde_json::json!({
            "source_instance_id":"codex-session:session-a", "source_revision":"revision-a",
            "source_sequence":8, "confirmed_prefix_digest":"1".repeat(64),
            "earlier_prefix":{"fence_byte":5,"through_byte":2}
        });
        assert!(serde_json::from_value::<SourceIngestWatermark>(missing_prefix_digest).is_err());
        let ordinary = SourceIngestWatermark {
            source_instance_id: SourceInstanceId::parse("ordinary-source").unwrap(),
            ..codex
        };
        assert_eq!(validate_confirmed_session_prefix(&ordinary), Ok(false));
        let forged_ordinary = SourceIngestWatermark {
            confirmed_prefix_digest: Some("1".repeat(64)),
            earlier_prefix: None,
            ..ordinary
        };
        assert_eq!(
            validate_confirmed_session_prefix(&forged_ordinary),
            Err(StoreError::StoreCorrupt)
        );
        for (source, indexed) in [
            ("ordinary-source", false),
            ("codex-session:session-a", true),
            ("session-rollout:session-a:rollout-a", true),
        ] {
            let receipt: SourceReceipt = serde_json::from_value(serde_json::json!({
                "source_receipt_id":SourceReceiptId::from_digest([1;32]),
                "source_observation_id":SourceObservationId::from_digest([2;32]),
                "source_instance_id":source,"source_kind":"codex_hook","identity_domain":"test",
                "source_ref":"test","source_session_ref":"session-a","source_revision":"revision-a",
                "source_record_identity":"record-1","identity_strength":"stable_source_sequence",
                "source_sequence":1,"source_sequence_origin":1,"close_watermark":1,
                "source_byte_range":{"start":0,"end":1},"spool_byte_range":{"start":0,"end":1},
                "source_revision_mode":"append","observation_role":"other","capture_completeness":"complete",
                "archive_mode":"exact","cas_ref":"1".repeat(64),"protected_length":1,"original_length":1,
                "redaction_spans":[],"adapter_revision":1,"adapter_manifest_ref":"adapter-test",
                "eligible_event_manifest_ref":"eligible-test","parser_revision":1,"canonicalization_revision":1,
                "detector_revision":1,"redaction_revision":1,"protection_key_generation":1,
                "event_time_us":1,"recorded_at_us":1
            })).unwrap();
            let watermark = SourceIngestWatermark {
                source_instance_id: receipt.source_instance_id.clone(),
                source_revision: receipt.source_revision.clone(),
                source_sequence: 1,
                confirmed_prefix_digest: indexed.then(|| "1".repeat(64)),
                earlier_prefix: None,
            };
            let mut incremental = JournalAdmissionState::default();
            if source == "ordinary-source" {
                let mut window = JournalAdmissionState::default();
                for index in 1..=33u8 {
                    let mut value = receipt.clone();
                    value.source_receipt_id = SourceReceiptId::from_digest([index; 32]);
                    value.observation_role = evertrace_domain::evidence::ObservationRole::Message;
                    Arc::make_mut(&mut window.source_receipts)
                        .insert(value.source_receipt_id, (Arc::new(value), u64::from(index)));
                }
                let context = window
                    .passive_source_current_context(&PassiveSourceSelection::Session(
                        "session-a".into(),
                    ))
                    .unwrap();
                assert!(context.truncated);
                assert_eq!(context.items.len(), 32);
                assert_eq!(context.items.first().unwrap().selected.source_event_seq, 33);
                assert_eq!(context.items.last().unwrap().selected.source_event_seq, 2);
            }
            incremental
                .apply_payload(
                    JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
                    1,
                )
                .unwrap();
            incremental
                .apply_payload(JournalPayload::SourceIngestWatermark(watermark.clone()), 2)
                .unwrap();
            let mut reduced = ReducerState::default();
            reduced
                .source_receipts
                .insert(receipt.source_receipt_id, (Arc::new(receipt.clone()), 1));
            reduced
                .source_watermarks
                .insert(watermark.stable_key(), (watermark.clone(), 2));
            let rebuilt = reduced.admission_state(2).unwrap();
            // Only the auxiliary import locators are omitted; true receipt and
            // watermark current, and the original source-range facts, remain.
            assert_eq!(
                reduced.source_watermarks[&watermark.stable_key()].0,
                watermark
            );
            let source_ref =
                source_revision_ref(&receipt.source_instance_id, &receipt.source_revision);
            for admission in [&incremental, &rebuilt] {
                assert_eq!(admission.source_receipts.len(), 1);
                let selected = admission
                    .passive_source_current_context(&PassiveSourceSelection::References(vec![
                        receipt.source_receipt_id.to_string(),
                    ]))
                    .unwrap();
                assert_eq!(selected.items.len(), 1);
                assert_eq!(
                    selected.items[0].selected,
                    source_receipt_row(&receipt, 1).unwrap()
                );
                assert!(
                    admission
                        .passive_source_current_context(&PassiveSourceSelection::References(vec![
                            selected.items[0].selected.row_id.clone()
                        ]))
                        .unwrap()
                        .items
                        .is_empty()
                );
                assert!(
                    admission
                        .passive_source_current_context(&PassiveSourceSelection::Session(
                            "other-session".into()
                        ))
                        .unwrap()
                        .items
                        .is_empty()
                );
                assert_eq!(admission.source_watermarks.contains_key(source), indexed);
                let range = &admission.source_ranges[&source_ref];
                assert_eq!(
                    range
                        .receipt_ids
                        .get(&1)
                        .is_some_and(|ids| ids.contains(&receipt.source_receipt_id)),
                    indexed
                );
                assert_eq!(range.receipt_ids.is_empty(), !indexed);
                assert_eq!(range.sequences, [1].into_iter().collect());
                assert_eq!(
                    (range.sequence_origin, range.close_watermark),
                    (Some(1), Some(1))
                );
                assert_eq!(
                    range.eligible_event_manifest_refs,
                    ["eligible-test".into()].into_iter().collect()
                );
            }
        }
    }

    #[test]
    fn selected_competing_boundary_requires_precommand_exact_typed_cohort() {
        let group_id = CompetingAttemptGroupId::new_v7();
        let attempt_id = AttemptId::new_v7();
        let integration_id = IntegrationEventId::new_v7();
        let run_id = ExperimentRunId::new_v7();
        let run_revision_id = RevisionId::new_v7();
        let result_id = ResultEvidenceId::new_v7();
        let result_revision_id = RevisionId::new_v7();
        let workstream_id = WorkstreamId::new_v7();
        let mut attempt = Attempt {
            attempt_id,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id: TaskId::new_v7(),
            workstream_id,
            episode_id: None,
            repository_instance_id: None,
            worktree_instance_ids: Vec::new(),
            execution_lane_ids: Vec::new(),
            competing_group_ids: vec![group_id],
            experiment_run_ids: Vec::new(),
            execution_status: AttemptExecutionStatus::Proposed,
            adoption_status: AttemptAdoptionStatus::Integrated,
            verification: AttemptVerification::Passed,
            lifecycle_status: AttemptLifecycleStatus::Active,
            strategy_contract: StrategyContract {
                hypothesis: "typed cohort".into(),
                intervention: "select winner".into(),
                intervention_family: "test".into(),
                search_policy_ref: None,
                objective_ref: None,
                expected_effect: "selected".into(),
                target_refs: vec!["target:test".into()],
                acceptance_boundary_ref: "acceptance:test".into(),
            },
            strategy_contract_fingerprint: [0; 32],
            resumes_from_attempt_id: None,
            composed_from_attempt_ids: Vec::new(),
            resume_event_refs: Vec::new(),
            resume_state_assessment: None,
            resume_source_snapshot_id: None,
            resume_target_snapshot_id: None,
            worktree_transition_refs: Vec::new(),
            integration_event_refs: vec![integration_id],
            recovery_bundle_refs: Vec::new(),
            recovery_application_refs: Vec::new(),
            work_binding_revision_refs: Vec::new(),
            local_outcome_refs: Vec::new(),
            parent_verification_refs: vec![result_id.to_string()],
            outcome_refs: Vec::new(),
            outcome_state: AttemptOutcomeState::Unknown,
            interruption_refs: Vec::new(),
            interruption_reason: None,
            explicit_abandon_refs: Vec::new(),
            supersede_evidence_refs: Vec::new(),
            failure_signature: None,
            source_watermark: 1,
        };
        attempt.strategy_contract_fingerprint = attempt.strategy_contract.fingerprint().unwrap();
        attempt.validate().unwrap();
        let strategy_fingerprint = attempt.strategy_contract_fingerprint;
        let integration = IntegrationEvent {
            integration_event_id: integration_id,
            repository_instance_id: RepositoryId::new_v7(),
            source_worktree_instance_id: WorktreeId::new_v7(),
            source_snapshot_id: WorktreeSnapshotId::new_v7(),
            destination_worktree_instance_id: WorktreeId::new_v7(),
            destination_snapshot_id: WorktreeSnapshotId::new_v7(),
            kind: IntegrationKind::ManualPatch,
            commit_refs: Vec::new(),
            patch_equivalence_refs: vec!["patch:test".into()],
            conflict_resolution_detected: false,
            integrated_attempt_ids: vec![attempt_id],
            revalidated_anchor_refs: Vec::new(),
            evidence_refs: vec!["integration:test".into()],
            assessment: LineageAssessment::Proven,
        };
        integration.validate().unwrap();
        let source_receipt_id = SourceReceiptId::from_digest([1; 32]);
        let terminal_receipt_id = SourceReceiptId::from_digest([2; 32]);
        let declaration_revision_id = RevisionId::new_v7();
        let mut run = ExperimentRun {
            run_id,
            revision_id: run_revision_id,
            parent_revision_id: Some(declaration_revision_id),
            workstream_id,
            attempt_id: Some(attempt_id),
            attempt_binding_status: AttemptBindingStatus::Resolved,
            strategy_contract_fingerprint: strategy_fingerprint,
            origin: RunOrigin::Local,
            external_system_id: None,
            external_run_key: None,
            source_receipt_refs: vec![source_receipt_id],
            observability: RunObservability::Full,
            execution_status: RunExecutionStatus::Completed,
            contract_validity: RunContractValidity::Valid,
            experiment_contract_fingerprint: [0; 32],
            code_snapshot_id: WorktreeSnapshotId::new_v7(),
            data_fingerprint: "data:test".into(),
            normalized_config: Vec::<ContractField>::new(),
            variable_declaration: VariableDeclaration::default(),
            comparison_key: [0; 32],
            seed_policy: SeedPolicy::Unspecified,
            seed_values: Vec::new(),
            nondeterministic: false,
            metric_definition: "score".into(),
            metric_extractor_version: "test-v1".into(),
            multi_cas_metric_policy: MultiCasMetricPolicy::RejectMultipleParsed,
            environment_fingerprint: "environment:test".into(),
            comparison_execution_binding: Some(ComparisonExecutionBinding {
                binding_version: 1,
                toolchain_revision: "rust-1.97.1".into(),
                model_revision: "model-v1".into(),
                harness_revision: "harness-v1".into(),
                algorithm_revision: "algorithm-v1".into(),
                budget: 100,
                procedure_exposure_revision_id: None,
                metric_direction: MetricDirection::HigherIsBetter,
                metric_unit: "score".into(),
                positive_delta_threshold: "0.05".into(),
                negative_delta_threshold: "0.03".into(),
            }),
            work_artifact_refs: Vec::new(),
            terminal_evidence_refs: vec![terminal_receipt_id],
            created_at_us: 1,
            started_at_us: Some(1),
            ended_at_us: Some(2),
        };
        run.experiment_contract_fingerprint = run.recompute_exact_contract_fingerprint().unwrap();
        run.comparison_key = run.recompute_comparison_key().unwrap();
        run.validate().unwrap();
        let mut declaration = run.clone();
        declaration.revision_id = declaration_revision_id;
        declaration.parent_revision_id = None;
        declaration.observability = RunObservability::Declared;
        declaration.execution_status = RunExecutionStatus::Unknown;
        declaration.contract_validity = RunContractValidity::Unknown;
        declaration.terminal_evidence_refs.clear();
        declaration.ended_at_us = None;
        declaration.validate().unwrap();
        declaration.validate_successor(&run).unwrap();
        let mut run_successor = run.clone();
        run_successor.revision_id = RevisionId::new_v7();
        run_successor.parent_revision_id = Some(run.revision_id);
        run_successor
            .source_receipt_refs
            .push(SourceReceiptId::from_digest([3; 32]));
        run_successor.source_receipt_refs.sort();
        run.validate_successor(&run_successor).unwrap();
        let cas_id = CasId::from_digest([6; 32]);
        let result = ResultEvidence {
            result_evidence_id: result_id,
            revision_id: result_revision_id,
            parent_revision_id: None,
            experiment_run_id: run_id,
            experiment_run_revision_id: run_revision_id,
            result_scope: ResultScope::Complete,
            raw_artifact_refs: Vec::new(),
            raw_cas_refs: vec![cas_id],
            parsed_metric: Some(MetricValue {
                decimal: "1".into(),
                unit: "score".into(),
                uncertainty_decimal: None,
            }),
            parser_receipt: ParserReceipt {
                parser_version: "test-v1".into(),
                input_artifact_refs: Vec::new(),
                input_cas_refs: vec![cas_id],
                status: ParserStatus::Parsed,
                failure_code: None,
            },
            verifier_receipt: Some(VerifierReceipt {
                verifier_version: "test-v1".into(),
                status: VerifierStatus::Passed,
                failure_code: None,
            }),
            completeness: EvidenceCompleteness::Complete,
            failure: None,
            created_at_us: 2,
        };
        result.validate().unwrap();
        let referenced_artifact_id = WorkArtifactId::new_v7();
        let repository_id = RepositoryId::new_v7();
        let closure = RepositoryClosureKeys {
            repository_id: Some(repository_id),
            snapshot_ids: BTreeSet::from([run.code_snapshot_id]),
            source_receipt_ids: BTreeSet::from([source_receipt_id]),
            artifact_ids: BTreeSet::from([referenced_artifact_id]),
            ..RepositoryClosureKeys::default()
        };
        let mut run_by_snapshot = run.clone();
        run_by_snapshot.source_receipt_refs = vec![SourceReceiptId::from_digest([4; 32])];
        run_by_snapshot.work_artifact_refs.clear();
        run_by_snapshot.experiment_contract_fingerprint = run_by_snapshot
            .recompute_exact_contract_fingerprint()
            .unwrap();
        run_by_snapshot.comparison_key = run_by_snapshot.recompute_comparison_key().unwrap();
        run_by_snapshot.validate().unwrap();
        let mut run_by_receipt = run.clone();
        run_by_receipt.code_snapshot_id = WorktreeSnapshotId::new_v7();
        run_by_receipt.work_artifact_refs.clear();
        run_by_receipt.experiment_contract_fingerprint = run_by_receipt
            .recompute_exact_contract_fingerprint()
            .unwrap();
        run_by_receipt.comparison_key = run_by_receipt.recompute_comparison_key().unwrap();
        run_by_receipt.validate().unwrap();
        let mut run_with_artifact = run.clone();
        run_with_artifact.code_snapshot_id = WorktreeSnapshotId::new_v7();
        run_with_artifact.source_receipt_refs = vec![SourceReceiptId::from_digest([5; 32])];
        run_with_artifact.work_artifact_refs = vec![referenced_artifact_id];
        run_with_artifact.experiment_contract_fingerprint = run_with_artifact
            .recompute_exact_contract_fingerprint()
            .unwrap();
        run_with_artifact.comparison_key = run_with_artifact.recompute_comparison_key().unwrap();
        run_with_artifact.validate().unwrap();
        let mut result_with_artifact = result.clone();
        result_with_artifact.raw_artifact_refs = vec![referenced_artifact_id];
        result_with_artifact.parser_receipt.input_artifact_refs = vec![referenced_artifact_id];
        result_with_artifact.validate().unwrap();
        let successors = [
            JournalPayload::ExperimentRunRecorded(Box::new(run_by_snapshot)),
            JournalPayload::ExperimentRunRecorded(Box::new(run_by_receipt)),
            JournalPayload::ExperimentRunRecorded(Box::new(run_with_artifact)),
            JournalPayload::ResultEvidenceRecorded(Box::new(result_with_artifact)),
        ];
        let mut admission = JournalAdmissionState::default();
        admission.repository_closures.insert(repository_id, closure);
        for successor in &successors {
            assert_eq!(
                admission.validate_scope_purge_payloads(
                    [(successor, SourceKind::System, 3, [0; 32])],
                    StoreError::InvalidInput,
                ),
                Err(StoreError::InvalidInput)
            );
        }
        let object_row = |kind: &str,
                          row_id: String,
                          object_id: String,
                          revision_id: RevisionId,
                          payload: &JournalPayload,
                          seq| {
            let mut row = runtime_row(row_id, ObjectRowClass::Object, payload, seq).unwrap();
            row.object_kind = Some(kind.into());
            row.object_id = Some(object_id);
            row.current_revision_id = Some(revision_id.to_string());
            row
        };
        let evidence_snapshot = ProjectionSnapshot {
            frontier: 4,
            rows: vec![
                object_row(
                    "experiment_run",
                    format!("object:work:experiment_run:{}", declaration.revision_id),
                    declaration.run_id.to_string(),
                    declaration.revision_id,
                    &JournalPayload::ExperimentRunRecorded(Box::new(declaration.clone())),
                    1,
                ),
                object_row(
                    "experiment_run",
                    format!("object:work:experiment_run:{}", run.revision_id),
                    run.run_id.to_string(),
                    run.revision_id,
                    &JournalPayload::ExperimentRunRecorded(Box::new(run.clone())),
                    2,
                ),
                object_row(
                    "experiment_run",
                    format!("object:work:experiment_run:{}", run_successor.revision_id),
                    run_successor.run_id.to_string(),
                    run_successor.revision_id,
                    &JournalPayload::ExperimentRunRecorded(Box::new(run_successor.clone())),
                    3,
                ),
                object_row(
                    "result_evidence",
                    format!("object:work:result_evidence:{}", result.revision_id),
                    result.result_evidence_id.to_string(),
                    result.revision_id,
                    &JournalPayload::ResultEvidenceRecorded(Box::new(result.clone())),
                    4,
                ),
            ],
        };
        let evidence_view =
            CompetingResolutionEvidenceView::for_attempts(&evidence_snapshot, [&attempt]).unwrap();
        assert_eq!(
            evidence_view.run_revisions[&result.experiment_run_revision_id],
            run
        );
        assert_eq!(
            evidence_view.current_results[&result.result_evidence_id],
            result
        );
        let alternate_id = AttemptId::new_v7();
        let open = CompetingAttemptGroup {
            competing_group_id: group_id,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id: attempt.task_id,
            decision_boundary_ref: "decision:test".into(),
            comparison_contract_ref: None,
            origin_workstream_id: Some(workstream_id),
            origin_episode_id: None,
            member_workstream_ids: vec![workstream_id],
            member_attempt_ids: {
                let mut ids = vec![attempt_id, alternate_id];
                ids.sort();
                ids
            },
            candidate_snapshot_refs: Vec::new(),
            target_refs: vec!["target:test".into()],
            conflict_kind: CompetingConflictKind::AlternativeStrategy,
            resolution_status: CompetingResolutionStatus::Unresolved,
            selected_attempt_id: None,
            partially_integrated_attempt_ids: Vec::new(),
            resolution_evidence_refs: vec!["reason:unresolved".into()],
            source_watermark: 1,
        };
        open.validate().unwrap();
        let mut evidence_refs = vec![
            "reason:unresolved".into(),
            integration_id.to_string(),
            result_id.to_string(),
        ];
        evidence_refs.sort();
        let selected = CompetingAttemptGroup {
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: Some(open.revision_id),
            revision_generation: 2,
            resolution_status: CompetingResolutionStatus::Selected,
            selected_attempt_id: Some(attempt_id),
            resolution_evidence_refs: evidence_refs,
            source_watermark: 2,
            ..open.clone()
        };
        open.validate_successor(&selected).unwrap();
        let selected_payload = JournalPayload::CompetingAttemptGroupRecorded(Box::new(selected));
        let mut state = JournalAdmissionState::default();
        state.attempts.insert(attempt_id, (attempt.clone(), 1));
        state.competing_groups.insert(group_id, (open.clone(), 1));
        state
            .integration_events
            .insert(integration_id, (integration.clone(), 1));
        state
            .experiment_runs
            .insert(run_id, (run_successor.clone(), 2));
        state
            .experiment_run_revisions
            .insert(declaration.revision_id, (declaration, 1));
        state
            .experiment_run_revisions
            .insert(run.revision_id, (run.clone(), 2));
        state
            .experiment_run_revisions
            .insert(run_successor.revision_id, (run_successor, 3));
        state.result_evidence.insert(result_id, (result.clone(), 1));
        state
            .result_evidence_revisions
            .insert(result_revision_id, (result.clone(), 1));
        assert!(
            state
                .validate_competing_selected_command([(&selected_payload, SourceKind::Manual)])
                .is_ok()
        );

        let mut forged = match &selected_payload {
            JournalPayload::CompetingAttemptGroupRecorded(value) => value.as_ref().clone(),
            _ => unreachable!(),
        };
        forged.resolution_evidence_refs =
            vec!["reason:unresolved".into(), integration_id.to_string()];
        let forged_payload = JournalPayload::CompetingAttemptGroupRecorded(Box::new(forged));
        assert_eq!(
            state.validate_competing_selected_command([(&forged_payload, SourceKind::Manual)]),
            Err(StoreError::StoreCorrupt)
        );

        let mut empty = JournalAdmissionState::default();
        empty.competing_groups.insert(group_id, (open, 1));
        assert!(
            empty
                .validate_competing_selected_command([(&selected_payload, SourceKind::System,)])
                .is_ok()
        );
        assert_eq!(
            empty.validate_competing_selected_command([(&selected_payload, SourceKind::Manual,)]),
            Err(StoreError::StoreCorrupt)
        );
        let attempt_payload = JournalPayload::AttemptRecorded(Box::new(attempt));
        let integration_payload = JournalPayload::IntegrationEventRecorded(Box::new(integration));
        let run_payload = JournalPayload::ExperimentRunRecorded(Box::new(run));
        let result_payload = JournalPayload::ResultEvidenceRecorded(Box::new(result));
        assert_eq!(
            empty.validate_competing_selected_command([
                (&attempt_payload, SourceKind::System),
                (&integration_payload, SourceKind::System),
                (&run_payload, SourceKind::System),
                (&result_payload, SourceKind::System),
                (&selected_payload, SourceKind::Manual),
            ]),
            Err(StoreError::StoreCorrupt)
        );
    }

    #[test]
    fn ordinary_upsert_rejects_missing_duplicate_and_unsorted_row_ids() {
        let first = ObjectRow::checkpoint(1, PROJECTION_GENERATION);
        let mut second = first.clone();
        second.row_id = format!("{}:second", first.row_id);
        let current = [first.clone(), second.clone()];
        assert!(validate_ordinary_upsert_rows(&current, &current).is_ok());
        assert_eq!(
            validate_ordinary_upsert_rows(&current, std::slice::from_ref(&first)),
            Err(StoreError::Projection)
        );
        assert_eq!(
            validate_ordinary_upsert_rows(
                &current,
                &[first.clone(), first.clone(), second.clone()],
            ),
            Err(StoreError::Projection)
        );
        assert_eq!(
            validate_ordinary_upsert_rows(&current, &[second, first]),
            Err(StoreError::Projection)
        );
    }

    #[test]
    fn ordinary_commit_requires_actual_direct_successor_version() {
        assert!(validate_ordinary_commit_version(7, 8).is_ok());
        for (current, committed) in [(7, 7), (7, 9), (u64::MAX, 0)] {
            assert_eq!(
                validate_ordinary_commit_version(current, committed),
                Err(StoreError::Projection)
            );
        }
    }

    #[test]
    fn unrelated_delta_does_not_reconcile_unchanged_recall_rows() {
        let payload = JournalPayload::MigrationApplied(MigrationApplied {
            migration_id: "test-recall-boundary".into(),
        });
        let mut recall = runtime_row(
            "projection:recall:test".into(),
            ObjectRowClass::Projection,
            &payload,
            1,
        )
        .unwrap();
        recall.object_kind = Some(recall_projection::RECALL_TRIGGER_INDEX_KIND.into());
        let current_checkpoint = ObjectRow::checkpoint(1, PROJECTION_GENERATION);
        let expected_checkpoint = ObjectRow::checkpoint(2, PROJECTION_GENERATION);
        let current_rows = [current_checkpoint, recall.clone()];
        let current_by_id = current_rows
            .iter()
            .map(|row| (row.row_id.as_str(), row))
            .collect::<BTreeMap<_, _>>();
        let expected = ProjectionSnapshot {
            frontier: 2,
            rows: vec![expected_checkpoint, recall.clone()],
        };

        assert_eq!(
            incremental_changed_rows(
                &expected.rows,
                &current_by_id,
                false,
                false,
                false,
                false,
                None,
            ),
            vec![expected.rows[0].clone()]
        );
        assert_eq!(
            incremental_changed_rows(
                &expected.rows,
                &current_by_id,
                true,
                false,
                false,
                false,
                None,
            ),
            expected.rows
        );
    }

    fn recall_binding(
        operation_id: OperationId,
        task_id: TaskId,
        workstream_id: WorkstreamId,
        episode_id: WorkEpisodeId,
    ) -> WorkBindingRevision {
        WorkBindingRevision {
            work_binding_revision_id: WorkBindingRevisionId::new_v7(),
            operation_id,
            revision_generation: 1,
            predecessor_revision_id: None,
            primary_binding: PrimaryWorkBinding {
                task_id: Some(task_id),
                workstream_id: Some(workstream_id),
                episode_id: Some(episode_id),
                ..PrimaryWorkBinding::default()
            },
            secondary_bindings: Vec::new(),
            scope_effect_refs: Vec::new(),
            assignment_status: AssignmentStatus::Resolved,
            evidence_refs: vec!["binding".into()],
            resolver_version: 1,
        }
    }

    #[test]
    fn recall_context_selects_newest_lane_binding_and_rejects_authority_tie() {
        let episode_id = WorkEpisodeId::new_v7();
        let task_id = TaskId::new_v7();
        let workstream_id = WorkstreamId::new_v7();
        let first_operation = OperationId::new_v7();
        let second_operation = OperationId::new_v7();
        let first = recall_binding(first_operation, task_id, workstream_id, episode_id);
        let second = recall_binding(second_operation, task_id, workstream_id, episode_id);
        assert_eq!(
            select_recall_binding(
                [(&first, 7), (&second, 9)].into_iter(),
                &[first_operation, second_operation],
                task_id,
                workstream_id,
                episode_id,
            )
            .unwrap(),
            Some(&second)
        );
        assert_eq!(
            select_recall_binding(
                [(&first, 9), (&second, 9)].into_iter(),
                &[first_operation, second_operation],
                task_id,
                workstream_id,
                episode_id,
            ),
            Err(StoreError::StoreCorrupt)
        );
    }

    fn command_id(value: &str) -> CommandId {
        CommandId::from_str(value).unwrap()
    }

    fn job_id() -> JobId {
        JobId::from_str("01890f47-6a4a-7cc1-98b9-01890f476a4b").unwrap()
    }

    fn append(
        command: JournalCommand,
        first_seq: u64,
        rows: &mut Vec<JournalRow>,
    ) -> PreparedCommand {
        let prepared = prepare_command(&command).unwrap();
        rows.extend(rows_for_append(&prepared, first_seq, 0).unwrap());
        prepared
    }

    fn close_reconciliation() -> SourceCloseReconciliation {
        SourceCloseReconciliation::new(
            "close-proof-current",
            ExecutionLaneId::new_v7(),
            vec![SourceCloseRange {
                source_instance_id: SourceInstanceId::parse("source-current").unwrap(),
                source_revision: SourceRevision::parse("revision-current").unwrap(),
                eligible_event_manifest_refs: vec!["eligible-current".into()],
                first_sequence: 1,
                close_watermark: 1,
                observed_through_sequence: 1,
                admission_failure_observability: AdmissionFailureObservability::Complete,
                independent_reconciliation: None,
            }],
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
    }

    fn operation(revision: u32, previous: Option<u32>) -> Operation {
        Operation {
            source_local_pairing: None,
            operation_id: OperationId::new_v7(),
            host_occurrence_id: HostOccurrenceId::from_digest([0x71; 32]),
            execution_lane_id: None,
            operation_kind: OperationKind::Read,
            input_source_observation_refs: vec![SourceObservationId::from_digest([0x72; 32])],
            result_source_observation_refs: vec![],
            pairing_state: PairingState::UnmatchedIntent,
            scope_effect_ids: vec![],
            artifact_refs: vec![],
            operation_resolver_version: 1,
            operation_revision: revision,
            previous_operation_revision: previous,
        }
    }

    fn occurrence() -> HostOccurrence {
        HostOccurrence {
            host_occurrence_id: HostOccurrenceId::from_digest([0x71; 32]),
            exact_key: None,
            host_instance_id: None,
            host_trace_lineage_id: None,
            host_lane_key: None,
            canonical_event_family: None,
            native_request_id: None,
            physical_execution_ordinal: None,
            correlation_strength: CorrelationStrength::Unavailable,
            source_observation_refs: vec![SourceObservationId::from_digest([0x72; 32])],
            field_provenance: Vec::new(),
            normalization_state: NormalizationState::SingleSource,
            pairing_state: PairingState::UnmatchedIntent,
            possible_duplicate_group_id: None,
            correlation_resolver_version: 1,
            normalization_revision: 1,
            previous_normalization_revision: None,
        }
    }

    #[test]
    fn physical_revision_exact_repeat_keeps_first_seq_and_conflicts_fail_closed() {
        let mut state = JournalAdmissionState::default();
        let occurrence = occurrence();
        state
            .apply_payload(
                JournalPayload::HostOccurrenceNormalized(Box::new(occurrence.clone())),
                10,
            )
            .unwrap();
        state
            .apply_payload(
                JournalPayload::HostOccurrenceNormalized(Box::new(occurrence.clone())),
                20,
            )
            .unwrap();
        assert_eq!(
            state.host_occurrence_revisions[&(
                occurrence.host_occurrence_id,
                occurrence.normalization_revision
            )]
                .1,
            10
        );
        let mut conflicting_occurrence = occurrence.clone();
        conflicting_occurrence.correlation_resolver_version += 1;
        assert_eq!(
            state.apply_payload(
                JournalPayload::HostOccurrenceNormalized(Box::new(conflicting_occurrence)),
                30,
            ),
            Err(StoreError::StoreCorrupt)
        );

        let operation = operation(1, None);
        state
            .apply_payload(
                JournalPayload::OperationDerived(Box::new(operation.clone())),
                11,
            )
            .unwrap();
        state
            .apply_payload(
                JournalPayload::OperationDerived(Box::new(operation.clone())),
                21,
            )
            .unwrap();
        assert_eq!(
            state.operation_revisions[&(operation.operation_id, operation.operation_revision)].1,
            11
        );
        let mut conflicting_operation = operation;
        conflicting_operation.operation_kind = OperationKind::Search;
        assert_eq!(
            state.apply_payload(
                JournalPayload::OperationDerived(Box::new(conflicting_operation)),
                31,
            ),
            Err(StoreError::StoreCorrupt)
        );
    }

    #[test]
    fn operation_revision_restore_rejects_invalid_gap_fork_and_overflow() {
        let mut invalid = operation(1, None);
        invalid.operation_resolver_version = 0;
        let mut restored = ReducerState::default();
        restored
            .operation_revisions
            .insert((invalid.operation_id, 1), (invalid, 1));
        assert_eq!(
            restored.rebuild_revision_currents(),
            Err(StoreError::StoreCorrupt)
        );

        let first = operation(1, None);
        let mut current = BTreeMap::new();
        replace_operation(&mut current, first.clone(), 1).unwrap();
        let mut gap = first.clone();
        gap.operation_revision = 3;
        gap.previous_operation_revision = Some(2);
        assert_eq!(
            replace_operation(&mut current, gap, 2),
            Err(StoreError::StoreCorrupt)
        );

        let mut second = first.clone();
        second.operation_revision = 2;
        second.previous_operation_revision = Some(1);
        replace_operation(&mut current, second.clone(), 2).unwrap();
        let mut fork = second;
        fork.operation_kind = OperationKind::Search;
        assert_eq!(
            replace_operation(&mut current, fork, 3),
            Err(StoreError::StoreCorrupt)
        );

        let mut max = first.clone();
        max.operation_revision = u32::MAX;
        max.previous_operation_revision = Some(u32::MAX - 1);
        current.insert(max.operation_id, (max.clone(), 4));
        let mut overflow = max;
        overflow.previous_operation_revision = Some(u32::MAX);
        assert_eq!(
            replace_operation(&mut current, overflow, 5),
            Err(StoreError::StoreCorrupt)
        );
    }

    #[test]
    fn current_restore_revalidates_typed_payload_and_relation_closure() {
        let reconciliation = close_reconciliation();
        let payload = JournalPayload::SourceCloseReconciliation(reconciliation.clone());
        let row = runtime_row(
            format!(
                "runtime:reconciliation:{}",
                reconciliation.reconciliation_ref
            ),
            ObjectRowClass::Runtime,
            &payload,
            1,
        )
        .unwrap();
        let orphan_rows = vec![ObjectRow::checkpoint(1, PROJECTION_GENERATION), row.clone()];
        assert!(matches!(
            ReducerState::from_current_rows(&orphan_rows, 1),
            Err(StoreError::StoreCorrupt | StoreError::Projection)
        ));

        let mut invalid = row;
        let mut encoded: serde_json::Value =
            serde_json::from_str(invalid.payload_json.as_deref().unwrap()).unwrap();
        encoded["value"]["decision"] = serde_json::Value::String("failed".into());
        invalid.payload_json = Some(serde_json::to_string(&encoded).unwrap().into());
        let invalid_rows = vec![ObjectRow::checkpoint(1, PROJECTION_GENERATION), invalid];
        assert!(matches!(
            ReducerState::from_current_rows(&invalid_rows, 1),
            Err(StoreError::StoreCorrupt)
        ));
    }

    #[test]
    fn close_proof_rejects_sequence_holes_and_receipt_cohort_mismatch() {
        let source = SourceCloseRange {
            source_instance_id: SourceInstanceId::parse("source-hole").unwrap(),
            source_revision: SourceRevision::parse("revision-hole").unwrap(),
            eligible_event_manifest_refs: vec!["eligible-hole".into()],
            first_sequence: 1,
            close_watermark: 3,
            observed_through_sequence: 3,
            admission_failure_observability: AdmissionFailureObservability::Complete,
            independent_reconciliation: None,
        };
        let known = KnownSourceRange {
            sequences: [1, 3].into_iter().collect(),
            receipt_ids: BTreeMap::new(),
            sequence_origin: None,
            close_watermark: Some(3),
            eligible_event_manifest_refs: ["eligible-hole".into()].into_iter().collect(),
        };
        assert_eq!(
            validate_reconciliation_source(&source, &known),
            Err(StoreError::StoreCorrupt)
        );

        let proof = SourceCloseReconciliation::new(
            "close-proof-hole",
            ExecutionLaneId::new_v7(),
            vec![source],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert!(proof_matches_complete_refs(
            &proof,
            &["source-hole@revision-hole".into()],
            &["source-hole@revision-hole:3".into()],
            &["eligible-hole".into()],
        ));
        assert!(!proof_matches_complete_refs(
            &proof,
            &["source-other@revision-other".into()],
            &["source-other@revision-other:3".into()],
            &["eligible-other".into()],
        ));

        let head_gap_known = KnownSourceRange {
            sequences: [2, 3].into_iter().collect(),
            receipt_ids: BTreeMap::new(),
            sequence_origin: Some(1),
            close_watermark: Some(3),
            eligible_event_manifest_refs: ["eligible-hole".into()].into_iter().collect(),
        };
        let mut head_gap = proof.sources[0].clone();
        head_gap.observed_through_sequence = 0;
        assert_eq!(
            validate_reconciliation_source(&head_gap, &head_gap_known),
            Ok(())
        );
        head_gap.observed_through_sequence = 3;
        assert_eq!(
            validate_reconciliation_source(&head_gap, &head_gap_known),
            Err(StoreError::StoreCorrupt)
        );
    }

    #[test]
    fn empty_reconciliation_frontier_is_bounded_and_validates_limit() {
        let snapshot = ProjectionSnapshot {
            frontier: 7,
            rows: vec![ObjectRow::checkpoint(7, PROJECTION_GENERATION)],
        };
        assert_eq!(
            snapshot.reconciliation_frontier(2).unwrap(),
            ReconciliationFrontier {
                frontier: 7,
                items: Vec::new(),
            }
        );
        assert_eq!(
            snapshot.reconciliation_frontier(0),
            Err(StoreError::InvalidInput)
        );
    }

    #[test]
    fn missing_incarnation_is_isolated_by_observation_not_child_or_spawn() {
        let observation_id = SourceObservationId::from_digest([7; 32]);
        let mut lifecycle = LaneLifecycleEvidence {
            host_session_id: "session-a".into(),
            agent_id: "agent-a".into(),
            incarnation_ref: None,
            child_session_id: Some("child-a".into()),
            host_lane_key: "lane-a".into(),
            parent_host_lane_key: None,
            spawn_event_ref: Some("spawn-a".into()),
            terminal_event_ref: None,
            terminal_kind: None,
            host_final_return: false,
            source_close_ref: None,
            parent_session_end_ref: None,
            liveness_probe_ref: None,
            liveness_state: LivenessState::Live,
            lane_sequence: 1,
            adapter_manifest_ref: "manifest-a".into(),
            eligible_event_manifest_ref: "eligible-a".into(),
            delegated_goal_ref: None,
            delegated_target_refs: Vec::new(),
            delegated_acceptance_refs: Vec::new(),
            reasoning_visibility: Vec::new(),
        };
        assert_eq!(
            lifecycle_incarnation_ref(&lifecycle, observation_id),
            format!("source-observation:{observation_id}")
        );
        lifecycle.incarnation_ref = Some("explicit-a".into());
        assert_eq!(
            lifecycle_incarnation_ref(&lifecycle, observation_id),
            "explicit-a"
        );
    }

    #[test]
    fn unowned_quarantine_still_returns_existing_gap_for_lost_ack() {
        let gap = CaptureGapMarkerEvidence {
            marker_id: "quarantine-a".into(),
            reconciliation_revision: 1,
            predecessor_revision: None,
            source_ref: "unresolved-quarantine".into(),
            session_ref: "unresolved-quarantine".into(),
            turn_ref: None,
            tool_ref: None,
            failure_reason: "corrupt_segment".into(),
            redacted_fingerprint: "a".repeat(64),
            attempted_bytes: 0,
            last_durable_watermark: 0,
            provenance: ReconciliationProvenance::QuarantineRecovery,
            import_ref: "quarantine-import-a".into(),
            reconciled: false,
            reconciliation_refs: Vec::new(),
        };
        let row = physical_object_row(
            ObjectFamily::Evidence,
            "capture_gap_marker",
            gap.marker_id.clone(),
            format!("{}@1", gap.marker_id),
            &JournalPayload::CaptureGapMarkerRecorded(Box::new(gap)),
            5,
        )
        .unwrap();
        let snapshot = ProjectionSnapshot {
            frontier: 5,
            rows: vec![ObjectRow::checkpoint(5, PROJECTION_GENERATION), row],
        };
        let descriptor = ReconciliationArtifactDescriptor {
            kind: ReconciliationArtifactKind::Quarantine,
            artifact_id: "quarantine-a".into(),
            marker_id: None,
            redacted_fingerprint: Some("a".repeat(64)),
            session_ref: None,
            source_ref: None,
        };
        let result = snapshot
            .reconciliation_artifact_context(std::slice::from_ref(&descriptor), 1)
            .unwrap();
        assert_eq!(result.contexts.len(), 1);
        assert_eq!(result.contexts[0].descriptor, descriptor);
        assert_eq!(
            result.contexts[0].ownership,
            ReconciliationArtifactOwnership::Unowned
        );
        assert_eq!(result.contexts[0].dependencies.len(), 1);
        assert!(matches!(
            result.contexts[0].dependencies[0].payload,
            JournalPayload::CaptureGapMarkerRecorded(_)
        ));

        let generic = ReconciliationArtifactDescriptor {
            kind: ReconciliationArtifactKind::GapMarker,
            artifact_id: "artifact-a".into(),
            marker_id: Some("quarantine-a".into()),
            redacted_fingerprint: Some("a".repeat(64)),
            session_ref: Some("unresolved-quarantine".into()),
            source_ref: Some("unresolved-quarantine".into()),
        };
        let generic_result = snapshot
            .reconciliation_artifact_context(std::slice::from_ref(&generic), 1)
            .unwrap();
        assert_eq!(
            generic_result.contexts[0].ownership,
            ReconciliationArtifactOwnership::Unowned
        );
        assert_eq!(generic_result.contexts[0].dependencies.len(), 1);
    }

    #[test]
    fn outage_descriptor_returns_exact_current_outage_context() {
        let outage_id = CaptureOutageIntervalId::new_v7();
        let outage = CaptureOutageInterval {
            capture_outage_interval_id: outage_id,
            reconciliation_revision: 1,
            predecessor_revision: None,
            source_ref: "source-a@revision-a".into(),
            session_ref: "session-a".into(),
            first_missing_sequence: 2,
            last_missing_sequence: 2,
            positive_source: CaptureOutagePositiveSource::MonotonicSequenceGap,
            positive_evidence_refs: vec!["sequence-gap-a".into()],
            reconciled: false,
            reconciliation_refs: Vec::new(),
        };
        let row = physical_object_row(
            ObjectFamily::Evidence,
            "capture_outage_interval",
            outage_id.to_string(),
            format!("{outage_id}@1"),
            &JournalPayload::CaptureOutageIntervalRecorded(Box::new(outage)),
            8,
        )
        .unwrap();
        let snapshot = ProjectionSnapshot {
            frontier: 8,
            rows: vec![ObjectRow::checkpoint(8, PROJECTION_GENERATION), row],
        };
        let descriptor = ReconciliationArtifactDescriptor {
            kind: ReconciliationArtifactKind::Outage,
            artifact_id: outage_id.to_string(),
            marker_id: None,
            redacted_fingerprint: None,
            session_ref: None,
            source_ref: None,
        };
        let result = snapshot
            .reconciliation_artifact_context(&[descriptor], 1)
            .unwrap();
        assert_eq!(
            result.contexts[0].ownership,
            ReconciliationArtifactOwnership::Unowned
        );
        assert_eq!(result.contexts[0].dependencies.len(), 1);
        assert!(matches!(
            result.contexts[0].dependencies[0].payload,
            JournalPayload::CaptureOutageIntervalRecorded(_)
        ));
    }

    #[tokio::test]
    async fn artifact_dependency_closure_fails_closed_at_safety_ceiling() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let outage_event = |id: CaptureOutageIntervalId, sequence: u64| {
            JournalEventDraft::runtime(
                i64::try_from(sequence).unwrap(),
                [0; 32],
                "capture-v1",
                JournalPayload::CaptureOutageIntervalRecorded(Box::new(CaptureOutageInterval {
                    capture_outage_interval_id: id,
                    reconciliation_revision: 1,
                    predecessor_revision: None,
                    source_ref: "source-bounded@revision-a".into(),
                    session_ref: "session-bounded".into(),
                    first_missing_sequence: sequence,
                    last_missing_sequence: sequence,
                    positive_source: CaptureOutagePositiveSource::MonotonicSequenceGap,
                    positive_evidence_refs: vec![format!("sequence-gap-{sequence}")],
                    reconciled: false,
                    reconciliation_refs: Vec::new(),
                })),
            )
        };

        let outage_ids = (1..=MAX_S10_RECONCILIATION_DEPENDENCIES)
            .map(|_| CaptureOutageIntervalId::new_v7())
            .collect::<Vec<_>>();
        let events = outage_ids
            .iter()
            .copied()
            .enumerate()
            .map(|(index, id)| outage_event(id, u64::try_from(index + 1).unwrap()))
            .collect();
        writer
            .commit(
                &JournalCommand::new(command_id("01890f47-6a4a-7cc1-98b9-01890f476a60"), events)
                    .unwrap(),
                1,
            )
            .await
            .unwrap();
        let descriptor = ReconciliationArtifactDescriptor {
            kind: ReconciliationArtifactKind::Outage,
            artifact_id: outage_ids[0].to_string(),
            marker_id: None,
            redacted_fingerprint: None,
            session_ref: None,
            source_ref: None,
        };
        let within_ceiling = writer
            .reconciliation_artifact_context(std::slice::from_ref(&descriptor), 1)
            .await
            .unwrap();
        assert_eq!(within_ceiling.contexts.len(), 1);
        assert_eq!(
            within_ceiling.contexts[0].dependencies.len(),
            MAX_S10_RECONCILIATION_DEPENDENCIES
        );
        assert!(
            within_ceiling.contexts[0]
                .dependencies
                .windows(2)
                .all(|pair| pair[0].row_id < pair[1].row_id)
        );

        let overflow_id = CaptureOutageIntervalId::new_v7();
        writer
            .commit(
                &JournalCommand::new(
                    command_id("01890f47-6a4a-7cc1-98b9-01890f476a61"),
                    vec![outage_event(
                        overflow_id,
                        u64::try_from(MAX_S10_RECONCILIATION_DEPENDENCIES + 1).unwrap(),
                    )],
                )
                .unwrap(),
                2,
            )
            .await
            .unwrap();
        let projected_before = writer.project().await.unwrap();
        let journal_before = writer.journal_rows().await.unwrap();
        assert_eq!(
            writer
                .reconciliation_artifact_context(std::slice::from_ref(&descriptor), 1)
                .await,
            Err(StoreError::ReconciliationDependencyOverflow)
        );
        assert_eq!(writer.journal_rows().await.unwrap(), journal_before);
        assert_eq!(writer.project().await.unwrap(), projected_before);
    }

    #[test]
    fn reducer_coalesces_dirty_outbox_and_recovers_lease_with_seq_gaps() {
        let dirty = DirtyTarget {
            target_kind: DirtyTargetKind::ObjectsProjection,
            target_id: "objects".into(),
            algorithm_revision: "v1".into(),
            source_watermark: 9,
        };
        let job = DurableJob {
            job_id: job_id(),
            idempotency_key: "job-key".into(),
            target_revision: "revision-1".into(),
            target_watermark: 9,
            target_generation: 1,
            kind: "projection_rebuild".into(),
            algorithm_revision: "v1".into(),
            model_id: None,
            priority: 1,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [7; 32],
            budget: JobBudget {
                max_items: 1,
                max_bytes: None,
                max_input_tokens: None,
                max_output_tokens: None,
                max_calls: None,
                max_wall_time_ms: 250,
            },
            terminal: None,
            lease_until_us: None,
        };
        let mut forged_initial_lease = job.clone();
        let mut gc_candidates = JournalAdmissionState::default();
        gc_candidates.jobs.insert(job.job_id, job.clone());
        assert!(gc_candidates.queued_gc_jobs().is_empty());
        let mut gc = job.clone();
        gc.kind = crate::optimize::GC_ALGORITHM_REVISION.into();
        gc_candidates.jobs.insert(gc.job_id, gc.clone());
        assert_eq!(gc_candidates.queued_gc_jobs(), vec![gc.clone()]);
        gc.state = JobStatus::Leased;
        gc.lease_until_us = Some(100);
        gc_candidates.jobs.insert(gc.job_id, gc);
        assert!(gc_candidates.queued_gc_jobs().is_empty());
        let mut waiting = job.clone();
        waiting.backoff_until_us = Some(100);
        assert!(validate_job_successor(&job, &waiting, 10).is_err());
        for kind in ["semantic_synthesis_v1", "procedure_review_v1"] {
            let mut llm = job.clone();
            llm.kind = kind.into();
            llm.model_id = Some("test".into());
            llm.budget.max_bytes = Some(1024);
            llm.budget.max_input_tokens = Some(1024);
            llm.budget.max_output_tokens = Some(1024);
            llm.budget.max_calls = Some(1);
            let mut waiting = llm.clone();
            waiting.backoff_until_us = Some(100);
            assert!(validate_job_successor(&llm, &waiting, 10).is_ok());
            let mut extended = waiting.clone();
            extended.backoff_until_us = Some(200);
            assert!(validate_job_successor(&waiting, &extended, 20).is_err());
            assert!(validate_job_successor(&waiting, &extended, 101).is_ok());
            extended.attempt += 1;
            assert!(validate_job_successor(&waiting, &extended, 101).is_err());
        }
        forged_initial_lease.state = JobStatus::Leased;
        forged_initial_lease.lease_until_us = Some(100);
        let mut forged_rows = Vec::new();
        append(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    0,
                    [0; 32],
                    "v1",
                    JournalPayload::JobState(forged_initial_lease),
                )],
            )
            .unwrap(),
            1,
            &mut forged_rows,
        );
        assert_eq!(reduce_journal(&forged_rows), Err(StoreError::StoreCorrupt));
        let mut forged_terminal = job.clone();
        forged_terminal.state = JobStatus::Succeeded;
        forged_terminal.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Succeeded,
            reason: JobTerminalReason::Completed,
            result_ref: Some("revision-1".into()),
        }));
        let mut forged_rows = Vec::new();
        append(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    0,
                    [0; 32],
                    "v1",
                    JournalPayload::JobState(job.clone()),
                )],
            )
            .unwrap(),
            1,
            &mut forged_rows,
        );
        append(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    1,
                    [0; 32],
                    "v1",
                    JournalPayload::JobState(forged_terminal),
                )],
            )
            .unwrap(),
            2,
            &mut forged_rows,
        );
        assert_eq!(reduce_journal(&forged_rows), Err(StoreError::StoreCorrupt));
        let mut rows = Vec::new();
        append(
            JournalCommand::new(
                command_id("01890f47-6a4a-7cc1-98b9-01890f476a4a"),
                vec![
                    JournalEventDraft::runtime(
                        0,
                        [0; 32],
                        "v1",
                        JournalPayload::MigrationApplied(MigrationApplied {
                            migration_id: "L0001".into(),
                        }),
                    ),
                    JournalEventDraft::runtime(
                        0,
                        [0; 32],
                        "v1",
                        JournalPayload::DirtyTarget(dirty.clone()),
                    ),
                    JournalEventDraft::runtime(
                        0,
                        [0; 32],
                        "v1",
                        JournalPayload::OutboxEnqueued(OutboxEntry {
                            outbox_id: "outbox-1".into(),
                            dirty: dirty.clone(),
                        }),
                    ),
                    JournalEventDraft::runtime(
                        0,
                        [0; 32],
                        "v1",
                        JournalPayload::JobState(job.clone()),
                    ),
                ],
            )
            .unwrap(),
            1,
            &mut rows,
        );
        let first_len = rows.len();
        append(
            JournalCommand::new(
                command_id("01890f47-6a4a-7cc1-98b9-01890f476a4c"),
                vec![
                    JournalEventDraft::runtime(
                        1,
                        [0; 32],
                        "v1",
                        JournalPayload::DirtyTarget(dirty.clone()),
                    ),
                    JournalEventDraft::runtime(
                        1,
                        [0; 32],
                        "v1",
                        JournalPayload::OutboxEnqueued(OutboxEntry {
                            outbox_id: "outbox-1".into(),
                            dirty,
                        }),
                    ),
                    JournalEventDraft::runtime(
                        1,
                        [0; 32],
                        "v1",
                        JournalPayload::JobLease(JobLease {
                            job_id: job.job_id,
                            target_generation: 1,
                            attempt: 2,
                            lease_until_us: 100,
                        }),
                    ),
                ],
            )
            .unwrap(),
            10,
            &mut rows,
        );
        let snapshot = reduce_journal(&rows).unwrap();
        let first = reduce_journal(&rows[..first_len]).unwrap();
        let mut restored = ReducerState::from_current_rows(&first.rows, first.frontier).unwrap();
        let delta = &rows[first_len..];
        validate_delta(first.frontier, snapshot.frontier, delta).unwrap();
        for batch in ordered_command_batches(delta).unwrap() {
            for row in &batch {
                apply_event(&mut restored, row, &batch).unwrap();
            }
        }
        assert_eq!(restored.into_snapshot(snapshot.frontier).unwrap(), snapshot);
        assert_eq!(snapshot.frontier, 12);
        assert_eq!(
            snapshot
                .data_rows()
                .filter(|row| row.row_id.starts_with("runtime:dirty:"))
                .count(),
            1
        );
        assert_eq!(
            snapshot
                .data_rows()
                .filter(|row| row.row_id.starts_with("runtime:outbox:"))
                .count(),
            1
        );
        let job_row = snapshot
            .row(&format!("runtime:job:{}", job.job_id))
            .unwrap();
        let projected: JournalPayload =
            serde_json::from_str(job_row.payload_json.as_deref().unwrap()).unwrap();
        let JournalPayload::JobState(projected) = projected else {
            panic!("expected job state")
        };
        assert_eq!(projected.state, JobStatus::Leased);
        assert_eq!(projected.attempt, 2);
        assert_eq!(projected.lease_until_us, Some(100));
    }

    fn all_objects() -> ObjectReconcile {
        ObjectReconcile {
            recall: true,
            core: true,
            wiki: true,
            procedure_effect: true,
            all: true,
        }
    }

    #[tokio::test]
    async fn projection_commit_fault_does_not_advance_checkpoint() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let command = JournalCommand::new(
            command_id("01890f47-6a4a-7cc1-98b9-01890f476a4d"),
            vec![JournalEventDraft::runtime(
                1,
                [0; 32],
                "v1",
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::ObjectsProjection,
                    target_id: "fault".into(),
                    algorithm_revision: "v1".into(),
                    source_watermark: 1,
                }),
            )],
        )
        .unwrap();
        writer.commit(&command, 1).await.unwrap();
        let sqlite = writer.projection_handle();
        let before = sqlite.lock().unwrap().object_rows().unwrap();
        let worker = ProjectionWorker::new(sqlite.clone());
        assert_eq!(
            worker.catch_up_with_commit_fault().await,
            Err(StoreError::Projection)
        );
        assert_eq!(sqlite.lock().unwrap().object_rows().unwrap(), before);
        assert_eq!(
            worker.catch_up().await.unwrap(),
            writer.full_projection().await.unwrap()
        );
    }

    #[tokio::test]
    async fn checkpoint_ahead_of_journal_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let writer = JournalWriter::open(&root).await.unwrap();
        let worker = ProjectionWorker::new(writer.projection_handle());
        worker
            .commit_rows(
                &[ObjectRow::checkpoint(10_000, PROJECTION_GENERATION)],
                all_objects(),
                None,
            )
            .unwrap();
        assert_eq!(worker.catch_up().await, Err(StoreError::StoreCorrupt));
        drop(writer);
    }

    #[tokio::test]
    async fn no_delta_is_version_stable_and_corrupt_current_row_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let writer = JournalWriter::open(&root).await.unwrap();
        let sqlite = writer.projection_handle();
        let worker = ProjectionWorker::new(sqlite.clone());
        let before_epoch = sqlite.lock().unwrap().stamp().unwrap().objects_epoch;
        let frontier = worker.catch_up().await.unwrap().frontier;
        assert_eq!(writer.sync_objects_frontier().await.unwrap(), frontier);
        assert_eq!(writer.sync_objects_frontier().await.unwrap(), frontier);
        assert_eq!(writer.project_objects().await.unwrap().frontier, frontier);
        assert_eq!(
            sqlite.lock().unwrap().stamp().unwrap().objects_epoch,
            before_epoch
        );
        let empty_delta: &[crate::JournalRow] = &[];
        assert!(matches!(
            worker
                .catch_up_validated(
                    Some((before_epoch, frontier, frontier + 1)),
                    Some(empty_delta)
                )
                .await,
            Err(StoreError::StoreCorrupt)
        ));
        assert_eq!(
            sqlite.lock().unwrap().stamp().unwrap().objects_epoch,
            before_epoch
        );
        // A mismatched old checkpoint cannot supply a frontier or batch shortcut.
        assert_eq!(
            worker
                .catch_up_validated(Some((before_epoch, frontier + 1, frontier + 1)), Some(&[]))
                .await
                .unwrap()
                .0
                .frontier,
            frontier
        );

        let mut migration = sqlite
            .lock()
            .unwrap()
            .object_rows()
            .unwrap()
            .into_iter()
            .find(|row| row.row_id == "projection:migration:L0001")
            .unwrap();
        migration.payload_json = Some(
            JournalPayload::ConfigAudit(crate::ConfigAudit {
                config_version: 1,
                effective_config_hash: [0; 32],
                reload: None,
            })
            .canonical_json()
            .unwrap()
            .into(),
        );
        // Production projection commits reject malformed rows before writing.
        // Inject physical corruption through the existing raw test seam.
        sqlite
            .lock()
            .unwrap()
            .insert_object_row_for_test(&migration)
            .unwrap();
        assert!(matches!(
            worker
                .catch_up_validated(Some((before_epoch, frontier, frontier)), None)
                .await,
            Err(StoreError::StoreCorrupt | StoreError::Projection)
        ));
        assert!(matches!(
            worker.catch_up().await,
            Err(StoreError::StoreCorrupt | StoreError::Projection)
        ));
        assert!(matches!(
            writer.sync_objects_frontier().await,
            Err(StoreError::StoreCorrupt | StoreError::Projection)
        ));
        assert!(matches!(
            writer.project_objects().await,
            Err(StoreError::StoreCorrupt | StoreError::Projection)
        ));
        assert!(matches!(
            writer.project_current(true).await,
            Err(StoreError::StoreCorrupt | StoreError::Projection)
        ));
        drop(writer);
    }

    #[tokio::test]
    async fn checkpoint_inside_command_makes_delta_partial_and_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let dirty = DirtyTarget {
            target_kind: DirtyTargetKind::ObjectsProjection,
            target_id: "partial".into(),
            algorithm_revision: "v1".into(),
            source_watermark: 1,
        };
        writer
            .commit(
                &JournalCommand::new(
                    command_id("01890f47-6a4a-7cc1-98b9-01890f476a4e"),
                    vec![
                        JournalEventDraft::runtime(
                            1,
                            [0; 32],
                            "v1",
                            JournalPayload::DirtyTarget(dirty.clone()),
                        ),
                        JournalEventDraft::runtime(
                            1,
                            [0; 32],
                            "v1",
                            JournalPayload::OutboxEnqueued(OutboxEntry {
                                outbox_id: "partial".into(),
                                dirty,
                            }),
                        ),
                    ],
                )
                .unwrap(),
                1,
            )
            .await
            .unwrap();
        let sqlite = writer.projection_handle();
        let rows = sqlite.lock().unwrap().rows_after(0).unwrap();
        let first_seq = rows
            .iter()
            .find(|row| row.command_event_count == 2)
            .map(|row| row.seq)
            .unwrap();
        let worker = ProjectionWorker::new(sqlite);
        worker
            .commit_rows(
                &[ObjectRow::checkpoint(first_seq, PROJECTION_GENERATION)],
                all_objects(),
                None,
            )
            .unwrap();
        assert_eq!(worker.catch_up().await, Err(StoreError::StoreCorrupt));
    }

    fn r105_repository_and_worktree() -> (RepositoryInstance, WorktreeInstance) {
        let repository_id = RepositoryId::new_v7();
        let worktree_id = WorktreeId::new_v7();
        let path = format!("/tmp/r105/{repository_id}");
        let observed = PathObservation {
            path: path.clone(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["path:r105".into()],
        };
        let repository = RepositoryInstance {
            user_disabled: false,
            capability_state: None,
            repository_id,
            repository_revision: 1,
            predecessor_revision: None,
            current_path: path.clone(),
            path_history: vec![observed.clone()],
            git_common_dir_path: Some(format!("{path}/.git")),
            common_dir_filesystem: Some(FilesystemIdentity {
                device: 105,
                inode: 1,
            }),
            object_format: Some(GitObjectFormat::Sha1),
            remote_fingerprints: vec![],
            derived_from: None,
            identity_evidence_refs: vec!["repository:r105".into()],
            recorded_at_us: 1,
        };
        let worktree = WorktreeInstance {
            worktree_instance_id: worktree_id,
            worktree_revision: 1,
            predecessor_revision: None,
            repository_instance_id: repository_id,
            kind: WorktreeKind::Main,
            lifecycle: WorktreeLifecycle::Active,
            current_path: Some(path.clone()),
            path_history: vec![observed.clone()],
            git_admin_path_history: vec![PathObservation {
                path: format!("{path}/.git"),
                ..observed
            }],
            git_registration_state: GitRegistrationState::Registered,
            current_snapshot_id: None,
            created_event_ref: "worktree:r105".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: 1,
        };
        (repository, worktree)
    }

    fn r105_capture(
        label: &str,
        sequence: u64,
        repository: &RepositoryInstance,
        worktree: &WorktreeInstance,
        surface_eligible: bool,
    ) -> (SourceReceipt, SourceObservation, Option<EvidenceSurface>) {
        let instance = SourceInstanceId::parse(format!("r105-{label}")).unwrap();
        let revision = SourceRevision::parse("revision-1").unwrap();
        let record = SourceRecordIdentity::parse(format!("record-{label}-{sequence}")).unwrap();
        let observation_id =
            evertrace_domain::evidence::source_observation_id(&instance, &revision, &record)
                .unwrap();
        let receipt_id =
            evertrace_domain::evidence::source_receipt_id(&instance, &revision, &record).unwrap();
        let protected = format!("r105 capture {label} sequence {sequence}");
        let digest = hex(&payload_fingerprint(1, protected.as_bytes(), None).unwrap());
        let receipt = SourceReceipt {
            protected_presentation: None,
            source_receipt_id: receipt_id,
            source_observation_id: observation_id,
            source_instance_id: instance.clone(),
            source_kind: EvidenceSourceKind::CodexHook,
            identity_domain: "r105-v1".into(),
            source_ref: format!("source-ref-{label}"),
            source_session_ref: format!("session-{label}"),
            source_revision: revision.clone(),
            source_record_identity: record.clone(),
            identity_strength: IdentityStrength::StableNative,
            source_sequence: sequence,
            source_sequence_origin: None,
            task_id: None,
            repository_instance_id: Some(repository.repository_id),
            worktree_instance_id: Some(worktree.worktree_instance_id),
            source_byte_range: None,
            spool_byte_range: EvidenceByteRange { start: 1, end: 2 },
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            close_watermark: None,
            observation_role: ObservationRole::Message,
            unsupported_record_classification: None,
            capture_completeness: CaptureCompleteness::Complete,
            archive_mode: SourceArchiveMode::Exact,
            cas_ref: digest.clone(),
            protected_length: protected.len() as u64,
            original_length: protected.len() as u64,
            protected_secret_digest: None,
            redaction_spans: vec![],
            adapter_revision: 1,
            adapter_manifest_ref: "adapter-r105".into(),
            eligible_event_manifest_ref: "eligible-r105".into(),
            parser_revision: 1,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
            protection_key_generation: 1,
            event_time_us: 1,
            event_time_provenance: None,
            recorded_at_us: 1,
            lifecycle: None,
        };
        let observation = SourceObservation {
            source_local_evidence: None,
            source_observation_id: observation_id,
            source_instance_id: instance,
            source_revision: revision,
            source_record_identity: record,
            observation_role: ObservationRole::Message,
            identity_strength: IdentityStrength::StableNative,
            payload_fingerprint: digest,
            source_receipt_ref: receipt_id,
            source_role: SourceRole::User,
            content_trust: ContentTrust::UserStatement,
            capture_completeness: CaptureCompleteness::Complete,
            adapter_revision: 1,
            parser_revision: 1,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
            correlation: HostCorrelationEvidence {
                occurrence_schema_version: 1,
                host_instance_id: None,
                host_trace_lineage_id: None,
                host_lane_key: None,
                canonical_event_family: None,
                native_request_id: None,
                physical_execution_ordinal: None,
                pairing_role: ObservationRole::Message,
                field_provenance: vec![],
                adapter_manifest_ref: "adapter-r105".into(),
                adapter_revision: 1,
                strong_gate_receipt_ref: None,
                admission: CorrelationAdmission::Unavailable,
                partial_correlation_ref: None,
                possible_duplicate_group_id: None,
            },
            scope_effect_claims: vec![],
        };
        receipt.validate().unwrap();
        observation.validate().unwrap();
        let surface = if surface_eligible {
            crate::search::build_evidence_surface(
                &receipt,
                &observation,
                protected.as_bytes(),
                true,
            )
            .unwrap()
        } else {
            None
        };
        (receipt, observation, surface)
    }

    fn r105_command(at: i64, payloads: Vec<JournalPayload>) -> JournalCommand {
        JournalCommand::new(
            CommandId::new_v7(),
            payloads
                .into_iter()
                .map(|payload| JournalEventDraft::runtime(at, [0; 32], "r105-v1", payload))
                .collect(),
        )
        .unwrap()
    }

    fn r105_capture_payloads(
        receipt: &SourceReceipt,
        observation: &SourceObservation,
        surface: Option<&EvidenceSurface>,
    ) -> Vec<JournalPayload> {
        let mut payloads = vec![
            JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
            JournalPayload::SourceObservationRecorded(Box::new(observation.clone())),
            JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                source_instance_id: receipt.source_instance_id.clone(),
                source_revision: receipt.source_revision.clone(),
                source_sequence: receipt.source_sequence,
                confirmed_prefix_digest: None,
                earlier_prefix: None,
            }),
        ];
        if let Some(surface) = surface {
            payloads.push(JournalPayload::EvidenceSurfaceRecorded(Box::new(
                surface.clone(),
            )));
        }
        for target_kind in [
            DirtyTargetKind::EvidenceSurface,
            DirtyTargetKind::PhysicalNormalization,
        ] {
            payloads.push(JournalPayload::DirtyTarget(DirtyTarget {
                target_kind,
                target_id: observation.source_observation_id.to_string(),
                algorithm_revision: "r105-v1".into(),
                source_watermark: receipt.source_sequence,
            }));
        }
        payloads
    }

    async fn r105_search_table(root: &std::path::Path) -> lancedb::Table {
        let connection = lancedb::connect(crate::connection::native_root(root).to_str().unwrap())
            .execute()
            .await
            .unwrap();
        connection
            .open_table(crate::SEARCH_TABLE)
            .execute()
            .await
            .unwrap()
    }

    async fn r105_assert_projection_eq(
        writer: &JournalWriter,
        root: &std::path::Path,
        frontier: u64,
    ) -> ProjectionSnapshot {
        let replayed = writer.full_projection().await.unwrap();
        assert_eq!(replayed.frontier, frontier);
        let sqlite = writer.projection_handle();
        let persisted_objects = sqlite.lock().unwrap().object_rows().unwrap();
        assert_eq!(persisted_objects, replayed.rows);
        let expected = crate::query::derive_l0002_projections(&replayed).unwrap();
        assert_eq!(
            sqlite.lock().unwrap().relation_rows().unwrap(),
            expected.relations
        );
        assert_eq!(
            crate::search::read_search_rows(&r105_search_table(root).await)
                .await
                .unwrap(),
            expected.search
        );
        replayed
    }

    #[tokio::test]
    async fn current_facts_share_source_payloads_and_l0002_matches_full_replay() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let (repository, worktree) = r105_repository_and_worktree();
        writer
            .commit(
                &r105_command(
                    1,
                    vec![
                        JournalPayload::RepositoryInstanceRecorded(Box::new(repository.clone())),
                        JournalPayload::WorktreeInstanceRecorded(Box::new(worktree.clone())),
                    ],
                ),
                1,
            )
            .await
            .unwrap();
        let seeded = writer.project().await.unwrap();
        assert!(writer.source_prefix_proven_for_test());

        let (receipt, observation, surface) =
            r105_capture("current-facts", 1, &repository, &worktree, true);
        writer
            .commit(
                &r105_command(
                    2,
                    r105_capture_payloads(&receipt, &observation, surface.as_ref()),
                ),
                2,
            )
            .await
            .unwrap();

        let facts = writer.project_current(true).await.unwrap();
        assert_eq!(writer.capture_delta_selections(), 0);
        assert!(writer.source_prefix_proven_for_test());
        assert_eq!(facts.source_receipts().count(), 1);
        assert_eq!(facts.source_observations().count(), 1);
        assert_eq!(facts.evidence_surfaces().count(), 1);
        assert!(facts.other_rows().iter().all(|row| {
            !matches!(
                row.object_kind.as_deref(),
                Some("source_receipt" | "source_observation" | "evidence_surface")
            )
        }));

        let sqlite = writer.projection_handle();
        let admitted =
            JournalAdmissionState::from_journal_rows(&sqlite.lock().unwrap().rows().unwrap())
                .unwrap();
        let admitted_source_facts = admitted.source_facts();
        assert!(admitted_source_facts.matches_current_sources(&facts));

        let independently_allocated = CurrentFacts {
            frontier: facts.frontier,
            other_rows: facts.other_rows.clone(),
            source_receipts: facts
                .source_receipts
                .iter()
                .map(|(id, (value, seq))| (*id, (Arc::new(value.as_ref().clone()), *seq)))
                .collect(),
            source_observations: facts
                .source_observations
                .iter()
                .map(|(id, (value, seq))| (*id, (Arc::new(value.as_ref().clone()), *seq)))
                .collect(),
            evidence_surfaces: facts
                .evidence_surfaces
                .iter()
                .map(|(id, (value, seq))| (*id, (Arc::new(value.as_ref().clone()), *seq)))
                .collect(),
        };
        assert!(admitted_source_facts.matches_current_sources(&independently_allocated));
        let receipt_id = *facts.source_receipts.keys().next().unwrap();
        assert!(!Arc::ptr_eq(
            &facts.source_receipts[&receipt_id].0,
            &independently_allocated.source_receipts[&receipt_id].0,
        ));

        let copy_facts = || CurrentFacts {
            frontier: facts.frontier,
            other_rows: facts.other_rows.clone(),
            source_receipts: facts.source_receipts.clone(),
            source_observations: facts.source_observations.clone(),
            evidence_surfaces: facts.evidence_surfaces.clone(),
        };
        let mut changed_payload = copy_facts();
        Arc::make_mut(
            &mut changed_payload
                .source_receipts
                .get_mut(&receipt_id)
                .unwrap()
                .0,
        )
        .source_ref
        .push_str("-changed");
        assert!(!admitted_source_facts.matches_current_sources(&changed_payload));

        let observation_id = *facts.source_observations.keys().next().unwrap();
        let mut changed_seq = copy_facts();
        changed_seq
            .source_observations
            .get_mut(&observation_id)
            .unwrap()
            .1 += 1;
        assert!(!admitted_source_facts.matches_current_sources(&changed_seq));

        let mut missing_member = copy_facts();
        missing_member.source_receipts.remove(&receipt_id);
        assert!(!admitted_source_facts.matches_current_sources(&missing_member));

        let (extra_receipt, _, _) =
            r105_capture("current-facts-extra", 1, &repository, &worktree, false);
        let mut extra_member = copy_facts();
        extra_member.source_receipts.insert(
            extra_receipt.source_receipt_id,
            (Arc::new(extra_receipt), facts.frontier),
        );
        assert!(!admitted_source_facts.matches_current_sources(&extra_member));

        let baseline_facts = copy_facts();
        let recovery_from_current = RecoveryCurrentView::from_current(&facts).unwrap();

        let replayed = writer.full_projection().await.unwrap();
        assert_eq!(
            recovery_from_current,
            RecoveryCurrentView::from_snapshot(&replayed).unwrap()
        );

        let mut damaged = replayed.clone();
        let repository_row = damaged
            .rows
            .iter_mut()
            .find(|row| {
                row.row_id == crate::repository::repository_row_id(&repository.repository_id)
            })
            .unwrap();
        repository_row.payload_json = Some("{".into());
        let damaged_facts = CurrentFacts::try_from(damaged.clone()).unwrap();
        assert_eq!(
            RecoveryCurrentView::from_current(&damaged_facts),
            Err(StoreError::StoreCorrupt)
        );
        assert_eq!(
            RecoveryCurrentView::from_snapshot(&damaged),
            Err(StoreError::StoreCorrupt)
        );

        assert_eq!(facts.frontier(), replayed.frontier);
        assert_eq!(facts.into_full_snapshot().unwrap(), replayed);
        let bound_prefix = writer.project_current(true).await.unwrap();
        let bound_receipt = Arc::clone(&bound_prefix.source_receipts[&receipt_id].0);
        assert_eq!(bound_prefix.into_full_snapshot().unwrap(), replayed);
        let expected = crate::query::derive_l0002_projections(&replayed).unwrap();
        let persisted = writer.l0002_projection_worker().current().await.unwrap();
        assert_eq!(persisted, expected);
        let surface_seq = replayed
            .rows
            .iter()
            .find(|row| row.object_kind.as_deref() == Some("evidence_surface"))
            .unwrap()
            .source_event_seq;
        assert!(surface_seq > seeded.frontier);
        assert!(
            persisted
                .search
                .iter()
                .any(|row| row.source_event_seq == surface_seq)
        );

        let make_snapshot = |captured_at_us| WorktreeSnapshot {
            worktree_snapshot_id: WorktreeSnapshotId::new_v7(),
            worktree_instance_id: worktree.worktree_instance_id,
            head_oid: None,
            tree_oid: None,
            branch_ref: None,
            detached_head: false,
            tracked_diff_digest: None,
            index_digest: None,
            untracked_manifest_digest: None,
            relevant_anchor_digests: vec![],
            dependency_fingerprints: vec![],
            toolchain_fingerprint: None,
            git_operation: evertrace_domain::repository::GitOperation::None,
            captured_at_us,
            evidence_refs: vec!["snapshot:r660".into()],
            capture_status: evertrace_domain::repository::SnapshotCaptureStatus::Complete,
            omission_reasons: vec![],
        };
        writer
            .commit(
                &r105_command(
                    3,
                    vec![JournalPayload::WorktreeSnapshotRecorded(Box::new(
                        make_snapshot(3),
                    ))],
                ),
                3,
            )
            .await
            .unwrap();
        assert!(writer.source_prefix_proven_for_test());
        let reconciled_without_new_source = writer.project_current(true).await.unwrap();
        assert!(Arc::ptr_eq(
            &bound_receipt,
            &reconciled_without_new_source.source_receipts[&receipt_id].0,
        ));
        assert_eq!(reconciled_without_new_source.source_receipts().count(), 1);
        assert_eq!(
            reconciled_without_new_source.source_observations().count(),
            1
        );
        assert_eq!(reconciled_without_new_source.evidence_surfaces().count(), 1);
        assert!(writer.source_prefix_proven_for_test());
        let replayed_without_new_source = writer.full_projection().await.unwrap();
        assert_eq!(
            reconciled_without_new_source.into_full_snapshot().unwrap(),
            replayed_without_new_source
        );
        assert_eq!(
            sqlite.lock().unwrap().object_rows().unwrap(),
            replayed_without_new_source.rows
        );
        let expected =
            crate::query::derive_l0002_projections(&replayed_without_new_source).unwrap();
        assert_eq!(
            writer.l0002_projection_worker().current().await.unwrap(),
            expected
        );

        let (next_receipt, next_observation, next_surface) =
            r105_capture("current-facts-mixed", 1, &repository, &worktree, true);
        let mut mixed_payloads =
            r105_capture_payloads(&next_receipt, &next_observation, next_surface.as_ref());
        mixed_payloads.push(JournalPayload::WorktreeSnapshotRecorded(Box::new(
            make_snapshot(4),
        )));
        writer
            .commit(&r105_command(4, mixed_payloads), 4)
            .await
            .unwrap();
        assert!(writer.source_prefix_proven_for_test());

        let (stamp, journal_rows, appended_rows, before_fault_rows) = {
            let mut state = sqlite.lock().unwrap();
            let stamp = state.stamp().unwrap();
            let journal_rows = state.rows().unwrap();
            let appended_rows = state.rows_after(stamp.object_checkpoint).unwrap();
            let object_rows = state.object_rows().unwrap();
            (stamp, journal_rows, appended_rows, object_rows)
        };
        let fault_admission = JournalAdmissionState::from_journal_rows(&journal_rows).unwrap();
        let fault_source_facts = fault_admission.source_facts();
        let worker = ProjectionWorker::new(sqlite.clone());
        assert!(matches!(
            worker
                .catch_up_inner(
                    true,
                    Some((stamp.objects_epoch, stamp.object_checkpoint, stamp.frontier)),
                    Some(&appended_rows),
                    Some(&fault_source_facts),
                    true,
                )
                .await,
            Err(StoreError::Projection)
        ));
        {
            let mut state = sqlite.lock().unwrap();
            assert_eq!(state.object_rows().unwrap(), before_fault_rows);
            assert_eq!(
                state.stamp().unwrap().object_checkpoint,
                stamp.object_checkpoint
            );
        }

        let mixed_facts = writer.project_current(true).await.unwrap();
        assert!(writer.source_prefix_proven_for_test());
        assert!(Arc::ptr_eq(
            &bound_receipt,
            &mixed_facts.source_receipts[&receipt_id].0,
        ));
        assert_eq!(mixed_facts.source_receipts().count(), 2);
        assert_eq!(mixed_facts.source_observations().count(), 2);
        assert_eq!(mixed_facts.evidence_surfaces().count(), 2);
        let replayed_mixed = writer.full_projection().await.unwrap();
        assert_eq!(mixed_facts.into_full_snapshot().unwrap(), replayed_mixed);
        assert_eq!(
            sqlite.lock().unwrap().object_rows().unwrap(),
            replayed_mixed.rows
        );
        let expected = crate::query::derive_l0002_projections(&replayed_mixed).unwrap();
        assert_eq!(
            writer.l0002_projection_worker().current().await.unwrap(),
            expected
        );

        let post_append_admission =
            JournalAdmissionState::from_journal_rows(&sqlite.lock().unwrap().rows().unwrap())
                .unwrap();
        assert!(
            post_append_admission
                .source_facts()
                .matches_current_sources(&baseline_facts)
        );
    }

    #[tokio::test]
    async fn capture_successor_uses_proven_delta_and_matches_full_replay() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let (repository, worktree) = r105_repository_and_worktree();
        writer
            .commit(
                &r105_command(
                    1,
                    vec![
                        JournalPayload::RepositoryInstanceRecorded(Box::new(repository.clone())),
                        JournalPayload::WorktreeInstanceRecorded(Box::new(worktree.clone())),
                    ],
                ),
                1,
            )
            .await
            .unwrap();
        // The complete path derives every family and reads them back; only
        // that establishes the private content grade used by the next sync.
        let seeded = writer.project().await.unwrap();
        assert_eq!(writer.capture_delta_selections(), 0);

        let (receipt, observation, surface) =
            r105_capture("first", 1, &repository, &worktree, true);
        writer
            .commit(
                &r105_command(
                    2,
                    r105_capture_payloads(&receipt, &observation, surface.as_ref()),
                ),
                2,
            )
            .await
            .unwrap();
        let frontier = writer.sync_frontier().await.unwrap();
        assert_eq!(writer.capture_delta_selections(), 1);
        let replayed = r105_assert_projection_eq(&writer, &root, frontier).await;
        // The new receipt nests the old repository/worktree ids, so the
        // existing edge's causal sequence must advance to the highest
        // changed row that carries those ids (the surface row).
        let edge_id = crate::relations::RelationProjectionRow::edge(
            "repository_to_worktree",
            0,
            repository.repository_id.to_string(),
            worktree.worktree_instance_id.to_string(),
        )
        .row_id;
        let expected = crate::query::derive_l0002_projections(&replayed).unwrap();
        let edge = expected
            .relations
            .iter()
            .find(|row| row.row_id == edge_id)
            .unwrap();
        let surface_row = replayed
            .rows
            .iter()
            .find(|row| row.object_kind.as_deref() == Some("evidence_surface"))
            .unwrap();
        assert_eq!(edge.source_event_seq, surface_row.source_event_seq);
        assert!(edge.source_event_seq > seeded.frontier);
        assert!(edge.source_event_seq < frontier);
        let runtime =
            crate::projections::RuntimeSchedulerView::from_rows(replayed.frontier, &replayed.rows)
                .unwrap();
        assert!(
            runtime
                .dirty
                .iter()
                .any(|target| target.target_kind == DirtyTargetKind::EvidenceSurface)
        );
        assert!(runtime.jobs.is_empty());
        assert!(runtime.outbox.is_empty());

        // A later legal lower source sequence for the same non-importer source
        // must keep the persisted watermark winner instead of the payload.
        let (wm_receipt, wm_observation, _) = r105_capture("wm", 5, &repository, &worktree, false);
        writer
            .commit(
                &r105_command(3, r105_capture_payloads(&wm_receipt, &wm_observation, None)),
                3,
            )
            .await
            .unwrap();
        assert!(writer.source_prefix_proven_for_test());
        crate::sqlite_state::reset_source_current_row_decodes();
        writer.sync_frontier().await.unwrap();
        assert_eq!(crate::sqlite_state::source_current_row_decodes(), 0);
        assert_eq!(writer.capture_delta_selections(), 2);
        let sqlite = writer.projection_handle();
        let watermark_before = sqlite
            .lock()
            .unwrap()
            .object_rows()
            .unwrap()
            .into_iter()
            .find(|row| {
                row.row_id.starts_with("runtime:watermark:source:")
                    && row
                        .payload_json
                        .as_deref()
                        .is_some_and(|json| json.contains("r105-wm"))
            })
            .unwrap();
        let (lower_receipt, lower_observation, _) =
            r105_capture("wm", 3, &repository, &worktree, false);
        writer
            .commit(
                &r105_command(
                    4,
                    r105_capture_payloads(&lower_receipt, &lower_observation, None),
                ),
                4,
            )
            .await
            .unwrap();
        let frontier = writer.sync_frontier().await.unwrap();
        assert_eq!(writer.capture_delta_selections(), 3);
        let replayed = r105_assert_projection_eq(&writer, &root, frontier).await;
        let watermark_after = replayed
            .rows
            .iter()
            .find(|row| row.row_id == watermark_before.row_id)
            .unwrap();
        assert_eq!(watermark_after, &watermark_before);
    }

    #[tokio::test]
    async fn capture_successor_objects_fault_keeps_checkpoint_and_recovers_fully() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let (repository, worktree) = r105_repository_and_worktree();
        writer
            .commit(
                &r105_command(
                    1,
                    vec![
                        JournalPayload::RepositoryInstanceRecorded(Box::new(repository.clone())),
                        JournalPayload::WorktreeInstanceRecorded(Box::new(worktree.clone())),
                    ],
                ),
                1,
            )
            .await
            .unwrap();
        let seeded = writer.project().await.unwrap();
        let (receipt, observation, surface) =
            r105_capture("fault", 1, &repository, &worktree, true);
        writer
            .commit(
                &r105_command(
                    2,
                    r105_capture_payloads(&receipt, &observation, surface.as_ref()),
                ),
                2,
            )
            .await
            .unwrap();
        let sqlite = writer.projection_handle();
        let (epoch, frontier, checkpoint) = {
            let mut state = sqlite.lock().unwrap();
            let stamp = state.stamp().unwrap();
            (stamp.objects_epoch, stamp.frontier, stamp.object_checkpoint)
        };
        assert_eq!(checkpoint, seeded.frontier);
        let before = sqlite.lock().unwrap().object_rows().unwrap();
        let appended = sqlite.lock().unwrap().rows_after(checkpoint).unwrap();
        let worker = ProjectionWorker::new(sqlite.clone());
        assert!(matches!(
            worker
                .catch_up_capture_delta_with_fault((epoch, checkpoint, frontier), &appended)
                .await,
            Err(StoreError::Projection)
        ));
        assert_eq!(sqlite.lock().unwrap().object_rows().unwrap(), before);
        // The next independent request recovers through the complete algorithm.
        assert_eq!(
            worker.catch_up().await.unwrap(),
            writer.full_projection().await.unwrap()
        );
    }

    #[test]
    fn capture_delta_shape_rejects_closed_command_violations() {
        let (repository, worktree) = r105_repository_and_worktree();
        let (receipt, observation, surface) =
            r105_capture("shape", 1, &repository, &worktree, true);
        let eligible = prepare_command(&r105_command(
            1,
            r105_capture_payloads(&receipt, &observation, surface.as_ref()),
        ))
        .unwrap();
        let rows = rows_for_append(&eligible, 1, 1).unwrap();
        assert!(capture_delta_shape(&rows).unwrap().is_some());

        // The same field shape in Replacement mode is excluded.
        let mut replacement = receipt.clone();
        replacement.source_revision_mode = SourceRevisionMode::Replacement;
        replacement.previous_source_revision = Some(SourceRevision::parse("revision-0").unwrap());
        let mut payloads = r105_capture_payloads(&replacement, &observation, None);
        payloads.push(JournalPayload::SourceRevisionRecorded(
            SourceRevisionRecorded {
                source_instance_id: replacement.source_instance_id.clone(),
                source_revision: replacement.source_revision.clone(),
                previous_source_revision: replacement.previous_source_revision.clone(),
                mode: SourceRevisionMode::Replacement,
                recorded_at_us: 1,
            },
        ));
        let replacement_command = prepare_command(&r105_command(2, payloads)).unwrap();
        assert!(
            capture_delta_shape(&rows_for_append(&replacement_command, 10, 2).unwrap())
                .unwrap()
                .is_none()
        );

        // Any other family uses the complete algorithm.
        let other = prepare_command(&r105_command(
            3,
            vec![JournalPayload::MigrationApplied(MigrationApplied {
                migration_id: "not-a-capture".into(),
            })],
        ))
        .unwrap();
        assert!(
            capture_delta_shape(&rows_for_append(&other, 20, 3).unwrap())
                .unwrap()
                .is_none()
        );

        // A capture command missing its watermark is not eligible.
        let incomplete = rows
            .iter()
            .filter(|row| row.event_type != "source_ingest_watermark_v1")
            .cloned()
            .collect::<Vec<_>>();
        assert!(capture_delta_shape(&incomplete).unwrap().is_none());

        // A dirty target pointing at another observation is not eligible.
        let mut foreign = rows.clone();
        for row in &mut foreign {
            if row.event_type != "dirty_target_v1" {
                continue;
            }
            let JournalPayload::DirtyTarget(mut target) = row.payload().unwrap() else {
                panic!("a dirty target row must decode as a dirty target");
            };
            target.target_id = SourceObservationId::from_digest([9; 32]).to_string();
            row.payload_json = JournalPayload::DirtyTarget(target)
                .canonical_json()
                .unwrap();
        }
        assert!(capture_delta_shape(&foreign).unwrap().is_none());

        // Rows spanning two commands are not one confirmed successor.
        let mut mixed = rows.clone();
        mixed.extend(rows_for_append(&other, 50, 6).unwrap());
        assert!(capture_delta_shape(&mixed).unwrap().is_none());
    }

    #[tokio::test]
    async fn capture_successor_requires_proof_and_one_confirmed_append() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let (repository, worktree) = r105_repository_and_worktree();
        writer
            .commit(
                &r105_command(
                    1,
                    vec![
                        JournalPayload::RepositoryInstanceRecorded(Box::new(repository.clone())),
                        JournalPayload::WorktreeInstanceRecorded(Box::new(worktree.clone())),
                    ],
                ),
                1,
            )
            .await
            .unwrap();
        // Cold: no completed full derivation exists yet.
        let (receipt, observation, surface) = r105_capture("cold", 1, &repository, &worktree, true);
        writer
            .commit(
                &r105_command(
                    2,
                    r105_capture_payloads(&receipt, &observation, surface.as_ref()),
                ),
                2,
            )
            .await
            .unwrap();
        let frontier = writer.sync_frontier().await.unwrap();
        assert_eq!(writer.capture_delta_selections(), 0);
        r105_assert_projection_eq(&writer, &root, frontier).await;

        // Two appends before one sync are not a single confirmed successor.
        let (a_receipt, a_observation, _) =
            r105_capture("multi-a", 1, &repository, &worktree, false);
        writer
            .commit(
                &r105_command(3, r105_capture_payloads(&a_receipt, &a_observation, None)),
                3,
            )
            .await
            .unwrap();
        let (b_receipt, b_observation, _) =
            r105_capture("multi-b", 1, &repository, &worktree, false);
        writer
            .commit(
                &r105_command(4, r105_capture_payloads(&b_receipt, &b_observation, None)),
                4,
            )
            .await
            .unwrap();
        let frontier = writer.sync_frontier().await.unwrap();
        assert_eq!(writer.capture_delta_selections(), 0);
        r105_assert_projection_eq(&writer, &root, frontier).await;

        // A single append with an ordinary family is not the capture shape.
        writer
            .commit(
                &r105_command(
                    5,
                    vec![JournalPayload::MigrationApplied(MigrationApplied {
                        migration_id: "ordinary".into(),
                    })],
                ),
                5,
            )
            .await
            .unwrap();
        let frontier = writer.sync_frontier().await.unwrap();
        assert_eq!(writer.capture_delta_selections(), 0);
        r105_assert_projection_eq(&writer, &root, frontier).await;

        // Once the complete path has re-established the grade, one closed
        // append is selected again.
        let (after_receipt, after_observation, after_surface) =
            r105_capture("after", 1, &repository, &worktree, true);
        writer
            .commit(
                &r105_command(
                    6,
                    r105_capture_payloads(
                        &after_receipt,
                        &after_observation,
                        after_surface.as_ref(),
                    ),
                ),
                6,
            )
            .await
            .unwrap();
        let frontier = writer.sync_frontier().await.unwrap();
        assert_eq!(writer.capture_delta_selections(), 1);
        r105_assert_projection_eq(&writer, &root, frontier).await;
        // The same frontier alone is not a proof after an external SQL write.
        // Keep a real single capture successor pending, then corrupt one old
        // row through a second connection without advancing any checkpoint.
        let (external_receipt, external_observation, _) =
            r105_capture("external", 1, &repository, &worktree, false);
        writer
            .commit(
                &r105_command(
                    7,
                    r105_capture_payloads(&external_receipt, &external_observation, None),
                ),
                7,
            )
            .await
            .unwrap();
        let external = rusqlite::Connection::open(crate::connection::sqlite_path(&root)).unwrap();
        assert_eq!(
            external
                .execute(
                    "UPDATE object_rows SET payload_json = '{}' WHERE row_id = ?1",
                    [format!(
                        "object:evidence:source_receipt:{}",
                        receipt.source_receipt_id
                    )],
                )
                .unwrap(),
            1,
        );
        assert_eq!(writer.sync_frontier().await, Err(StoreError::StoreCorrupt));
        assert_eq!(writer.capture_delta_selections(), 1);
        let checkpoint: Vec<u8> = external
            .query_row(
                "SELECT source_event_seq FROM object_rows WHERE row_id = ?1",
                [OBJECTS_CHECKPOINT_ID],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(checkpoint, frontier.to_be_bytes());
    }

    #[tokio::test]
    async fn current_source_mismatch_keeps_original_full_current_behavior() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let (repository, worktree) = r105_repository_and_worktree();
        let (receipt, observation, surface) =
            r105_capture("prefix-mismatch", 1, &repository, &worktree, true);
        writer
            .commit(
                &r105_command(
                    1,
                    r105_capture_payloads(&receipt, &observation, surface.as_ref()),
                ),
                1,
            )
            .await
            .unwrap();
        let base = writer.project_objects().await.unwrap();
        assert!(writer.source_prefix_proven_for_test());
        drop(writer);
        let writer = JournalWriter::open(&root).await.unwrap();
        assert!(!writer.source_prefix_proven_for_test());

        let mut altered = base
            .rows
            .iter()
            .find(|row| row.object_kind.as_deref() == Some("source_receipt"))
            .unwrap()
            .clone();
        let mut altered_payload: JournalPayload =
            serde_json::from_str(altered.payload_json.as_ref().unwrap().as_str()).unwrap();
        let JournalPayload::SourceReceiptRecorded(altered_receipt) = &mut altered_payload else {
            panic!("source receipt current row must contain its receipt payload");
        };
        altered_receipt.source_ref = "source-ref-from-valid-current".into();
        altered.payload_json = Some(serde_json::to_string(&altered_payload).unwrap().into());
        writer
            .projection_handle()
            .lock()
            .unwrap()
            .insert_object_row_for_test(&altered)
            .unwrap();

        let current = writer.project_objects().await.unwrap();
        assert!(!writer.source_prefix_proven_for_test());
        assert!(current.rows.iter().any(|row| row == &altered));
        assert_ne!(current.rows, writer.full_projection().await.unwrap().rows);
    }

    #[test]
    fn source_fact_arcs_share_qualified_values_and_failed_candidates_do_not_publish() {
        let (repository, worktree) = r105_repository_and_worktree();
        let (base_receipt, base_observation, base_surface) =
            r105_capture("arc-base", 1, &repository, &worktree, true);
        let mut base_rows = Vec::new();
        append(
            r105_command(
                1,
                r105_capture_payloads(&base_receipt, &base_observation, base_surface.as_ref()),
            ),
            1,
            &mut base_rows,
        );
        let base_row_refs = base_rows.iter().collect::<Vec<_>>();
        let base = JournalAdmissionState::default()
            .apply_row_batch(&base_row_refs)
            .unwrap();
        let base_receipt_fact =
            Arc::clone(&base.source_receipts[&base_receipt.source_receipt_id].0);
        let base_observation_fact =
            Arc::clone(&base.source_observations[&base_observation.source_observation_id].0);
        let base_surface_fact =
            Arc::clone(&base.evidence_surfaces[&base_observation.source_observation_id].0);

        let mut restored = ReducerState::default();
        restored
            .restore_source_prefix(&base.source_facts(), base.frontier)
            .unwrap();
        assert!(Arc::ptr_eq(
            &base_receipt_fact,
            &restored.source_receipts[&base_receipt.source_receipt_id].0
        ));
        assert!(Arc::ptr_eq(
            &base_observation_fact,
            &restored.source_observations[&base_observation.source_observation_id].0
        ));
        assert!(Arc::ptr_eq(
            &base_surface_fact,
            &restored.evidence_surfaces[&base_observation.source_observation_id].0
        ));
        drop(restored);

        let (next_receipt, next_observation, next_surface) =
            r105_capture("arc-next", 1, &repository, &worktree, true);
        let mut next_rows = Vec::new();
        append(
            r105_command(
                2,
                r105_capture_payloads(&next_receipt, &next_observation, next_surface.as_ref()),
            ),
            base_rows.len() as u64 + 1,
            &mut next_rows,
        );
        let next_row_refs = next_rows.iter().collect::<Vec<_>>();
        let next = base.apply_row_batch(&next_row_refs).unwrap();
        assert!(Arc::ptr_eq(
            &base_receipt_fact,
            &next.source_receipts[&base_receipt.source_receipt_id].0
        ));
        assert!(Arc::ptr_eq(
            &base_observation_fact,
            &next.source_observations[&base_observation.source_observation_id].0
        ));
        assert!(Arc::ptr_eq(
            &base_surface_fact,
            &next.evidence_surfaces[&base_observation.source_observation_id].0
        ));
        assert_eq!(
            next.source_receipts[&next_receipt.source_receipt_id]
                .0
                .as_ref(),
            &next_receipt
        );
        assert_eq!(
            next.source_observations[&next_observation.source_observation_id]
                .0
                .as_ref(),
            &next_observation
        );
        assert_eq!(
            next.evidence_surfaces[&next_observation.source_observation_id]
                .0
                .as_ref(),
            next_surface.as_ref().unwrap()
        );
        assert!(!Arc::ptr_eq(
            &base_receipt_fact,
            &next.source_receipts[&next_receipt.source_receipt_id].0
        ));
        assert!(!Arc::ptr_eq(
            &base_observation_fact,
            &next.source_observations[&next_observation.source_observation_id].0
        ));
        assert!(!Arc::ptr_eq(
            &base_surface_fact,
            &next.evidence_surfaces[&next_observation.source_observation_id].0
        ));

        let original = next;
        let mut failed = original.clone();
        assert!(matches!(
            failed.apply_payload(
                JournalPayload::SourceObservationRecorded(Box::new(base_observation.clone())),
                2,
            ),
            Err(StoreError::StoreCorrupt)
        ));
        assert_eq!(original.source_observations.len(), 2);
        assert!(Arc::ptr_eq(
            &base_observation_fact,
            &original.source_observations[&base_observation.source_observation_id].0
        ));
    }

    #[tokio::test]
    async fn proven_source_prefix_skips_sql_rows_across_multiple_appends() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let (repository, worktree) = r105_repository_and_worktree();
        let (receipt, observation, surface) =
            r105_capture("prefix-base", 1, &repository, &worktree, true);
        writer
            .commit(
                &r105_command(
                    1,
                    r105_capture_payloads(&receipt, &observation, surface.as_ref()),
                ),
                1,
            )
            .await
            .unwrap();
        let base = writer.project_objects().await.unwrap();
        assert_eq!(base.frontier, writer.frontier());
        assert!(writer.source_prefix_proven_for_test());

        for (index, label) in [(2, "prefix-next"), (3, "prefix-last")] {
            let (receipt, observation, surface) =
                r105_capture(label, 1, &repository, &worktree, true);
            writer
                .commit(
                    &r105_command(
                        index,
                        r105_capture_payloads(&receipt, &observation, surface.as_ref()),
                    ),
                    index,
                )
                .await
                .unwrap();
        }
        assert!(writer.source_prefix_proven_for_test());
        assert!(writer.source_prefix_successor_bound_for_test());

        crate::sqlite_state::reset_source_current_row_decodes();
        let projected = writer.project_objects().await.unwrap();
        assert_eq!(
            crate::sqlite_state::source_current_row_decodes(),
            0,
            "a qualified multi-append catch-up must not materialize current source rows from SQLite"
        );
        assert_eq!(projected.frontier, writer.frontier());
        assert_eq!(projected, writer.full_projection().await.unwrap());
    }
}
