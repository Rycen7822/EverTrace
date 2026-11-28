use std::collections::{BTreeMap, BTreeSet};

use evertrace_domain::{
    ids::{JobId, ProcedureNegativeEvidenceId, RepositoryId, SourceObservationId, SourceReceiptId},
    procedure::{ProcedurePublicationState, ProcedureStateEvent, ProcedureStateReason},
    purge::{
        OBJECT_DELETION_LEDGER_SCHEMA_VERSION, ObjectDeletionGuards, ObjectDeletionLedgerEvent,
        ObjectDeletionPhase, ObjectDeletionTarget, ObjectReauthorizationRef,
        RepositoryPurgeBlocker, SCOPE_PURGE_PROGRESS_SCHEMA_VERSION, ScopePurgeProgress,
        ScopePurgeStage, ScopePurgeTarget,
    },
    recall::RecallLedgerEvent,
    revision::RevisionId,
    semantic::{
        GlobalSupportState, GlobalSupportValidationEvent, L3CoreProjection, WikiProjection,
    },
};

use crate::{
    DefaultRetrievalSuppressionGeneration, DirtyTarget, DirtyTargetKind, DurableJob, JobBudget,
    JobLease, JobStatus, JobTerminalAudit, JobTerminalOutcome, JobTerminalReason, JournalPayload,
    ObjectRow, ObjectRowClass, ObjectRowKind, OutboxEntry, ProjectionSnapshot, StoreError,
    default_retrieval_suppression_ref_hash,
    projections::{EvidenceSurfaceFacts, SourceObservationFacts, SourceReceiptFacts},
};

pub const OBJECT_DELETION_LEDGER_KIND: &str = "object_deletion_ledger";
pub(crate) const SCOPE_PURGE_PROGRESS_KIND: &str = "scope_purge_progress";
const PROJECTION_GENERATION: u64 = 1;
pub(crate) const OBJECT_DELETION_JOB_KIND: &str = "object_forget_v1";
pub const OBJECT_DELETION_ALGORITHM_REVISION: &str = "s32-object-forget-v1";
pub const REPOSITORY_SCOPE_PURGE_JOB_KIND: &str = "repository_scope_purge_v1";
pub const REPOSITORY_SCOPE_PURGE_ALGORITHM_REVISION: &str = "s33-repository-scope-purge-v2";
const ORIGINAL_REPOSITORY_SCOPE_PURGE_ALGORITHM: &str = "s33-repository-scope-purge-v1";

/// The durable job already stores the rule used to turn its confirmation frontier into CAS ordinals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RepositoryPurgePlan {
    Original,
    IncludeClosedProcessFiles,
}

impl RepositoryPurgePlan {
    pub(crate) const CURRENT: Self = Self::IncludeClosedProcessFiles;

    pub(crate) fn for_revision(revision: &str) -> Result<Self, StoreError> {
        match revision {
            ORIGINAL_REPOSITORY_SCOPE_PURGE_ALGORITHM => Ok(Self::Original),
            REPOSITORY_SCOPE_PURGE_ALGORITHM_REVISION => Ok(Self::CURRENT),
            _ => Err(StoreError::InvalidInput),
        }
    }

    fn revision(self) -> &'static str {
        match self {
            Self::Original => ORIGINAL_REPOSITORY_SCOPE_PURGE_ALGORITHM,
            Self::IncludeClosedProcessFiles => REPOSITORY_SCOPE_PURGE_ALGORITHM_REVISION,
        }
    }
}
pub const REPOSITORY_SCOPE_PURGE_BATCH_SIZE: u64 = 256;
const OBJECT_DELETION_LEASE_US: i64 = 30_000_000;
pub const SUPPORT_CLOSURE_ALGORITHM: &str = "s23-scenario-core-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectDeletionPreview {
    pub target: ObjectDeletionTarget,
    pub current_revision_id: RevisionId,
    pub exact_revision_ids: Vec<RevisionId>,
    pub guards: ObjectDeletionGuards,
    pub default_retrieval_suppression_ref_hashes: Vec<String>,
    pub deletion_generation: u64,
    pub shared_source_count: u32,
    pub suppressed_source_count: u32,
    pub suppression_ref_count: u32,
    pub downstream_support_impacts: Vec<ObjectDeletionSupportImpact>,
    pub dependent_procedure_impacts: Vec<ObjectDeletionProcedureImpact>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObjectDeletionCandidateAdmission {
    Clear,
    FixedSuppression,
    HistoricalConflict {
        deletions: Vec<ObjectDeletionLedgerEvent>,
    },
}

impl ObjectDeletionCandidateAdmission {
    /// Only completed deletion conflicts can be explicitly acknowledged, never fixed suppression.
    pub fn permits_web_acceptance(&self, reference: Option<&ObjectReauthorizationRef>) -> bool {
        match (self, reference) {
            (Self::Clear, None) => true,
            (Self::HistoricalConflict { deletions }, Some(reference)) => {
                deletions
                    .iter()
                    .all(|deletion| deletion.phase == ObjectDeletionPhase::Purged)
                    && self
                        .representative_historical_deletion()
                        .is_some_and(|deletion| reference.matches(deletion))
            }
            _ => false,
        }
    }

    pub fn representative_historical_deletion(&self) -> Option<&ObjectDeletionLedgerEvent> {
        match self {
            Self::HistoricalConflict { deletions } => deletions
                .iter()
                .filter(|deletion| deletion.phase == ObjectDeletionPhase::Purged)
                .min_by_key(|deletion| {
                    (
                        deletion.recorded_at_us,
                        deletion.deletion_generation,
                        deletion.target,
                    )
                }),
            Self::Clear | Self::FixedSuppression => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ObjectDeletionRevisionFact {
    pub revision_id: RevisionId,
    pub canonical_payload: String,
    pub semantic_kind: String,
    pub scope_identity: String,
    pub source_derivation_refs: Vec<String>,
    pub current: bool,
}

pub(crate) struct ObjectDeletionSourceContext<'a> {
    pub other_live_source_refs: &'a BTreeSet<SourceObservationId>,
    pub source_observations: &'a SourceObservationFacts,
    pub source_receipts: &'a SourceReceiptFacts,
    pub evidence_surfaces: &'a EvidenceSurfaceFacts,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectDeletionSupportImpact {
    pub current_validation: GlobalSupportValidationEvent,
    pub trigger_refs: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectDeletionProcedureImpact {
    pub current_state: ProcedureStateEvent,
    pub trigger_refs: Vec<String>,
}

pub fn append_deletion_support(
    payloads: &mut Vec<JournalPayload>,
    support: &[ObjectDeletionSupportImpact],
    procedures: &[ObjectDeletionProcedureImpact],
    occurred_at_us: i64,
    effective_config_hash: [u8; 32],
) -> Result<(), StoreError> {
    for impact in support {
        payloads.extend(mark_support_pending(
            &impact.current_validation,
            impact.trigger_refs.clone(),
            effective_config_hash,
            occurred_at_us,
        )?);
    }
    for impact in bind_deletion_procedure_holds(procedures, payloads.iter())? {
        payloads.push(mark_procedure_support_review_hold(&impact, occurred_at_us)?);
    }
    Ok(())
}

pub fn mark_support_pending(
    current: &GlobalSupportValidationEvent,
    trigger_refs: Vec<String>,
    config_hash: [u8; 32],
    occurred_at_us: i64,
) -> Result<Vec<JournalPayload>, StoreError> {
    let generation = current
        .dependency_generation
        .checked_add(1)
        .ok_or(StoreError::InvalidInput)?;
    let pending = GlobalSupportValidationEvent {
        validation_revision_id: RevisionId::new_v7(),
        support_contract_ref: current.support_contract_ref,
        successor_ref: current.successor_ref.clone(),
        dependency_generation: generation,
        state: GlobalSupportState::RevalidationPending,
        provenance_degraded: current.provenance_degraded,
        surviving_support_refs: current.surviving_support_refs.clone(),
        invalid_or_missing_refs: Vec::new(),
        trigger_refs,
        validator_revision: 1,
        created_at_us: occurred_at_us,
    };
    pending.validate().map_err(|_| StoreError::InvalidInput)?;
    let dirty = DirtyTarget {
        target_kind: DirtyTargetKind::RuntimeJob,
        target_id: current.support_contract_ref.to_string(),
        algorithm_revision: SUPPORT_CLOSURE_ALGORITHM.into(),
        source_watermark: generation,
    };
    let job = DurableJob {
        job_id: JobId::new_v7(),
        idempotency_key: format!("support:{}:{generation}", current.support_contract_ref),
        target_revision: current.successor_ref.clone(),
        target_watermark: generation,
        target_generation: generation,
        kind: "support_closure".into(),
        algorithm_revision: SUPPORT_CLOSURE_ALGORITHM.into(),
        model_id: None,
        priority: 0,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash,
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
    Ok(vec![
        JournalPayload::GlobalSupportValidationRecorded(Box::new(pending)),
        JournalPayload::DirtyTarget(dirty.clone()),
        JournalPayload::OutboxEnqueued(OutboxEntry {
            outbox_id: format!("support:{}:{generation}", current.support_contract_ref),
            dirty,
        }),
        JournalPayload::JobState(job),
    ])
}

pub fn mark_procedure_support_review_hold(
    impact: &ObjectDeletionProcedureImpact,
    occurred_at_us: i64,
) -> Result<JournalPayload, StoreError> {
    let current = &impact.current_state;
    if !matches!(
        current.to_state,
        ProcedurePublicationState::ActiveProbationary | ProcedurePublicationState::ActiveStable
    ) || impact.trigger_refs.is_empty()
        || impact
            .trigger_refs
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err(StoreError::InvalidInput);
    }
    let event = ProcedureStateEvent {
        state_event_id: RevisionId::new_v7(),
        procedure_revision_id: current.procedure_revision_id,
        from_state: Some(current.to_state),
        to_state: ProcedurePublicationState::ReviewHold,
        reason: ProcedureStateReason::SupportPending,
        resume_state: Some(current.to_state),
        evidence_refs: impact.trigger_refs.clone(),
        created_at_us: occurred_at_us,
    };
    event.validate().map_err(|_| StoreError::InvalidInput)?;
    Ok(JournalPayload::ProcedureStateRecorded(Box::new(event)))
}

/// Bind Global holds to the validation opened by this deletion, not to the erased support revisions.
pub fn bind_deletion_procedure_holds<'a>(
    impacts: &[ObjectDeletionProcedureImpact],
    payloads: impl IntoIterator<Item = &'a JournalPayload>,
) -> Result<Vec<ObjectDeletionProcedureImpact>, StoreError> {
    if impacts.is_empty() {
        return Ok(Vec::new());
    }
    let mut pending = BTreeMap::new();
    for payload in payloads {
        if let JournalPayload::GlobalSupportValidationRecorded(validation) = payload
            && validation.state == GlobalSupportState::RevalidationPending
            && pending
                .insert(
                    validation.successor_ref.as_str(),
                    validation.validation_revision_id,
                )
                .is_some()
        {
            return Err(StoreError::InvalidInput);
        }
    }
    Ok(impacts
        .iter()
        .cloned()
        .map(|mut impact| {
            if let Some(validation) = pending.get(
                impact
                    .current_state
                    .procedure_revision_id
                    .to_string()
                    .as_str(),
            ) {
                impact.trigger_refs = vec![validation.to_string()];
            }
            impact
        })
        .collect())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryScopePurgePreview {
    pub target: ScopePurgeTarget,
    pub deletion_generation: u64,
    pub exclusive_cas_refs: Vec<String>,
    pub shared_cas_count: u32,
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
    pub blockers: Vec<RepositoryPurgeBlocker>,
    pub downstream_support_impacts: Vec<ObjectDeletionSupportImpact>,
    pub dependent_procedure_impacts: Vec<ObjectDeletionProcedureImpact>,
    pub(crate) closure: crate::projections::RepositoryClosureKeys,
    pub(crate) active_target_repository_jobs: Vec<DurableJob>,
    pub(crate) plan: RepositoryPurgePlan,
}

impl RepositoryScopePurgePreview {
    pub fn physical_item_count(&self) -> Result<u32, StoreError> {
        u32::try_from(self.exclusive_cas_refs.len()).map_err(|_| StoreError::InvalidInput)
    }

    pub fn pending_command_event_count(&self) -> Result<u16, StoreError> {
        repository_scope_purge_command_event_count(
            self.downstream_support_impacts.len(),
            self.dependent_procedure_impacts.len(),
            self.active_target_repository_jobs.len(),
        )
    }

    pub fn permits_pending(&self) -> bool {
        self.blockers.is_empty()
    }
}

fn repository_scope_purge_command_event_count(
    support_impact_count: usize,
    procedure_impact_count: usize,
    revoked_target_job_count: usize,
) -> Result<u16, StoreError> {
    let count = support_impact_count
        .checked_mul(4)
        .and_then(|count| count.checked_add(procedure_impact_count))
        .and_then(|count| count.checked_add(revoked_target_job_count))
        .and_then(|count| count.checked_add(2))
        .ok_or(StoreError::ReconciliationDependencyOverflow)?;
    u16::try_from(count).map_err(|_| StoreError::ReconciliationDependencyOverflow)
}

pub fn pending_repository_scope_purge(
    preview: &RepositoryScopePurgePreview,
    purge_job_id: JobId,
    confirmation_frontier: u64,
    recorded_at_us: i64,
    effective_config_hash: [u8; 32],
) -> Result<(ScopePurgeProgress, DurableJob, Vec<DurableJob>), StoreError> {
    if !preview.permits_pending() {
        return Err(StoreError::InvalidInput);
    }
    let progress = ScopePurgeProgress {
        schema_version: SCOPE_PURGE_PROGRESS_SCHEMA_VERSION,
        target: preview.target,
        confirmation_frontier,
        deletion_generation: preview.deletion_generation,
        stage: ScopePurgeStage::Pending,
        next_ordinal: 0,
        purge_job_id,
        recorded_at_us,
        terminal_audit_ref: None,
    };
    let job = DurableJob {
        job_id: purge_job_id,
        idempotency_key: format!(
            "repository-scope-purge:{}:{}",
            preview.target.repository_id(),
            preview.deletion_generation
        ),
        target_revision: format!(
            "{}@{}",
            preview.target.repository_id(),
            preview.target.repository_revision()
        ),
        target_watermark: confirmation_frontier,
        target_generation: preview.deletion_generation,
        kind: REPOSITORY_SCOPE_PURGE_JOB_KIND.into(),
        algorithm_revision: preview.plan.revision().into(),
        model_id: None,
        priority: 0,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash: effective_config_hash,
        budget: JobBudget {
            max_items: preview.physical_item_count()?,
            max_bytes: None,
            max_input_tokens: None,
            max_output_tokens: None,
            max_calls: None,
            max_wall_time_ms: 5_000,
        },
        terminal: None,
        lease_until_us: None,
    };
    if !progress.validate() {
        return Err(StoreError::InvalidInput);
    }
    let revoked_target_jobs = preview
        .active_target_repository_jobs
        .iter()
        .cloned()
        .map(|mut job| {
            job.state = JobStatus::Failed;
            job.lease_until_us = None;
            job.backoff_until_us = None;
            job.terminal = Some(Box::new(JobTerminalAudit {
                outcome: JobTerminalOutcome::Failed,
                reason: JobTerminalReason::Revoked,
                result_ref: Some(job.idempotency_key.clone()),
            }));
            job
        })
        .collect();
    Ok((progress, job, revoked_target_jobs))
}

pub fn advance_repository_scope_purge(
    current: &ScopePurgeProgress,
    stage: ScopePurgeStage,
    next_ordinal: u64,
    recorded_at_us: i64,
) -> Result<ScopePurgeProgress, StoreError> {
    let mut next = current.clone();
    next.stage = stage;
    next.next_ordinal = next_ordinal;
    next.recorded_at_us = recorded_at_us;
    next.terminal_audit_ref = (stage == ScopePurgeStage::Purged).then_some(current.purge_job_id);
    if !current.validate_successor(&next) {
        return Err(StoreError::InvalidInput);
    }
    Ok(next)
}

pub fn terminal_repository_scope_purge_job(
    current: &ScopePurgeProgress,
    leased_job: &DurableJob,
) -> Result<DurableJob, StoreError> {
    if !matches!(
        current.stage,
        ScopePurgeStage::ProjectionClosed | ScopePurgeStage::PhysicalDeleting
    ) || leased_job.job_id != current.purge_job_id
        || leased_job.state != JobStatus::Leased
        || leased_job.kind != REPOSITORY_SCOPE_PURGE_JOB_KIND
        || leased_job.target_generation != current.deletion_generation
        || leased_job.target_watermark != current.confirmation_frontier
        || u64::from(leased_job.budget.max_items) != current.next_ordinal
        || current.stage == ScopePurgeStage::ProjectionClosed && current.next_ordinal != 0
    {
        return Err(StoreError::InvalidInput);
    }
    let mut terminal = leased_job.clone();
    terminal.state = JobStatus::Succeeded;
    terminal.lease_until_us = None;
    terminal.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Succeeded,
        reason: JobTerminalReason::Completed,
        result_ref: Some(leased_job.job_id.to_string()),
    }));
    Ok(terminal)
}

pub fn pending_object_deletion(
    preview: &ObjectDeletionPreview,
    purge_job_id: evertrace_domain::ids::JobId,
    recorded_at_us: i64,
    source_watermark: u64,
    effective_config_hash: [u8; 32],
) -> Result<(ObjectDeletionLedgerEvent, DurableJob), StoreError> {
    let event = ObjectDeletionLedgerEvent {
        schema_version: OBJECT_DELETION_LEDGER_SCHEMA_VERSION,
        target: preview.target,
        phase: ObjectDeletionPhase::Pending,
        exact_revision_ids: preview.exact_revision_ids.clone(),
        semantic_kind_hash: preview.guards.semantic_kind_hash.clone(),
        canonical_payload_hash: preview.guards.canonical_payload_hash.clone(),
        scope_identity_hash: preview.guards.scope_identity_hash.clone(),
        source_derivation_guard_hash: preview.guards.source_derivation_guard_hash.clone(),
        default_retrieval_suppression_ref_hashes: preview
            .default_retrieval_suppression_ref_hashes
            .clone(),
        deletion_generation: preview.deletion_generation,
        recorded_at_us,
        purge_job_id,
        purge_job_audit_ref: None,
    };
    let job = DurableJob {
        job_id: purge_job_id,
        idempotency_key: format!(
            "object-forget:{}:{}",
            preview.target.object_ref(),
            preview.deletion_generation
        ),
        target_revision: preview.target.object_ref(),
        target_watermark: source_watermark,
        target_generation: preview.deletion_generation,
        kind: OBJECT_DELETION_JOB_KIND.into(),
        algorithm_revision: OBJECT_DELETION_ALGORITHM_REVISION.into(),
        model_id: None,
        priority: 0,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash: effective_config_hash,
        budget: JobBudget {
            max_items: u32::try_from(preview.exact_revision_ids.len())
                .map_err(|_| StoreError::InvalidInput)?,
            max_bytes: None,
            max_input_tokens: None,
            max_output_tokens: None,
            max_calls: None,
            max_wall_time_ms: 30_000,
        },
        terminal: None,
        lease_until_us: None,
    };
    if !event.validate()
        || event.exact_revision_ids.len() != usize::try_from(job.budget.max_items).unwrap_or(0)
    {
        return Err(StoreError::InvalidInput);
    }
    Ok((event, job))
}

pub fn purged_object_deletion(
    pending: &ObjectDeletionLedgerEvent,
    queued_job: &DurableJob,
    recorded_at_us: i64,
) -> Result<(ObjectDeletionLedgerEvent, JobLease, DurableJob), StoreError> {
    if pending.phase != ObjectDeletionPhase::Pending
        || queued_job.job_id != pending.purge_job_id
        || queued_job.state != JobStatus::Queued
        || queued_job.kind != OBJECT_DELETION_JOB_KIND
        || queued_job.target_generation != pending.deletion_generation
        || queued_job.target_revision != pending.target.object_ref()
    {
        return Err(StoreError::InvalidInput);
    }
    let attempt = queued_job
        .attempt
        .checked_add(1)
        .ok_or(StoreError::InvalidInput)?;
    let lease_until_us = recorded_at_us
        .checked_add(OBJECT_DELETION_LEASE_US)
        .ok_or(StoreError::InvalidInput)?;
    let lease = JobLease {
        job_id: queued_job.job_id,
        target_generation: queued_job.target_generation,
        attempt,
        lease_until_us,
    };
    let mut terminal = queued_job.clone();
    terminal.state = JobStatus::Succeeded;
    terminal.attempt = attempt;
    terminal.lease_until_us = None;
    terminal.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Succeeded,
        reason: JobTerminalReason::Completed,
        result_ref: Some(queued_job.job_id.to_string()),
    }));
    let mut event = pending.clone();
    event.phase = ObjectDeletionPhase::Purged;
    event.recorded_at_us = recorded_at_us;
    event.purge_job_audit_ref = Some(queued_job.job_id.to_string());
    if !pending.validate_successor(&event) {
        return Err(StoreError::InvalidInput);
    }
    Ok((event, lease, terminal))
}

pub(crate) fn derive_object_deletion_preview(
    target: ObjectDeletionTarget,
    mut revisions: Vec<ObjectDeletionRevisionFact>,
    current_guard_source_refs: Vec<String>,
    source_context: ObjectDeletionSourceContext<'_>,
    downstream_support_impacts: Vec<ObjectDeletionSupportImpact>,
    dependent_procedure_impacts: Vec<ObjectDeletionProcedureImpact>,
    deletion_generation: u64,
) -> Result<ObjectDeletionPreview, StoreError> {
    let ObjectDeletionSourceContext {
        other_live_source_refs,
        source_observations,
        source_receipts,
        evidence_surfaces,
    } = source_context;
    if revisions.is_empty() || deletion_generation == 0 {
        return Err(StoreError::InvalidInput);
    }
    revisions.sort_by_key(|fact| fact.revision_id);
    if revisions
        .windows(2)
        .any(|pair| pair[0].revision_id == pair[1].revision_id)
    {
        return Err(StoreError::StoreCorrupt);
    }
    let current = revisions
        .iter()
        .filter(|fact| fact.current)
        .collect::<Vec<_>>();
    let [current] = current.as_slice() else {
        return Err(StoreError::StoreCorrupt);
    };
    let exact_revision_ids = revisions.iter().map(|fact| fact.revision_id).collect();
    let source_derivation_refs = historical_source_derivation_refs(&revisions);
    let guards = ObjectDeletionGuards::derive(
        target,
        &current.semantic_kind,
        std::slice::from_ref(&current.canonical_payload),
        &current.scope_identity,
        &current_guard_source_refs,
    )
    .ok_or(StoreError::StoreCorrupt)?;
    if downstream_support_impacts.windows(2).any(|pair| {
        pair[0].current_validation.support_contract_ref
            >= pair[1].current_validation.support_contract_ref
    }) || downstream_support_impacts.iter().any(|impact| {
        impact.trigger_refs.is_empty()
            || !strictly_sorted(&impact.trigger_refs)
            || impact.current_validation.validate().is_err()
    }) || dependent_procedure_impacts.windows(2).any(|pair| {
        pair[0].current_state.procedure_revision_id >= pair[1].current_state.procedure_revision_id
    }) || dependent_procedure_impacts.iter().any(|impact| {
        impact.trigger_refs.is_empty()
            || !strictly_sorted(&impact.trigger_refs)
            || impact.current_state.validate().is_err()
    }) {
        return Err(StoreError::StoreCorrupt);
    }
    let command_payload_count = 2usize
        .checked_add(
            downstream_support_impacts
                .len()
                .checked_mul(4)
                .ok_or(StoreError::InvalidInput)?,
        )
        .and_then(|count| count.checked_add(dependent_procedure_impacts.len()))
        .ok_or(StoreError::InvalidInput)?;
    u16::try_from(command_payload_count).map_err(|_| StoreError::InvalidInput)?;

    let target_source_ids = source_derivation_refs
        .iter()
        .filter_map(|reference| {
            reference
                .parse::<SourceObservationId>()
                .ok()
                .filter(|id| source_observations.contains_key(id))
                .or_else(|| {
                    reference
                        .parse::<SourceReceiptId>()
                        .ok()
                        .and_then(|id| source_receipts.get(&id))
                        .map(|(receipt, _)| receipt.source_observation_id)
                })
        })
        .collect::<BTreeSet<_>>();
    let shared_source_count = u32::try_from(
        target_source_ids
            .intersection(other_live_source_refs)
            .count(),
    )
    .map_err(|_| StoreError::InvalidInput)?;
    let mut suppression = BTreeSet::new();
    let mut suppressed_source_count = 0u32;
    for observation_id in target_source_ids
        .iter()
        .filter(|id| !other_live_source_refs.contains(id))
    {
        let Some((surface, _)) = evidence_surfaces.get(observation_id) else {
            continue;
        };
        let observation = source_observations
            .get(observation_id)
            .ok_or(StoreError::StoreCorrupt)?;
        let receipt = source_receipts
            .get(&observation.0.source_receipt_ref)
            .filter(|(receipt, _)| receipt.source_observation_id == *observation_id)
            .ok_or(StoreError::StoreCorrupt)?;
        suppressed_source_count = suppressed_source_count
            .checked_add(1)
            .ok_or(StoreError::InvalidInput)?;
        for generation in [
            DefaultRetrievalSuppressionGeneration::ObservationSpanV1,
            DefaultRetrievalSuppressionGeneration::ContentSpanV2,
        ] {
            suppression.insert(default_retrieval_suppression_ref_hash(
                surface, &receipt.0, generation,
            )?);
        }
    }
    let default_retrieval_suppression_ref_hashes = suppression.into_iter().collect::<Vec<_>>();
    let suppression_ref_count = u32::try_from(default_retrieval_suppression_ref_hashes.len())
        .map_err(|_| StoreError::InvalidInput)?;
    Ok(ObjectDeletionPreview {
        target,
        current_revision_id: current.revision_id,
        exact_revision_ids,
        guards,
        default_retrieval_suppression_ref_hashes,
        deletion_generation,
        shared_source_count,
        suppressed_source_count,
        suppression_ref_count,
        downstream_support_impacts,
        dependent_procedure_impacts,
    })
}

fn historical_source_derivation_refs(revisions: &[ObjectDeletionRevisionFact]) -> Vec<String> {
    revisions
        .iter()
        .flat_map(|fact| fact.source_derivation_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObjectDeletionCurrentView {
    pub frontier: u64,
    pub generation: u64,
    pub events: BTreeMap<ObjectDeletionTarget, ObjectDeletionLedgerEvent>,
}

impl ObjectDeletionCurrentView {
    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        Self::from_rows(snapshot.frontier, snapshot.data_rows())
    }

    /// Reduce only the deletion ledger rows selected by a request-local
    /// consumer.  The caller owns the frontier proof; these rows are not a
    /// partial projection snapshot.
    pub fn from_rows<'a>(
        frontier: u64,
        rows: impl IntoIterator<Item = &'a ObjectRow>,
    ) -> Result<Self, StoreError> {
        let mut view = Self {
            frontier,
            ..Self::default()
        };
        for row in rows
            .into_iter()
            .filter(|row| row.object_kind.as_deref() == Some(OBJECT_DELETION_LEDGER_KIND))
        {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            let JournalPayload::ObjectDeletionLedgerRecorded(event) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            require_ledger_row(row, &event)?;
            view.generation = view.generation.max(event.deletion_generation);
            if view.events.insert(event.target, *event).is_some() {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Ok(view)
    }

    pub fn suppression_ref_hashes(&self) -> BTreeSet<String> {
        self.events
            .values()
            .flat_map(|event| {
                event
                    .default_retrieval_suppression_ref_hashes
                    .iter()
                    .cloned()
            })
            .collect()
    }
}

#[derive(Clone, Default)]
pub(crate) struct ObjectDeletionState {
    events: BTreeMap<ObjectDeletionTarget, (ObjectDeletionLedgerEvent, u64)>,
    generation: u64,
}

impl ObjectDeletionState {
    pub(crate) fn import_restore(
        &mut self,
        event: ObjectDeletionLedgerEvent,
        seq: u64,
    ) -> Result<(), StoreError> {
        if !event.validate()
            || self.events.values().any(|(other, _)| {
                other.deletion_generation == event.deletion_generation
                    && other.target != event.target
            })
            || self
                .current(event.target)
                .is_some_and(|current| current != &event && !current.validate_successor(&event))
        {
            return Err(StoreError::StoreCorrupt);
        }
        self.generation = self.generation.max(event.deletion_generation);
        self.events.insert(event.target, (event, seq));
        Ok(())
    }

    pub(crate) fn current(
        &self,
        target: ObjectDeletionTarget,
    ) -> Option<&ObjectDeletionLedgerEvent> {
        self.events.get(&target).map(|(event, _)| event)
    }

    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn apply(
        &mut self,
        event: ObjectDeletionLedgerEvent,
        seq: u64,
        error: StoreError,
    ) -> Result<(), StoreError> {
        match self.events.get(&event.target) {
            None => {
                if event.phase != ObjectDeletionPhase::Pending
                    || event.deletion_generation != self.generation.checked_add(1).ok_or(error)?
                {
                    return Err(error);
                }
                self.generation = event.deletion_generation;
            }
            Some((current, _)) => {
                if !current.validate_successor(&event) {
                    return Err(error);
                }
            }
        }
        self.events.insert(event.target, (event, seq));
        Ok(())
    }

    pub(crate) fn restore(
        &mut self,
        row: &ObjectRow,
        event: ObjectDeletionLedgerEvent,
    ) -> Result<(), StoreError> {
        require_ledger_row(row, &event)?;
        if self.events.contains_key(&event.target) {
            return Err(StoreError::StoreCorrupt);
        }
        self.generation = self.generation.max(event.deletion_generation);
        self.events
            .insert(event.target, (event, row.source_event_seq));
        Ok(())
    }

    pub(crate) fn rows(&self) -> Result<Vec<ObjectRow>, StoreError> {
        self.events
            .values()
            .map(|(event, seq)| ledger_row(event, *seq))
            .collect()
    }

    pub(crate) fn events(&self) -> impl Iterator<Item = &ObjectDeletionLedgerEvent> {
        self.events.values().map(|(event, _)| event)
    }

    pub(crate) fn validate_restored(&self) -> Result<(), StoreError> {
        let generations = self
            .events()
            .map(|event| event.deletion_generation)
            .collect::<BTreeSet<_>>();
        if generations.len() != self.events.len()
            || generations
                != (1..=u64::try_from(generations.len()).map_err(|_| StoreError::StoreCorrupt)?)
                    .collect()
            || self.generation != u64::try_from(generations.len()).unwrap_or(0)
        {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScopePurgeCurrentView {
    pub frontier: u64,
    pub generation: u64,
    pub events: BTreeMap<RepositoryId, ScopePurgeProgress>,
}

impl ScopePurgeCurrentView {
    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        Self::from_rows(snapshot.frontier, snapshot.data_rows())
    }

    pub fn from_rows<'a>(
        frontier: u64,
        rows: impl IntoIterator<Item = &'a ObjectRow>,
    ) -> Result<Self, StoreError> {
        let mut view = Self {
            frontier,
            ..Self::default()
        };
        for row in rows
            .into_iter()
            .filter(|row| row.object_kind.as_deref() == Some(SCOPE_PURGE_PROGRESS_KIND))
        {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            let JournalPayload::ScopePurgeProgressRecorded(progress) = payload else {
                return Err(StoreError::StoreCorrupt);
            };
            require_scope_purge_row(row, &progress)?;
            view.generation = view.generation.max(progress.deletion_generation);
            if view
                .events
                .insert(progress.target.repository_id(), *progress)
                .is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Ok(view)
    }
}

#[derive(Clone, Default)]
pub(crate) struct ScopePurgeState {
    events: BTreeMap<RepositoryId, (ScopePurgeProgress, u64)>,
    generation: u64,
}

impl ScopePurgeState {
    pub(crate) fn import_restore(
        &mut self,
        event: ScopePurgeProgress,
        seq: u64,
    ) -> Result<(), StoreError> {
        let rank = |stage| match stage {
            ScopePurgeStage::Pending => 0,
            ScopePurgeStage::ProjectionClosed => 1,
            ScopePurgeStage::PhysicalDeleting => 2,
            ScopePurgeStage::Purged => 3,
        };
        if !event.validate()
            || self.events.values().any(|(other, _)| {
                other.deletion_generation == event.deletion_generation
                    && other.target != event.target
            })
            || self
                .current(event.target.repository_id())
                .is_some_and(|current| {
                    current.target != event.target
                        || current.confirmation_frontier != event.confirmation_frontier
                        || current.deletion_generation != event.deletion_generation
                        || current.purge_job_id != event.purge_job_id
                        || current.recorded_at_us > event.recorded_at_us
                        || current.next_ordinal > event.next_ordinal
                        || rank(current.stage) > rank(event.stage)
                        || current.stage == ScopePurgeStage::Purged && current != &event
                })
        {
            return Err(StoreError::StoreCorrupt);
        }
        self.generation = self.generation.max(event.deletion_generation);
        self.events
            .insert(event.target.repository_id(), (event, seq));
        Ok(())
    }

    pub(crate) fn current(&self, repository_id: RepositoryId) -> Option<&ScopePurgeProgress> {
        self.events.get(&repository_id).map(|(event, _)| event)
    }

    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn apply(
        &mut self,
        event: ScopePurgeProgress,
        seq: u64,
        error: StoreError,
    ) -> Result<(), StoreError> {
        let repository_id = event.target.repository_id();
        match self.events.get(&repository_id) {
            None => {
                if event.stage != ScopePurgeStage::Pending
                    || event.deletion_generation != self.generation.checked_add(1).ok_or(error)?
                {
                    return Err(error);
                }
                self.generation = event.deletion_generation;
            }
            Some((current, _)) if !current.validate_successor(&event) => return Err(error),
            Some(_) => {}
        }
        self.events.insert(repository_id, (event, seq));
        Ok(())
    }

    pub(crate) fn restore(
        &mut self,
        row: &ObjectRow,
        event: ScopePurgeProgress,
    ) -> Result<(), StoreError> {
        require_scope_purge_row(row, &event)?;
        let repository_id = event.target.repository_id();
        if self
            .events
            .insert(repository_id, (event, row.source_event_seq))
            .is_some()
        {
            return Err(StoreError::StoreCorrupt);
        }
        self.generation = self
            .events
            .values()
            .map(|(event, _)| event.deletion_generation)
            .max()
            .unwrap_or(0);
        Ok(())
    }

    pub(crate) fn rows(&self) -> Result<Vec<ObjectRow>, StoreError> {
        self.events
            .values()
            .map(|(event, seq)| scope_purge_row(event, *seq))
            .collect()
    }

    pub(crate) fn events(&self) -> impl Iterator<Item = &ScopePurgeProgress> {
        self.events.values().map(|(event, _)| event)
    }

    pub(crate) fn validate_restored(&self) -> Result<(), StoreError> {
        let generations = self
            .events()
            .map(|event| event.deletion_generation)
            .collect::<BTreeSet<_>>();
        if generations.len() != self.events.len()
            || generations
                != (1..=u64::try_from(generations.len()).map_err(|_| StoreError::StoreCorrupt)?)
                    .collect()
            || self.generation != u64::try_from(generations.len()).unwrap_or(0)
        {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }
}

pub(crate) fn filter_product_rows<'a>(
    rows: Vec<ObjectRow>,
    deletions: &crate::projections::ProductDeletionIds,
    scope_purges: &ScopePurgeState,
    repository_closures: impl Iterator<Item = &'a crate::projections::RepositoryClosureKeys> + Clone,
) -> Result<Vec<ObjectRow>, StoreError> {
    let rows = filter_object_product_rows(rows, deletions)?;
    filter_repository_product_rows(rows, scope_purges, repository_closures)
}

fn filter_object_product_rows(
    rows: Vec<ObjectRow>,
    deletions: &crate::projections::ProductDeletionIds,
) -> Result<Vec<ObjectRow>, StoreError> {
    if deletions.revision_ids.is_empty() {
        return Ok(rows);
    }
    let crate::projections::ProductDeletionIds {
        revision_ids,
        atom_ids,
        procedure_ids,
        membership_ids,
    } = deletions;
    let mut negative_ids = BTreeSet::<ProcedureNegativeEvidenceId>::new();
    let mut support_contracts = BTreeSet::<RevisionId>::new();
    let mut outboxes = Vec::new();
    let mut jobs = Vec::new();
    for row in &rows {
        let Some(payload) = journal_payload(row)? else {
            continue;
        };
        match payload {
            JournalPayload::ProcedureNegativeEvidenceRecorded(value)
                if revision_ids.contains(&value.procedure_revision_id) =>
            {
                negative_ids.insert(value.negative_evidence_id);
            }
            JournalPayload::CoreMembershipRecorded(value)
                if membership_ids.contains(&value.core_membership_id)
                    || revision_ids.contains(&value.membership_revision_id)
                    || revision_ids.contains(&value.atom_revision_id) =>
            {
                support_contracts.insert(value.support_contract_ref);
            }
            JournalPayload::GlobalSupportContractRecorded(value)
                if value
                    .successor_revision_or_membership_ref
                    .parse::<RevisionId>()
                    .is_ok_and(|revision| revision_ids.contains(&revision)) =>
            {
                support_contracts.insert(value.support_contract_revision_id);
            }
            JournalPayload::OutboxEnqueued(value) => {
                outboxes.push((value.outbox_id.clone(), value.dirty.clone()));
            }
            JournalPayload::JobState(value) => {
                jobs.push((value.job_id, value.idempotency_key.clone()));
            }
            _ => {}
        }
    }
    let owned_outbox_ids = outboxes
        .into_iter()
        .filter_map(|(id, dirty)| {
            dirty_targets_owned_support(&dirty, &support_contracts).then_some(id)
        })
        .collect::<BTreeSet<_>>();
    let owned_job_ids = jobs
        .into_iter()
        .filter_map(|(id, key)| owned_outbox_ids.contains(&key).then_some(id))
        .collect::<BTreeSet<_>>();
    let owned_support_runtime = OwnedSupportRuntime {
        contracts: &support_contracts,
        outbox_ids: &owned_outbox_ids,
        job_ids: &owned_job_ids,
    };
    let mut retained = Vec::with_capacity(rows.len());
    for row in rows {
        let deleted = row.object_kind.as_deref() != Some(OBJECT_DELETION_LEDGER_KIND)
            && row_product_deleted(
                &row,
                revision_ids,
                atom_ids,
                procedure_ids,
                membership_ids,
                &negative_ids,
                &owned_support_runtime,
            )?;
        if !deleted {
            retained.push(row);
        }
    }
    for row in &retained {
        row.validate()?;
    }
    Ok(retained)
}

fn filter_repository_product_rows<'a>(
    rows: Vec<ObjectRow>,
    scope_purges: &ScopePurgeState,
    repository_closures: impl Iterator<Item = &'a crate::projections::RepositoryClosureKeys> + Clone,
) -> Result<Vec<ObjectRow>, StoreError> {
    let repository_ids = scope_purges
        .events()
        .map(|event| event.target.repository_id())
        .collect::<BTreeSet<_>>();
    if repository_ids.is_empty() {
        return Ok(rows);
    }

    let mut retained = Vec::with_capacity(rows.len());
    for row in rows {
        if row.object_kind.as_deref() == Some(SCOPE_PURGE_PROGRESS_KIND) {
            retained.push(row);
            continue;
        }
        if row
            .repository_id
            .as_deref()
            .and_then(|value| value.parse::<RepositoryId>().ok())
            .is_some_and(|id| repository_ids.contains(&id))
        {
            continue;
        }
        let deleted = match journal_payload(&row)? {
            Some(payload) => repository_closures
                .clone()
                .any(|closure| closure.references_payload(&payload)),
            None => {
                let mut deleted = false;
                for closure in repository_closures.clone() {
                    if closure.references_non_journal_row(&row)? {
                        deleted = true;
                        break;
                    }
                }
                deleted
            }
        };
        if !deleted {
            retained.push(row);
        }
    }
    for row in &retained {
        row.validate()?;
    }
    Ok(retained)
}

fn row_product_deleted(
    row: &ObjectRow,
    revision_ids: &BTreeSet<RevisionId>,
    atom_ids: &BTreeSet<evertrace_domain::ids::AtomId>,
    procedure_ids: &BTreeSet<evertrace_domain::ids::ProcedureId>,
    membership_ids: &BTreeSet<evertrace_domain::ids::CoreMembershipId>,
    negative_ids: &BTreeSet<ProcedureNegativeEvidenceId>,
    owned_support_runtime: &OwnedSupportRuntime<'_>,
) -> Result<bool, StoreError> {
    if row
        .current_revision_id
        .as_deref()
        .and_then(|value| value.parse::<RevisionId>().ok())
        .is_some_and(|revision| revision_ids.contains(&revision))
    {
        return Ok(true);
    }
    match row.object_kind.as_deref() {
        Some("l3_core_projection") => {
            let value: L3CoreProjection = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            return Ok(value
                .atom_revision_ids
                .iter()
                .chain(&value.active_membership_revision_ids)
                .any(|revision| revision_ids.contains(revision)));
        }
        Some("wiki_projection") => {
            let value: WikiProjection = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            return Ok(value.source_atom_ids.iter().any(|id| atom_ids.contains(id)));
        }
        _ => {}
    }
    let Some(payload) = journal_payload(row)? else {
        return Ok(false);
    };
    if let Some(memory) =
        crate::projections::MemoriesCandidate::from_payload(&payload, row.source_event_seq)
    {
        return Ok(memory.product_deleted(revision_ids, atom_ids, procedure_ids, membership_ids));
    }
    Ok(match payload {
        JournalPayload::ProcedureStateRecorded(value) => {
            revision_ids.contains(&value.procedure_revision_id)
        }
        JournalPayload::ProcedureUsageRecorded(value) => {
            revision_ids.contains(&value.procedure_revision_id)
        }
        JournalPayload::ProcedureNegativeEvidenceRecorded(value) => {
            revision_ids.contains(&value.procedure_revision_id)
        }
        JournalPayload::ProcedureNegativeReviewRecorded(value) => {
            negative_ids.contains(&value.negative_evidence_id)
        }
        JournalPayload::GlobalSupportContractRecorded(value) => owned_support_runtime
            .contracts
            .contains(&value.support_contract_revision_id),
        JournalPayload::GlobalSupportValidationRecorded(value) => owned_support_runtime
            .contracts
            .contains(&value.support_contract_ref),
        JournalPayload::DirtyTarget(value) => {
            dirty_targets_owned_support(&value, owned_support_runtime.contracts)
        }
        JournalPayload::OutboxEnqueued(value) => {
            owned_support_runtime.outbox_ids.contains(&value.outbox_id)
        }
        JournalPayload::JobState(value) => owned_support_runtime.job_ids.contains(&value.job_id),
        JournalPayload::RecallLedgerRecorded(value) => matches!(
            value.as_ref(),
            RecallLedgerEvent::NeedRecorded { need }
                if need.source_revision_ids.iter().any(|id| revision_ids.contains(id))
                    || need.recall_plan.applicable_procedure_revision
                        .is_some_and(|id| revision_ids.contains(&id))
        ),
        JournalPayload::SemanticDerivationRunRecorded(value) => {
            value.selected_direct_refs.iter().any(|reference| {
                reference
                    .parse::<RevisionId>()
                    .is_ok_and(|id| revision_ids.contains(&id))
            })
        }
        _ => false,
    })
}

struct OwnedSupportRuntime<'a> {
    contracts: &'a BTreeSet<RevisionId>,
    outbox_ids: &'a BTreeSet<String>,
    job_ids: &'a BTreeSet<evertrace_domain::ids::JobId>,
}

fn dirty_targets_owned_support(
    dirty: &DirtyTarget,
    support_contracts: &BTreeSet<RevisionId>,
) -> bool {
    dirty.target_kind == DirtyTargetKind::RuntimeJob
        && dirty
            .target_id
            .parse::<RevisionId>()
            .is_ok_and(|id| support_contracts.contains(&id))
}

fn journal_payload(row: &ObjectRow) -> Result<Option<JournalPayload>, StoreError> {
    // Typed projections are not journal payloads. Cue deletion uses the exact
    // source revision in the row header, which the cue decoder also validates.
    if crate::projections::recall_trigger_contract(row)?.is_some()
        || crate::session_import::restore_current(row)?.is_some()
    {
        return Ok(None);
    }
    if row.row_class == Some(ObjectRowClass::Projection)
        && matches!(
            row.object_kind.as_deref(),
            Some("l3_core_projection" | "wiki_projection" | "procedure_context_effect")
        )
    {
        return Ok(None);
    }
    let Some(payload) = row.payload_json.as_deref() else {
        return Ok(None);
    };
    serde_json::from_str(payload)
        .map(Some)
        .map_err(|_| StoreError::StoreCorrupt)
}

fn strictly_sorted<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn ledger_row(event: &ObjectDeletionLedgerEvent, seq: u64) -> Result<ObjectRow, StoreError> {
    let row = ObjectRow {
        row_id: format!("projection:object_deletion:{}", event.target.object_ref()),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Projection),
        object_family: None,
        object_kind: Some(OBJECT_DELETION_LEDGER_KIND.into()),
        object_id: None,
        current_revision_id: Some(format!("deletion-generation-{}", event.deletion_generation)),
        lifecycle: Some(
            match event.phase {
                ObjectDeletionPhase::Pending => "purge_pending",
                ObjectDeletionPhase::Purged => "purged",
            }
            .into(),
        ),
        epistemic: None,
        authority: Some("human".into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: None,
        worktree_id: None,
        task_id: None,
        workstream_id: None,
        session_id: None,
        payload_json: Some(
            JournalPayload::ObjectDeletionLedgerRecorded(Box::new(event.clone()))
                .canonical_json()?
                .into(),
        ),
        source_event_seq: seq,
        projection_generation: PROJECTION_GENERATION,
    };
    require_ledger_row(&row, event)?;
    Ok(row)
}

fn scope_purge_row(event: &ScopePurgeProgress, seq: u64) -> Result<ObjectRow, StoreError> {
    let repository_id = event.target.repository_id();
    let row = ObjectRow {
        row_id: format!("projection:scope_purge:repository:{repository_id}"),
        row_kind: ObjectRowKind::Data,
        row_class: Some(ObjectRowClass::Projection),
        object_family: None,
        object_kind: Some(SCOPE_PURGE_PROGRESS_KIND.into()),
        object_id: None,
        current_revision_id: Some(format!(
            "scope-purge-generation-{}",
            event.deletion_generation
        )),
        lifecycle: Some(
            match event.stage {
                ScopePurgeStage::Pending => "purge_pending",
                ScopePurgeStage::ProjectionClosed => "projection_closed",
                ScopePurgeStage::PhysicalDeleting => "physical_deleting",
                ScopePurgeStage::Purged => "purged",
            }
            .into(),
        ),
        epistemic: None,
        authority: Some("human".into()),
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: Some(repository_id.to_string()),
        worktree_id: None,
        task_id: None,
        workstream_id: None,
        session_id: None,
        payload_json: Some(
            JournalPayload::ScopePurgeProgressRecorded(Box::new(event.clone()))
                .canonical_json()?
                .into(),
        ),
        source_event_seq: seq,
        projection_generation: PROJECTION_GENERATION,
    };
    require_scope_purge_row(&row, event)?;
    Ok(row)
}

fn require_scope_purge_row(row: &ObjectRow, event: &ScopePurgeProgress) -> Result<(), StoreError> {
    let repository_id = event.target.repository_id();
    if !event.validate()
        || row.row_kind != ObjectRowKind::Data
        || row.row_class != Some(ObjectRowClass::Projection)
        || row.object_family.is_some()
        || row.object_kind.as_deref() != Some(SCOPE_PURGE_PROGRESS_KIND)
        || row.row_id != format!("projection:scope_purge:repository:{repository_id}")
        || row.object_id.is_some()
        || row.current_revision_id.as_deref()
            != Some(format!("scope-purge-generation-{}", event.deletion_generation).as_str())
        || row.lifecycle.as_deref()
            != Some(match event.stage {
                ScopePurgeStage::Pending => "purge_pending",
                ScopePurgeStage::ProjectionClosed => "projection_closed",
                ScopePurgeStage::PhysicalDeleting => "physical_deleting",
                ScopePurgeStage::Purged => "purged",
            })
        || row.authority.as_deref() != Some("human")
        || row.repository_id.as_deref() != Some(repository_id.to_string().as_str())
        || row.source_event_seq == 0
        || row.projection_generation != PROJECTION_GENERATION
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn require_ledger_row(
    row: &ObjectRow,
    event: &ObjectDeletionLedgerEvent,
) -> Result<(), StoreError> {
    if !event.validate()
        || row.row_kind != ObjectRowKind::Data
        || row.row_class != Some(ObjectRowClass::Projection)
        || row.object_family.is_some()
        || row.object_kind.as_deref() != Some(OBJECT_DELETION_LEDGER_KIND)
        || row.row_id != format!("projection:object_deletion:{}", event.target.object_ref())
        || row.object_id.is_some()
        || row.current_revision_id.as_deref()
            != Some(format!("deletion-generation-{}", event.deletion_generation).as_str())
        || row.lifecycle.as_deref()
            != Some(match event.phase {
                ObjectDeletionPhase::Pending => "purge_pending",
                ObjectDeletionPhase::Purged => "purged",
            })
        || row.authority.as_deref() != Some("human")
        || row.source_event_seq == 0
        || row.projection_generation != PROJECTION_GENERATION
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_domain::ids::AtomId;

    #[test]
    fn repository_scope_purge_command_cap_blocks_overflow() {
        assert_eq!(repository_scope_purge_command_event_count(0, 0, 0), Ok(2));
        assert_eq!(
            repository_scope_purge_command_event_count(16_383, 1, 0),
            Ok(u16::MAX)
        );
        assert_eq!(
            repository_scope_purge_command_event_count(16_384, 0, 0),
            Err(StoreError::ReconciliationDependencyOverflow)
        );
    }

    #[test]
    fn current_guard_is_singleton_while_history_still_closes() {
        let target = ObjectDeletionTarget::Atom {
            atom_id: AtomId::new_v7(),
        };
        let old_revision = RevisionId::new_v7();
        let current_revision = RevisionId::new_v7();
        let revisions = vec![
            ObjectDeletionRevisionFact {
                revision_id: old_revision,
                canonical_payload: "old-payload".into(),
                semantic_kind: "old-kind".into(),
                scope_identity: "old-scope".into(),
                source_derivation_refs: vec!["old-source".into()],
                current: false,
            },
            ObjectDeletionRevisionFact {
                revision_id: current_revision,
                canonical_payload: "current-payload".into(),
                semantic_kind: "current-kind".into(),
                scope_identity: "current-scope".into(),
                source_derivation_refs: vec!["current-source".into()],
                current: true,
            },
        ];
        assert_eq!(
            historical_source_derivation_refs(&revisions),
            vec!["current-source".to_owned(), "old-source".to_owned()]
        );
        let empty_observations = BTreeMap::new();
        let empty_receipts = BTreeMap::new();
        let empty_surfaces = BTreeMap::new();
        let preview = derive_object_deletion_preview(
            target,
            revisions,
            vec!["current-source".into()],
            ObjectDeletionSourceContext {
                other_live_source_refs: &BTreeSet::new(),
                source_observations: &empty_observations,
                source_receipts: &empty_receipts,
                evidence_surfaces: &empty_surfaces,
            },
            Vec::new(),
            Vec::new(),
            1,
        )
        .unwrap();
        let expected = ObjectDeletionGuards::derive(
            target,
            "current-kind",
            &["current-payload".into()],
            "current-scope",
            &["current-source".into()],
        )
        .unwrap();
        let old_aggregate = ObjectDeletionGuards::derive(
            target,
            "current-kind",
            &["current-payload".into(), "old-payload".into()],
            "current-scope",
            &["current-source".into(), "old-source".into()],
        )
        .unwrap();
        let rewritten_payload_same_source = ObjectDeletionGuards::derive(
            target,
            "current-kind",
            &["rewritten-payload".into()],
            "current-scope",
            &["current-source".into()],
        )
        .unwrap();
        let changed_cohort = ObjectDeletionGuards::derive(
            target,
            "current-kind",
            &["current-payload".into()],
            "current-scope",
            &["different-source".into()],
        )
        .unwrap();
        assert_eq!(preview.guards, expected);
        assert_ne!(preview.guards, old_aggregate);
        assert_eq!(
            preview.guards.source_derivation_guard_hash,
            rewritten_payload_same_source.source_derivation_guard_hash
        );
        assert_ne!(
            preview.guards.source_derivation_guard_hash,
            changed_cohort.source_derivation_guard_hash
        );
        let mut expected_revisions = vec![old_revision, current_revision];
        expected_revisions.sort();
        assert_eq!(preview.exact_revision_ids, expected_revisions);
    }
}
