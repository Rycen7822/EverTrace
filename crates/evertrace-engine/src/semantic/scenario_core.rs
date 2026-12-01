//! Scenario updates and Core/global-support proposal commands.
use std::collections::{BTreeMap, BTreeSet};

use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    ids::{AtomId, CommandId, CoreMembershipId, JobId},
    procedure::{ProcedureRevision, ProcedureScope},
    revision::RevisionId,
    semantic::{
        AcceptedProposalTarget, ActiveScenarioLineage, Atom, AtomAuthority, AtomKind,
        AtomLifecycleStatus, AtomProposalPayload, AtomScope, CORE_AUTOMATIC_GATE_REVISION,
        CoreAutomaticGateResults, CoreMembership, CoreMembershipProposalPayload, CoreScopeIdentity,
        GlobalSuccessorSupportContract, GlobalSupportState, GlobalSupportValidationEvent,
        ProcedureProposalPayload, ProposalAcceptanceAuthority, ProposalCreatedBy,
        ProposalEligibility, ProposalOperation, ProposalPayload, ProposalTargetId,
        ProposalTargetKind, RevisionProposal, Scenario, ScenarioScope, ScenarioStatus,
        ScenarioWorkstream, SupportThresholdSnapshot, UserAuthorizationMode,
    },
    work::{
        Attempt, AttemptAdoptionStatus, AttemptExecutionStatus, AttemptLifecycleStatus,
        AttemptVerification, EpisodeLifecycle, ExperimentRun, Task, TaskLifecycle, WorkArtifact,
        WorkEpisode, Workstream, WorkstreamStatus,
    },
};
use evertrace_store::{
    DirtyTarget, DirtyTargetKind, DurableJob, JobBudget, JobStatus, JournalCommand,
    JournalEventDraft, JournalPayload, JournalWriter, ObjectRowKind, OutboxEntry,
    ProjectionSnapshot, SemanticCurrentView, StoreError,
};

use crate::procedure::ProcedureUsageCurrentView;

use super::{
    AtomAcceptanceContext, ProposalCommandContext, ProposalResolution, RevisionProposalService,
    SemanticServiceError, SubmitProposalRequest,
    proposal::{
        ProposalAcceptanceAudit, accepted_proposal_successor,
        accepted_proposal_successor_with_audit,
    },
};

use evertrace_store::purge::SUPPORT_CLOSURE_ALGORITHM as SCENARIO_CORE_ALGORITHM;

#[derive(Clone, Debug)]
pub(crate) struct SupportReplacementSelection {
    pub(crate) validation_revision_id: RevisionId,
    pub(crate) initial_payload: ProposalPayload,
    pub(crate) target_kind: ProposalTargetKind,
    pub(crate) target_id: ProposalTargetId,
    pub(crate) base_revision_id: RevisionId,
}

#[derive(Clone, Debug)]
pub(crate) struct SupportDeprecateSelection {
    pub(crate) validation_revision_id: RevisionId,
    pub(crate) atom_id: AtomId,
    pub(crate) base_revision_id: RevisionId,
}

#[derive(Clone, Debug)]
pub(crate) struct SupportAtomAcceptance {
    pub(crate) validation_revision_id: RevisionId,
    pub(crate) atom_id: AtomId,
    pub(crate) base_revision_id: RevisionId,
    pub(crate) downstream_validations: Vec<GlobalSupportValidationEvent>,
}

#[derive(Clone, Debug)]
pub(crate) enum SupportReplacementLookup {
    Available(Box<SupportReplacementSelection>),
    Conflict { current_revision_id: RevisionId },
    Unavailable { reason: &'static str },
}

#[derive(Clone, Debug)]
pub(crate) enum SupportDeprecateLookup {
    Available(SupportDeprecateSelection),
    Conflict { current_revision_id: RevisionId },
    Unavailable { reason: &'static str },
}

impl SupportReplacementLookup {
    pub(crate) fn deprecate_lookup(&self) -> SupportDeprecateLookup {
        match self {
            Self::Available(selection) => {
                let ProposalTargetId::Atom(atom_id) = selection.target_id else {
                    return SupportDeprecateLookup::Unavailable {
                        reason: "support_deprecate_requires_global_atom",
                    };
                };
                SupportDeprecateLookup::Available(SupportDeprecateSelection {
                    validation_revision_id: selection.validation_revision_id,
                    atom_id,
                    base_revision_id: selection.base_revision_id,
                })
            }
            Self::Conflict {
                current_revision_id,
            } => SupportDeprecateLookup::Conflict {
                current_revision_id: *current_revision_id,
            },
            Self::Unavailable { reason } => SupportDeprecateLookup::Unavailable { reason },
        }
    }
}

pub(crate) fn select_support_replacement(
    snapshot: &ProjectionSnapshot,
    expected_validation_revision_id: RevisionId,
) -> Result<SupportReplacementLookup, SemanticServiceError> {
    let support = SupportProjectionView::from_snapshot(snapshot)?;
    let validation = support
        .validations
        .get(&expected_validation_revision_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    let current = support
        .current_validations
        .get(&validation.support_contract_ref)
        .ok_or(SemanticServiceError::InvalidInput)?;
    if current.validation_revision_id != expected_validation_revision_id {
        return Ok(SupportReplacementLookup::Conflict {
            current_revision_id: current.validation_revision_id,
        });
    }
    let contract = support
        .contracts
        .get(&validation.support_contract_ref)
        .ok_or(SemanticServiceError::InvalidInput)?;
    if contract.successor_revision_or_membership_ref != validation.successor_ref {
        return Err(SemanticServiceError::InvalidInput);
    }
    if validation.state == GlobalSupportState::Valid {
        return Ok(SupportReplacementLookup::Unavailable {
            reason: "support_replacement_requires_non_valid_support",
        });
    }
    let successor_revision_id = validation
        .successor_ref
        .parse::<RevisionId>()
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    let semantic = SemanticCurrentView::from_snapshot(snapshot)?;
    let procedures = ProcedureUsageCurrentView::from_snapshot(snapshot)?;
    let atom = semantic
        .atom_revisions
        .get(&successor_revision_id)
        .filter(|atom| {
            atom.scope == AtomScope::Global
                && atom.lifecycle_status == AtomLifecycleStatus::Active
                && semantic.atoms.get(&atom.atom_id) == Some(*atom)
        });
    let procedure = procedures
        .current_procedure_by_revision(successor_revision_id)
        .filter(|procedure| procedure.draft.scope == ProcedureScope::Global);
    match (atom, procedure) {
        (Some(atom), None) => Ok(SupportReplacementLookup::Available(Box::new(
            SupportReplacementSelection {
                validation_revision_id: expected_validation_revision_id,
                initial_payload: atom_replacement_payload(atom),
                target_kind: ProposalTargetKind::Atom,
                target_id: ProposalTargetId::Atom(atom.atom_id),
                base_revision_id: atom.revision_id,
            },
        ))),
        (None, Some(procedure)) => Ok(SupportReplacementLookup::Available(Box::new(
            SupportReplacementSelection {
                validation_revision_id: expected_validation_revision_id,
                initial_payload: procedure_replacement_payload(procedure),
                target_kind: ProposalTargetKind::Procedure,
                target_id: ProposalTargetId::Procedure(procedure.procedure_id),
                base_revision_id: procedure.revision_id,
            },
        ))),
        (None, None) => Ok(SupportReplacementLookup::Unavailable {
            reason: "support_replacement_target_unavailable",
        }),
        (Some(_), Some(_)) => Err(SemanticServiceError::InvalidInput),
    }
}

pub(crate) fn select_support_deprecate(
    snapshot: &ProjectionSnapshot,
    expected_validation_revision_id: RevisionId,
) -> Result<SupportDeprecateLookup, SemanticServiceError> {
    Ok(select_support_replacement(snapshot, expected_validation_revision_id)?.deprecate_lookup())
}

pub(crate) fn compose_support_deprecate(
    view: &SemanticCurrentView,
    context: ProposalCommandContext,
    selection: &SupportDeprecateSelection,
    reason: String,
) -> Result<ProposalResolution<RevisionProposal>, SemanticServiceError> {
    let payload = AtomProposalPayload::Deprecate { reason };
    payload
        .validate()
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    let validation_ref = selection.validation_revision_id.to_string();
    RevisionProposalService.submit(
        view,
        context,
        SubmitProposalRequest {
            target_kind: ProposalTargetKind::Atom,
            target_id: Some(ProposalTargetId::Atom(selection.atom_id)),
            base_revision_id: Some(selection.base_revision_id),
            operation: ProposalOperation::Deprecate,
            payload: ProposalPayload::Atom(Box::new(payload)),
            evidence_refs: vec![validation_ref.clone()],
            source_cohort_refs: vec![validation_ref],
            eligibility: ProposalEligibility::ManualRequired,
            created_by: ProposalCreatedBy::User,
        },
    )
}

pub(crate) fn select_support_atom_acceptance(
    snapshot: &ProjectionSnapshot,
    proposal: &RevisionProposal,
) -> Result<SupportAtomAcceptance, SemanticServiceError> {
    if proposal.target_kind != ProposalTargetKind::Atom
        || proposal.eligibility != ProposalEligibility::ManualRequired
        || proposal.created_by != ProposalCreatedBy::User
        || proposal.evidence_refs.len() != 1
        || proposal.evidence_refs != proposal.source_cohort_refs
        || !matches!(
            (&proposal.payload, proposal.operation),
            (ProposalPayload::Atom(payload), ProposalOperation::Replace)
                if matches!(payload.as_ref(), AtomProposalPayload::Replace { .. })
        ) && !matches!(
            (&proposal.payload, proposal.operation),
            (ProposalPayload::Atom(payload), ProposalOperation::Deprecate)
                if matches!(payload.as_ref(), AtomProposalPayload::Deprecate { .. })
        )
    {
        return Err(SemanticServiceError::UnsupportedTarget);
    }
    let validation_revision_id = proposal.evidence_refs[0]
        .parse::<RevisionId>()
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    let selection = match select_support_replacement(snapshot, validation_revision_id)? {
        SupportReplacementLookup::Available(selection) => selection,
        SupportReplacementLookup::Conflict { .. }
        | SupportReplacementLookup::Unavailable { .. } => {
            return Err(SemanticServiceError::BaseConflict);
        }
    };
    let ProposalTargetId::Atom(atom_id) = selection.target_id else {
        return Err(SemanticServiceError::UnsupportedTarget);
    };
    if proposal.target_id != Some(ProposalTargetId::Atom(atom_id))
        || proposal.base_revision_id != Some(selection.base_revision_id)
    {
        return Err(SemanticServiceError::BaseConflict);
    }
    match proposal.operation {
        ProposalOperation::Replace => selection
            .initial_payload
            .validate_support_replacement(&proposal.payload)
            .map_err(|_| SemanticServiceError::InvalidInput)?,
        ProposalOperation::Deprecate => {
            let ProposalPayload::Atom(payload) = &proposal.payload else {
                return Err(SemanticServiceError::UnsupportedTarget);
            };
            payload
                .validate()
                .map_err(|_| SemanticServiceError::InvalidInput)?;
        }
        _ => return Err(SemanticServiceError::UnsupportedTarget),
    }
    let support = SupportProjectionView::from_snapshot(snapshot)?;
    let mut downstream_validations = Vec::new();
    for (contract_id, contract) in &support.contracts {
        if contract
            .support_revision_refs
            .binary_search(&selection.base_revision_id)
            .is_err()
        {
            continue;
        }
        let current = support
            .current_validations
            .get(contract_id)
            .ok_or(SemanticServiceError::InvalidInput)?;
        downstream_validations.push(current.clone());
    }
    Ok(SupportAtomAcceptance {
        validation_revision_id,
        atom_id,
        base_revision_id: selection.base_revision_id,
        downstream_validations,
    })
}

pub(crate) fn validate_new_atom_supports(
    view: &SemanticCurrentView,
    base: &Atom,
    refs: &[RevisionId],
) -> Result<(), SemanticServiceError> {
    validate_current_support_refs(view, refs, base.revision_id)?;
    if !Atom::support_closure_available(Some(base.atom_id), refs, |id| view.atom_revisions.get(&id))
    {
        return Err(SemanticServiceError::InvalidInput);
    }
    Ok(())
}

pub(crate) fn procedure_support_repair_ready(
    snapshot: &ProjectionSnapshot,
    validation: RevisionId,
    base: RevisionId,
    changed_refs: Option<&[RevisionId]>,
) -> Result<bool, SemanticServiceError> {
    let support = SupportProjectionView::from_snapshot(snapshot)?;
    let Some(event) = support.validations.get(&validation) else {
        return Ok(false);
    };
    Ok(event.state == GlobalSupportState::Insufficient
        && event.successor_ref == base.to_string()
        && support.current_validations.get(&event.support_contract_ref) == Some(event)
        && {
            let procedures = ProcedureUsageCurrentView::from_snapshot(snapshot)?;
            procedures
                .current_procedure_by_revision(base)
                .is_some_and(|procedure| {
                    changed_refs.is_none_or(|refs| procedure.draft.support_revision_refs != refs)
                })
                && procedures.procedure_support_repair_ready(base)
        })
}

pub(crate) fn support_successor_fanout_payloads(
    selection: &SupportAtomAcceptance,
    config_hash: [u8; 32],
    occurred_at_us: i64,
) -> Result<Vec<JournalPayload>, SemanticServiceError> {
    support_revalidation_payloads(
        selection.base_revision_id,
        &selection.downstream_validations,
        config_hash,
        occurred_at_us,
    )
}

pub(super) fn conflict_support_payloads(
    snapshot: &ProjectionSnapshot,
    seeds: &BTreeSet<RevisionId>,
    config_hash: [u8; 32],
    occurred_at_us: i64,
) -> Result<Vec<JournalPayload>, SemanticServiceError> {
    let support = SupportProjectionView::from_snapshot(snapshot)?;
    let impacts = evertrace_store::projections::conflict_support_impacts(
        support.contracts.values(),
        seeds,
        true,
        |id| support.current_validations.get(id),
    )?;
    let mut payloads = Vec::new();
    for impact in impacts {
        payloads.extend(mark_support_pending(
            &impact.current_validation,
            impact.trigger_refs,
            config_hash,
            occurred_at_us,
        )?);
    }
    Ok(payloads)
}

pub(super) fn hold_pending_web_procedures(
    snapshot: &ProjectionSnapshot,
    events: &mut Vec<JournalEventDraft>,
) -> Result<(), SemanticServiceError> {
    use evertrace_store::projections::WEB_PROCEDURE_SUPPORT_HOLD_REVISION;
    let mut view = None;
    let mut holds = Vec::new();
    for event in events.iter_mut() {
        let JournalPayload::GlobalSupportValidationRecorded(pending) = &event.payload else {
            continue;
        };
        if pending.state != GlobalSupportState::RevalidationPending {
            continue;
        }
        if view.is_none() {
            view = Some(ProcedureUsageCurrentView::from_promotion_snapshot(
                snapshot,
            )?);
        }
        let view = view.as_ref().expect("Procedure view loaded");
        let refs = vec![pending.validation_revision_id.to_string()];
        if let Some(hold) = view.support_review_hold(pending, refs)? {
            event.algorithm_revision = WEB_PROCEDURE_SUPPORT_HOLD_REVISION.into();
            holds.push(JournalEventDraft::runtime(
                event.occurred_at_us,
                event.effective_config_hash,
                WEB_PROCEDURE_SUPPORT_HOLD_REVISION,
                hold,
            ));
        }
    }
    events.extend(holds);
    Ok(())
}

fn support_revalidation_payloads<'a>(
    base: RevisionId,
    downstream: impl IntoIterator<Item = &'a GlobalSupportValidationEvent>,
    config_hash: [u8; 32],
    occurred_at_us: i64,
) -> Result<Vec<JournalPayload>, SemanticServiceError> {
    let mut payloads = Vec::new();
    let trigger_refs = vec![base.to_string()];
    for validation in downstream {
        payloads.extend(mark_support_pending(
            validation,
            trigger_refs.clone(),
            config_hash,
            occurred_at_us,
        )?);
    }
    Ok(payloads)
}

pub(crate) fn compose_support_replacement(
    view: &SemanticCurrentView,
    context: ProposalCommandContext,
    selection: &SupportReplacementSelection,
    edited_payload: ProposalPayload,
) -> Result<ProposalResolution<RevisionProposal>, SemanticServiceError> {
    selection
        .initial_payload
        .validate_support_replacement(&edited_payload)
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    let validation_ref = selection.validation_revision_id.to_string();
    RevisionProposalService.submit(
        view,
        context,
        SubmitProposalRequest {
            target_kind: selection.target_kind,
            target_id: Some(selection.target_id),
            base_revision_id: Some(selection.base_revision_id),
            operation: ProposalOperation::Replace,
            payload: edited_payload,
            evidence_refs: vec![validation_ref.clone()],
            source_cohort_refs: vec![validation_ref],
            eligibility: ProposalEligibility::ManualRequired,
            created_by: ProposalCreatedBy::User,
        },
    )
}

fn atom_replacement_payload(atom: &Atom) -> ProposalPayload {
    ProposalPayload::Atom(Box::new(AtomProposalPayload::Replace {
        draft: atom.into(),
    }))
}

fn procedure_replacement_payload(procedure: &ProcedureRevision) -> ProposalPayload {
    ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Replace {
        draft: procedure.draft.clone(),
    }))
}

#[derive(Default)]
struct SupportProjectionView {
    contracts: BTreeMap<RevisionId, GlobalSuccessorSupportContract>,
    validations: BTreeMap<RevisionId, GlobalSupportValidationEvent>,
    current_validations: BTreeMap<RevisionId, GlobalSupportValidationEvent>,
    current_validation_seqs: BTreeMap<RevisionId, u64>,
}

impl SupportProjectionView {
    fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        let mut view = Self::default();
        for row in snapshot.data_rows() {
            if !matches!(
                row.object_kind.as_deref(),
                Some("global_support_contract" | "global_support_validation")
            ) {
                continue;
            }
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            payload.validate().map_err(|_| StoreError::StoreCorrupt)?;
            match payload {
                JournalPayload::GlobalSupportContractRecorded(contract) => {
                    if row.current_revision_id.as_deref()
                        != Some(contract.support_contract_revision_id.to_string().as_str())
                        || view
                            .contracts
                            .insert(contract.support_contract_revision_id, *contract)
                            .is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                JournalPayload::GlobalSupportValidationRecorded(validation) => {
                    if row.current_revision_id.as_deref()
                        != Some(validation.validation_revision_id.to_string().as_str())
                        || view
                            .validations
                            .insert(validation.validation_revision_id, (*validation).clone())
                            .is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    let replace = match view
                        .current_validation_seqs
                        .get(&validation.support_contract_ref)
                    {
                        Some(seq) if *seq == row.source_event_seq => {
                            return Err(StoreError::StoreCorrupt);
                        }
                        Some(seq) => *seq < row.source_event_seq,
                        None => true,
                    };
                    if replace {
                        view.current_validation_seqs
                            .insert(validation.support_contract_ref, row.source_event_seq);
                        view.current_validations
                            .insert(validation.support_contract_ref, *validation);
                    }
                }
                _ => return Err(StoreError::StoreCorrupt),
            }
        }
        Ok(view)
    }
}

pub(crate) fn global_atom_support_payloads(
    view: &SemanticCurrentView,
    atom: &Atom,
    proposal: &RevisionProposal,
    occurred_at_us: i64,
) -> Result<Vec<JournalPayload>, SemanticServiceError> {
    if !matches!(atom.scope, AtomScope::Global)
        || atom.authority != AtomAuthority::UserExplicit
        || atom
            .user_authorization_provenance
            .as_ref()
            .is_none_or(|value| {
                let authorized = match value.mode {
                    UserAuthorizationMode::TuiAcceptance => true,
                    UserAuthorizationMode::WebAcceptance => proposal.acceptance.as_ref().is_some_and(|audit| {
                        matches!(&audit.authority_basis, ProposalAcceptanceAuthority::WebAcceptance { intent, .. }
                            if intent.reauthorization.is_some()
                                || intent.is_plain_global_creation(proposal)
                                || (intent.edit().is_none() && proposal.atom_support_replacement().is_some()))
                    }),
                    _ => false,
                };
                !authorized || value.authorized_scope_ceiling != AtomScope::Global
            })
    {
        return Err(SemanticServiceError::InvalidInput);
    }
    let support_refs = atom.supports_revision_refs.clone();
    validate_current_support_refs(view, &support_refs, atom.revision_id)?;
    global_support_payloads(
        atom.revision_id.to_string(),
        support_refs,
        proposal,
        serde_json::to_string(&atom.applicability_expr)
            .map_err(|_| SemanticServiceError::InvalidInput)?,
        SupportThresholdSnapshot {
            minimum_surviving_support: 1,
            require_authorization: true,
        },
        occurred_at_us,
    )
}

pub(crate) fn validate_current_support_refs(
    view: &SemanticCurrentView,
    support_refs: &[RevisionId],
    successor: RevisionId,
) -> Result<(), SemanticServiceError> {
    if support_refs.is_empty() || support_refs.contains(&successor) {
        return Err(SemanticServiceError::InvalidInput);
    }
    for support_ref in support_refs {
        let support = view
            .atom_revisions
            .get(support_ref)
            .ok_or(SemanticServiceError::InvalidInput)?;
        if support.lifecycle_status != AtomLifecycleStatus::Active
            || view
                .atoms
                .get(&support.atom_id)
                .is_none_or(|current| current.revision_id != *support_ref)
        {
            return Err(SemanticServiceError::InvalidInput);
        }
    }
    Ok(())
}

pub(crate) fn global_support_payloads(
    successor_ref: String,
    support_refs: Vec<RevisionId>,
    proposal: &RevisionProposal,
    applicability_json: String,
    threshold: SupportThresholdSnapshot,
    occurred_at_us: i64,
) -> Result<Vec<JournalPayload>, SemanticServiceError> {
    threshold
        .validate()
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    if support_refs.len() < usize::from(threshold.minimum_surviving_support) {
        return Err(SemanticServiceError::InvalidInput);
    }
    let support_contract_ref = RevisionId::new_v7();
    let contract = GlobalSuccessorSupportContract {
        support_contract_revision_id: support_contract_ref,
        successor_revision_or_membership_ref: successor_ref.clone(),
        evidence_cohort_hash: digest_revisions("evertrace.support.cohort", &support_refs)?,
        applicability_contract_hash: sha256(
            "evertrace.support.applicability",
            1,
            &CanonicalValue::String(applicability_json),
        )
        .map_err(|_| SemanticServiceError::InvalidInput)?,
        support_revision_refs: support_refs.clone(),
        authorization_revision_refs: vec![proposal.proposal_revision_id],
        support_threshold_snapshot: threshold,
        promotion_proposal_revision_id: proposal.proposal_revision_id,
        promotion_validator_revision: 1,
        created_at_us: occurred_at_us,
    };
    let validation = GlobalSupportValidationEvent {
        validation_revision_id: RevisionId::new_v7(),
        support_contract_ref,
        successor_ref,
        dependency_generation: 1,
        state: GlobalSupportState::Valid,
        provenance_degraded: false,
        surviving_support_refs: support_refs,
        invalid_or_missing_refs: Vec::new(),
        trigger_refs: Vec::new(),
        validator_revision: 1,
        created_at_us: occurred_at_us,
    };
    let dirty = DirtyTarget {
        target_kind: DirtyTargetKind::RuntimeJob,
        target_id: support_contract_ref.to_string(),
        algorithm_revision: SCENARIO_CORE_ALGORITHM.into(),
        source_watermark: 1,
    };
    Ok(vec![
        JournalPayload::GlobalSupportContractRecorded(Box::new(contract)),
        JournalPayload::GlobalSupportValidationRecorded(Box::new(validation)),
        JournalPayload::DirtyTarget(dirty.clone()),
        JournalPayload::OutboxEnqueued(OutboxEntry {
            outbox_id: format!("support:{support_contract_ref}:1"),
            dirty,
        }),
    ])
}

pub struct ScenarioCompiler;

impl ScenarioCompiler {
    pub fn compile(
        snapshot: &ProjectionSnapshot,
        scope: ScenarioScope,
        previous: Option<&Scenario>,
    ) -> Result<Option<Scenario>, SemanticServiceError> {
        Self::compile_rows(snapshot.frontier, &snapshot.rows, scope, previous)
    }

    pub(crate) fn compile_rows(
        frontier: u64,
        rows: &[evertrace_store::ObjectRow],
        scope: ScenarioScope,
        previous: Option<&Scenario>,
    ) -> Result<Option<Scenario>, SemanticServiceError> {
        scope
            .validate()
            .map_err(|_| SemanticServiceError::InvalidInput)?;
        let view = ScenarioView::from_rows(rows)?;
        let task = view
            .tasks
            .get(&scope.task_id)
            .map(|value| &value.0)
            .ok_or(SemanticServiceError::InvalidInput)?;
        let mut workstreams = view
            .workstreams
            .values()
            .map(|value| &value.0)
            .filter(|value| workstream_in_scope(value, &scope))
            .collect::<Vec<_>>();
        workstreams.sort_by_key(|value| value.workstream_id);
        let workstream_ids = workstreams
            .iter()
            .map(|value| value.workstream_id)
            .collect::<BTreeSet<_>>();
        let mut episodes = view
            .episodes
            .values()
            .map(|value| &value.0)
            .filter(|value| workstream_ids.contains(&value.workstream_id))
            .collect::<Vec<_>>();
        episodes.sort_by_key(|value| value.revision_id);
        let mut attempts = view
            .attempts
            .values()
            .map(|value| &value.0)
            .filter(|value| workstream_ids.contains(&value.workstream_id))
            .collect::<Vec<_>>();
        attempts.sort_by_key(|value| value.attempt_id);
        let active_attempts = attempts
            .iter()
            .copied()
            .filter(|value| {
                value.lifecycle_status == AttemptLifecycleStatus::Active
                    && value.execution_status == AttemptExecutionStatus::Active
            })
            .collect::<Vec<_>>();
        let integrated = attempts
            .iter()
            .copied()
            .filter(|value| {
                value.execution_status == AttemptExecutionStatus::Completed
                    && value.adoption_status == AttemptAdoptionStatus::Integrated
                    && value.verification == AttemptVerification::Passed
            })
            .collect::<Vec<_>>();
        let mut atoms = view
            .atoms
            .values()
            .map(|value| &value.0)
            .filter(|value| {
                atom_in_scope(value, &scope)
                    && value.lifecycle_status == AtomLifecycleStatus::Active
            })
            .collect::<Vec<_>>();
        atoms.sort_by_key(|value| value.revision_id);
        let mut constraints = atoms
            .iter()
            .filter(|value| value.kind == AtomKind::Constraint)
            .map(|value| value.revision_id)
            .collect::<Vec<_>>();
        let mut decisions = atoms
            .iter()
            .filter(|value| value.kind == AtomKind::Decision)
            .map(|value| value.revision_id)
            .collect::<Vec<_>>();
        let mut support_atom_ids = atoms.iter().map(|value| value.atom_id).collect::<Vec<_>>();
        constraints.sort();
        constraints.dedup();
        decisions.sort();
        decisions.dedup();
        support_atom_ids.sort();
        support_atom_ids.dedup();
        let active_workstreams_exact = workstreams
            .iter()
            .copied()
            .filter(|value| value.status == WorkstreamStatus::Active)
            .collect::<Vec<_>>();
        let active_workstream = match active_workstreams_exact.as_slice() {
            [only] => Some(*only),
            _ => None,
        };
        let active_episode = active_workstream
            .and_then(|stream| stream.active_episode_id)
            .and_then(|episode_id| view.episodes.get(&episode_id))
            .map(|value| &value.0)
            .filter(|episode| episode.lifecycle_status == EpisodeLifecycle::Open);
        let active_lineage_attempts = active_attempts
            .iter()
            .copied()
            .filter(|attempt| {
                active_workstream
                    .is_some_and(|stream| attempt.workstream_id == stream.workstream_id)
                    && active_episode
                        .is_some_and(|episode| attempt.episode_id == Some(episode.episode_id))
            })
            .collect::<Vec<_>>();
        if active_lineage_attempts.len() > 1 {
            return Err(SemanticServiceError::ImmutableConflict);
        }
        let active_attempt = active_lineage_attempts.first().copied();
        let mut unresolved = active_attempts
            .iter()
            .flat_map(|value| value.competing_group_ids.iter().copied())
            .collect::<Vec<_>>();
        unresolved.sort();
        unresolved.dedup();
        let mut current_state = integrated
            .iter()
            .flat_map(|value| value.outcome_refs.iter().cloned())
            .collect::<Vec<_>>();
        current_state.sort();
        current_state.dedup();
        let mut completed_outcomes = current_state.clone();
        let mut active_failures = attempts
            .iter()
            .filter_map(|value| value.failure_signature.clone())
            .collect::<Vec<_>>();
        active_failures.sort();
        active_failures.dedup();
        let mut open_loops = episodes
            .iter()
            .filter(|value| value.lifecycle_status == EpisodeLifecycle::Open)
            .flat_map(|value| value.open_loops.iter().cloned())
            .collect::<Vec<_>>();
        open_loops.sort();
        open_loops.dedup();
        let mut active_workstreams = workstreams
            .iter()
            .filter(|value| {
                matches!(
                    value.status,
                    WorkstreamStatus::Active | WorkstreamStatus::Paused
                )
            })
            .map(|value| ScenarioWorkstream {
                workstream_id: value.workstream_id,
                phase_kind: value.phase_contract.phase_kind,
                open_episode_id: value.active_episode_id,
            })
            .collect::<Vec<_>>();
        active_workstreams.sort_by_key(|value| value.workstream_id);
        let mut running_experiment_refs = view
            .experiments
            .values()
            .map(|value| &value.0)
            .filter(|value| {
                workstream_ids.contains(&value.workstream_id)
                    && value.execution_status == evertrace_domain::work::RunExecutionStatus::Running
            })
            .map(|value| value.run_id)
            .collect::<Vec<_>>();
        running_experiment_refs.sort();
        running_experiment_refs.dedup();
        let mut relevant_artifacts = view
            .artifacts
            .values()
            .map(|value| &value.0)
            .filter(|value| {
                value.revision.scope.task_id() == Some(scope.task_id)
                    && value.revision.scope.repository_id() == scope.repository_instance_id
            })
            .map(|value| value.work_artifact_id)
            .collect::<Vec<_>>();
        relevant_artifacts.sort();
        relevant_artifacts.dedup();
        let status = if task.lifecycle == TaskLifecycle::Active {
            ScenarioStatus::Active
        } else {
            ScenarioStatus::Closed
        };
        let revision = Scenario {
            scenario_id: scope
                .scenario_id()
                .map_err(|_| SemanticServiceError::InvalidInput)?,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: previous.map(|value| value.revision_id),
            revision_generation: previous.map_or(1, |value| value.revision_generation + 1),
            scope,
            active_worktree_snapshot_id: active_episode
                .and_then(|value| value.entry_worktree_snapshot_id),
            worktree_lineage_refs: active_workstream
                .map_or_else(Vec::new, |value| value.worktree_lineage_refs.clone()),
            status,
            goal: task.canonical_goal.clone(),
            current_state,
            active_lineage: ActiveScenarioLineage {
                active_workstream_id: active_workstream.map(|v| v.workstream_id),
                active_episode_id: active_episode.map(|v| v.episode_id),
                active_attempt_id: active_attempt.map(|v| v.attempt_id),
                unresolved_competing_group_ids: unresolved,
            },
            active_workstreams,
            running_experiment_refs,
            constraints,
            decisions,
            open_loops,
            active_failures,
            completed_outcomes: {
                completed_outcomes.sort();
                completed_outcomes.dedup();
                completed_outcomes
            },
            relevant_artifacts,
            support_atom_ids,
            source_watermark: frontier,
        };
        revision
            .validate()
            .map_err(|_| SemanticServiceError::InvalidInput)?;
        if previous.is_some_and(|value| same_scenario_content(value, &revision)) {
            return Ok(None);
        }
        if let Some(previous) = previous {
            previous
                .validate_successor(&revision)
                .map_err(|_| SemanticServiceError::ImmutableConflict)?;
        }
        Ok(Some(revision))
    }

    pub fn journal_command(
        command_id: CommandId,
        scenario: Scenario,
        effective_config_hash: [u8; 32],
        occurred_at_us: i64,
    ) -> Result<JournalCommand, SemanticServiceError> {
        scenario
            .validate()
            .map_err(|_| SemanticServiceError::InvalidInput)?;
        JournalCommand::new(
            command_id,
            vec![draft(
                occurred_at_us,
                effective_config_hash,
                JournalPayload::ScenarioRecorded(Box::new(scenario)),
            )],
        )
        .map_err(SemanticServiceError::Store)
    }
}

pub(crate) async fn advance_scenarios(
    writer: &crate::WriterHandle,
    current: &evertrace_store::CurrentFacts,
    runtime: &evertrace_capture::RuntimeSnapshot,
) -> Result<crate::maintenance::BackgroundProgress, crate::maintenance::BackgroundSchedulerError> {
    use crate::maintenance::{BackgroundProgress, BackgroundSchedulerError as Error};
    let scope_key = |scope: &ScenarioScope| {
        (
            scope.task_id,
            scope.repository_instance_id,
            scope.worktree_instance_id,
        )
    };
    let mut tasks = BTreeSet::new();
    let mut workstreams: BTreeMap<evertrace_domain::ids::WorkstreamId, (Workstream, u64)> =
        BTreeMap::new();
    let mut scenarios: BTreeMap<_, Scenario> = BTreeMap::new();
    for row in current.other_data_rows() {
        let Some(kind) = row.object_kind.as_deref() else {
            continue;
        };
        if !matches!(kind, "task" | "workstream" | "scenario") {
            continue;
        }
        let Some(json) = row.payload_json.as_deref() else {
            return Err(Error::Store);
        };
        let payload: JournalPayload = serde_json::from_str(json).map_err(|_| Error::Store)?;
        match payload {
            JournalPayload::TaskRecorded(task) => {
                tasks.insert(task.task_id);
            }
            JournalPayload::WorkstreamRecorded(stream) => {
                replace_seq(
                    &mut workstreams,
                    stream.workstream_id,
                    *stream,
                    row.source_event_seq,
                );
            }
            JournalPayload::ScenarioRecorded(scenario) => {
                let key = scope_key(&scenario.scope);
                let replace = scenarios
                    .get(&key)
                    .is_none_or(|old| old.revision_generation < scenario.revision_generation);
                if replace {
                    scenarios.insert(key, *scenario);
                }
            }
            _ => return Err(Error::Store),
        }
    }
    let mut scopes = BTreeMap::new();
    for (stream, _) in workstreams.values() {
        if tasks.contains(&stream.task_id) {
            let scope = ScenarioScope {
                task_id: stream.task_id,
                repository_instance_id: stream.repository_instance_id,
                worktree_instance_id: stream.active_worktree_instance_id,
            };
            scopes.insert(scope_key(&scope), scope);
        }
    }
    for (key, scenario) in &scenarios {
        if tasks.contains(&key.0) {
            scopes.entry(*key).or_insert_with(|| scenario.scope.clone());
        }
    }
    for (key, scope) in scopes {
        let next = match ScenarioCompiler::compile_rows(
            current.frontier(),
            current.other_rows(),
            scope,
            scenarios.get(&key),
        ) {
            Ok(Some(scenario)) => scenario,
            Ok(None)
            | Err(SemanticServiceError::ImmutableConflict | SemanticServiceError::InvalidInput) => {
                continue;
            }
            Err(_) => return Err(Error::Store),
        };
        let occurred_at_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .ok_or(Error::Store)?;
        let command = ScenarioCompiler::journal_command(
            CommandId::new_v7(),
            next,
            runtime.effective_config_hash,
            occurred_at_us,
        )
        .map_err(|_| Error::Store)?;
        return match writer
            .commit_if_frontier(command, occurred_at_us, current.frontier())
            .await
        {
            Ok(_) => Ok(BackgroundProgress {
                completed: 1,
                retryable: true,
            }),
            Err(crate::WriterActorError::StaleFrontier) => Ok(BackgroundProgress {
                completed: 0,
                retryable: true,
            }),
            Err(_) => Err(Error::Writer),
        };
    }
    Ok(BackgroundProgress::default())
}

pub(crate) fn current_core_candidate<'a>(
    view: &'a SemanticCurrentView,
    scope: &CoreScopeIdentity,
    revision: RevisionId,
    at: i64,
) -> Option<&'a Atom> {
    scope
        .reviewable_atom(revision, view.atoms.values())
        .filter(|atom| {
            atom.validity_interval.contains(at) && !view.unresolved_conflicts().contains(&revision)
        })
}

pub fn submit_core_conflict_proposal(
    view: &SemanticCurrentView,
    context: ProposalCommandContext,
    left: RevisionId,
    right: RevisionId,
    scope_identity: CoreScopeIdentity,
    evidence_refs: Vec<String>,
) -> Result<ProposalResolution<RevisionProposal>, SemanticServiceError> {
    if left == right || evidence_refs.is_empty() {
        return Err(SemanticServiceError::InvalidInput);
    }
    RevisionProposalService.submit(
        view,
        context,
        SubmitProposalRequest {
            target_kind: ProposalTargetKind::CoreMembership,
            target_id: None,
            base_revision_id: None,
            operation: ProposalOperation::Create,
            payload: ProposalPayload::CoreMembership(Box::new(
                CoreMembershipProposalPayload::ResolveConflict {
                    left_atom_revision_id: left,
                    right_atom_revision_id: right,
                    scope_identity,
                },
            )),
            evidence_refs: evidence_refs.clone(),
            source_cohort_refs: evidence_refs,
            eligibility: ProposalEligibility::ManualRequired,
            created_by: ProposalCreatedBy::Agent,
        },
    )
}

#[derive(Debug)]
pub struct AcceptedCoreMembershipCommand {
    pub proposal: Box<RevisionProposal>,
    pub membership: Box<CoreMembership>,
    pub command: JournalCommand,
}

#[derive(Clone, Debug)]
pub enum CoreMembershipAcceptanceContext {
    Tui(AtomAcceptanceContext),
    Web(AtomAcceptanceContext),
    Automatic(ProposalAcceptanceAuthority),
}

pub(crate) fn core_automatic_job(
    proposal: &RevisionProposal,
    frontier: u64,
    config_hash: [u8; 32],
) -> DurableJob {
    use evertrace_store::projections::CORE_AUTOMATIC_JOB;
    let target = proposal.proposal_revision_id.to_string();
    DurableJob {
        job_id: JobId::new_v7(),
        idempotency_key: format!("{CORE_AUTOMATIC_JOB}:{target}"),
        target_revision: target,
        target_watermark: frontier,
        target_generation: 1,
        kind: CORE_AUTOMATIC_JOB.into(),
        algorithm_revision: CORE_AUTOMATIC_JOB.into(),
        model_id: None,
        priority: 0,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash,
        budget: core_automatic_budget(),
        terminal: None,
        lease_until_us: None,
    }
}

pub(crate) fn core_automatic_budget() -> JobBudget {
    JobBudget {
        max_items: 1,
        max_bytes: None,
        max_input_tokens: None,
        max_output_tokens: None,
        max_calls: None,
        max_wall_time_ms: 1000,
    }
}

pub(crate) struct CoreAutomaticInputs<'a> {
    pub atom: &'a Atom,
    pub original_acceptance: RevisionId,
    pub support_validation: RevisionId,
    validation_frontier: u64,
}

pub(crate) fn core_automatic_inputs<'a>(
    snapshot: &ProjectionSnapshot,
    view: &'a SemanticCurrentView,
    proposal: &RevisionProposal,
    at: i64,
) -> Result<Option<CoreAutomaticInputs<'a>>, SemanticServiceError> {
    let Some((revision, scope @ CoreScopeIdentity::Global)) = proposal.core_creation() else {
        return Ok(None);
    };
    if !proposal.status.is_open() {
        return Ok(None);
    }
    let Some(atom) = current_core_candidate(view, scope, revision, at) else {
        return Ok(None);
    };
    if atom.applicability_expr.validate().is_err() {
        return Ok(None);
    }
    let Some(original) = atom.accepted_proposal_revision_id else {
        return Ok(None);
    };
    if !view
        .proposal_revisions
        .get(&original)
        .and_then(|p| p.acceptance.as_ref())
        .is_some_and(|audit| audit.authorizes_exact_global_atom(atom))
    {
        return Ok(None);
    }
    let mut memberships = BTreeMap::new();
    for row in snapshot
        .data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("core_membership"))
    {
        let JournalPayload::CoreMembershipRecorded(member) = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?,
        )
        .map_err(|_| StoreError::StoreCorrupt)?
        else {
            return Err(SemanticServiceError::Store(StoreError::StoreCorrupt));
        };
        let head = memberships
            .entry(member.core_membership_id)
            .or_insert_with(|| (member.clone(), row.source_event_seq));
        if row.source_event_seq > head.1 {
            *head = (member, row.source_event_seq);
        }
    }
    if memberships.values().any(|(member, _)| {
        member.active
            && member.scope_identity == CoreScopeIdentity::Global
            && view
                .atom_revisions
                .get(&member.atom_revision_id)
                .is_some_and(|other| atom.core_nomination_equivalent(other))
    }) {
        return Ok(None);
    }
    let support = SupportProjectionView::from_snapshot(snapshot)?;
    let key = revision.to_string();
    let validation = support
        .current_validations
        .values()
        .find(|v| v.successor_ref == key);
    Ok(validation
        .filter(|v| v.state == GlobalSupportState::Valid && v.invalid_or_missing_refs.is_empty())
        .map(|v| CoreAutomaticInputs {
            atom,
            original_acceptance: original,
            support_validation: v.validation_revision_id,
            validation_frontier: snapshot.frontier,
        }))
}

pub(crate) fn compile_automatic_core(
    view: &SemanticCurrentView,
    proposal: &RevisionProposal,
    context: ProposalCommandContext,
    validator_job_id: JobId,
    input: CoreAutomaticInputs<'_>,
    protected_observations_verified: u16,
) -> Result<AcceptedCoreMembershipCommand, SemanticServiceError> {
    let atom = input.atom;
    let source = atom
        .user_authorization_provenance
        .as_ref()
        .ok_or(SemanticServiceError::InvalidInput)?;
    let authority = ProposalAcceptanceAuthority::CoreAutomatic {
        user_source_observation_ref: source.user_source_observation_ref,
        atom_acceptance_revision_id: input.original_acceptance,
        support_validation_revision_id: input.support_validation,
        validator_revision: CORE_AUTOMATIC_GATE_REVISION,
        ceiling: evertrace_domain::config::PromotionLevel::FullAuto,
        validator_job_id,
        gate_results: Some(CoreAutomaticGateResults {
            validation_frontier: input.validation_frontier,
            current_active_atom: true,
            exact_global_authorization: true,
            applicability_valid: true,
            validity_current: atom.validity_interval.contains(context.occurred_at_us),
            conflict_free: true,
            no_equivalent_member: true,
            current_support_valid: true,
            protected_observations_verified,
        }),
    };
    compile_core_membership(
        view,
        proposal,
        context,
        CoreMembershipAcceptanceContext::Automatic(authority),
        atom,
        CoreMembershipId::new_v7(),
        SupportThresholdSnapshot {
            minimum_surviving_support: 1,
            require_authorization: true,
        },
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn accept_core_membership(
    view: &SemanticCurrentView,
    context: ProposalCommandContext,
    proposal_id: evertrace_domain::ids::RevisionProposalId,
    acceptance_context: CoreMembershipAcceptanceContext,
    atom: &Atom,
    membership_id: CoreMembershipId,
    threshold: SupportThresholdSnapshot,
) -> Result<AcceptedCoreMembershipCommand, SemanticServiceError> {
    let proposal = view
        .proposals
        .get(&proposal_id)
        .ok_or(SemanticServiceError::InvalidInput)?;
    compile_core_membership(
        view,
        proposal,
        context,
        acceptance_context,
        atom,
        membership_id,
        threshold,
        None,
    )
}

pub(super) fn replace_core_membership(
    view: &SemanticCurrentView,
    proposal: &RevisionProposal,
    context: ProposalCommandContext,
    authority: AtomAcceptanceContext,
    old: (&CoreMembership, &Atom),
    atom: &Atom,
) -> Result<JournalCommand, SemanticServiceError> {
    compile_core_membership(
        view,
        proposal,
        context,
        CoreMembershipAcceptanceContext::Web(authority),
        atom,
        old.0.core_membership_id,
        SupportThresholdSnapshot {
            minimum_surviving_support: 1,
            require_authorization: true,
        },
        Some(old),
    )
    .map(|value| value.command)
}

#[allow(clippy::too_many_arguments)]
fn compile_core_membership(
    view: &SemanticCurrentView,
    proposal: &RevisionProposal,
    context: ProposalCommandContext,
    acceptance_context: CoreMembershipAcceptanceContext,
    atom: &Atom,
    membership_id: CoreMembershipId,
    threshold: SupportThresholdSnapshot,
    predecessor: Option<(&CoreMembership, &Atom)>,
) -> Result<AcceptedCoreMembershipCommand, SemanticServiceError> {
    let (revision, scope_identity) = match predecessor {
        None => proposal
            .core_creation()
            .ok_or(SemanticServiceError::UnsupportedTarget)?,
        Some((member, old)) => {
            let (id, base, revision, scope) = proposal
                .core_member_base()
                .ok_or(SemanticServiceError::InvalidInput)?;
            if id != member.core_membership_id
                || base != member.membership_revision_id
                || revision != old.revision_id
                || !scope.matches_protected_conflict_pair(old, atom)
            {
                return Err(SemanticServiceError::InvalidInput);
            }
            (
                proposal
                    .core_replacement_atom()
                    .ok_or(SemanticServiceError::InvalidInput)?,
                scope,
            )
        }
    };
    if !proposal.status.is_open()
        || revision != atom.revision_id
        || atom.validate().is_err()
        || !matches!(
            atom.authority,
            AtomAuthority::UserExplicit | AtomAuthority::ProjectPolicy
        )
        || atom.kind != AtomKind::Constraint
        || atom.lifecycle_status != AtomLifecycleStatus::Active
    {
        return Err(SemanticServiceError::InvalidInput);
    }
    threshold
        .validate()
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    let scope = match atom.scope {
        AtomScope::Global => CoreScopeIdentity::Global,
        AtomScope::Repository {
            repository_instance_id,
        } => CoreScopeIdentity::Repository(repository_instance_id),
        _ => return Err(SemanticServiceError::InvalidInput),
    };
    if &scope != scope_identity {
        return Err(SemanticServiceError::InvalidInput);
    }
    let support_contract_ref = RevisionId::new_v7();
    let membership_revision_id = RevisionId::new_v7();
    let target = AcceptedProposalTarget::CoreMembership {
        core_membership_id: membership_id,
        membership_revision_id,
    };
    let accepted_revision_id = RevisionId::new_v7();
    let (accepted, mut payloads) = match acceptance_context {
        CoreMembershipAcceptanceContext::Tui(value)
        | CoreMembershipAcceptanceContext::Web(value) => {
            use evertrace_domain::semantic::ProposalAcceptanceAuthority;
            let allowed = match value.authority_basis()? {
                ProposalAcceptanceAuthority::TuiAcceptance {
                    authorized_scope_ceiling,
                    ..
                } => authorized_scope_ceiling.contains(&atom.scope),
                ProposalAcceptanceAuthority::WebAcceptance {
                    authorized_scope_ceiling,
                    ..
                } => {
                    authorized_scope_ceiling == atom.scope
                        && current_core_candidate(
                            view,
                            scope_identity,
                            revision,
                            context.occurred_at_us,
                        ) == Some(atom)
                }
                _ => false,
            };
            if !allowed {
                return Err(SemanticServiceError::InvalidInput);
            }
            accepted_proposal_successor(proposal, &context, &value, accepted_revision_id, target)?
        }
        CoreMembershipAcceptanceContext::Automatic(authority) => {
            let ProposalAcceptanceAuthority::CoreAutomatic {
                user_source_observation_ref,
                ..
            } = &authority
            else {
                return Err(SemanticServiceError::InvalidInput);
            };
            let mut eligible = proposal.clone();
            eligible.eligibility = ProposalEligibility::AutoEligibleFull;
            accepted_proposal_successor_with_audit(
                &eligible,
                &context,
                accepted_revision_id,
                target,
                ProposalAcceptanceAudit {
                    reviewer_identity: evertrace_store::projections::CORE_AUTOMATIC_JOB.into(),
                    acceptance_event_ref: user_source_observation_ref.to_string(),
                    authority_basis: authority,
                },
            )?
        }
    };
    if let Some((_, old)) = predecessor {
        let Some(audit) = &accepted.acceptance else {
            return Err(SemanticServiceError::InvalidInput);
        };
        let ProposalAcceptanceAuthority::WebAcceptance {
            user_source_observation_ref,
            ..
        } = &audit.authority_basis
        else {
            return Err(SemanticServiceError::InvalidInput);
        };
        let retired = old
            .core_withdrawal_successor(
                RevisionId::new_v7(),
                *user_source_observation_ref,
                context.occurred_at_us,
            )
            .map_err(|_| SemanticServiceError::InvalidInput)?;
        payloads.push(JournalPayload::AtomRecorded(Box::new(retired)));
    }
    let membership = CoreMembership {
        core_membership_id: membership_id,
        membership_revision_id,
        atom_revision_id: atom.revision_id,
        scope_identity: scope,
        support_contract_ref,
        authorization_revision_refs: vec![accepted.proposal_revision_id],
        supersedes_membership_revision_id: predecessor
            .map(|(previous, _)| previous.membership_revision_id),
        created_by_acceptance_ref: accepted.proposal_revision_id,
        active: true,
    };
    let contract = evertrace_store::projections::core_membership_support_contract(
        &membership,
        atom,
        threshold,
        context.occurred_at_us,
    )
    .map_err(|_| SemanticServiceError::InvalidInput)?;
    let validation = GlobalSupportValidationEvent {
        validation_revision_id: RevisionId::new_v7(),
        support_contract_ref,
        successor_ref: membership_revision_id.to_string(),
        dependency_generation: 1,
        state: GlobalSupportState::Valid,
        provenance_degraded: false,
        surviving_support_refs: vec![atom.revision_id],
        invalid_or_missing_refs: Vec::new(),
        trigger_refs: Vec::new(),
        validator_revision: 1,
        created_at_us: context.occurred_at_us,
    };
    let dirty = DirtyTarget {
        target_kind: DirtyTargetKind::RuntimeJob,
        target_id: support_contract_ref.to_string(),
        algorithm_revision: SCENARIO_CORE_ALGORITHM.into(),
        source_watermark: 1,
    };
    payloads.extend(vec![
        JournalPayload::CoreMembershipRecorded(Box::new(membership.clone())),
        JournalPayload::GlobalSupportContractRecorded(Box::new(contract)),
        JournalPayload::GlobalSupportValidationRecorded(Box::new(validation)),
        JournalPayload::DirtyTarget(dirty.clone()),
        JournalPayload::OutboxEnqueued(OutboxEntry {
            outbox_id: format!("support:{support_contract_ref}:1"),
            dirty,
        }),
    ]);
    let automatic = accepted.acceptance.as_ref().is_some_and(|audit| {
        matches!(
            audit.authority_basis,
            ProposalAcceptanceAuthority::CoreAutomatic { .. }
        )
    });
    let command = JournalCommand::new(
        context.command_id,
        payloads
            .into_iter()
            .map(|payload| {
                let mut event = draft(
                    context.occurred_at_us,
                    context.effective_config_hash,
                    payload,
                );
                if automatic {
                    event
                        .algorithm_revision
                        .clone_from(&context.algorithm_revision);
                }
                event
            })
            .collect(),
    )
    .map_err(SemanticServiceError::Store)?;
    Ok(AcceptedCoreMembershipCommand {
        proposal: Box::new(accepted),
        membership: Box::new(membership),
        command,
    })
}

/// Repair omissions in older support commands before opening any request listener.
pub async fn reconcile_support_on_startup(
    writer: &mut JournalWriter,
    config_hash: [u8; 32],
) -> Result<(), SemanticServiceError> {
    let impacts = writer.missed_web_atom_support_impacts()?;
    let holds = writer.missed_procedure_support_holds();
    let changed = !(impacts.is_empty() && holds.is_empty());
    let occurred_at_us =
        super::human_acceptance::now_us().map_err(|_| SemanticServiceError::InvalidInput)?;
    let mut events = Vec::with_capacity(4 * impacts.len());
    for impact in impacts {
        events.extend(
            mark_support_pending(
                &impact.current_validation,
                impact.trigger_refs,
                config_hash,
                occurred_at_us,
            )?
            .into_iter()
            .map(|payload| {
                JournalEventDraft::runtime(
                    occurred_at_us,
                    config_hash,
                    "startup_atom_support_reconciliation_v1",
                    payload,
                )
            }),
        );
    }
    // Atomically withdraw guidance for the whole affected chain. Individual
    // workers later publish outcomes against the original contracts.
    if !events.is_empty() {
        let command = JournalCommand::new(CommandId::new_v7(), events)?;
        writer.commit(&command, occurred_at_us).await?;
    }
    // A terminal validation is already authoritative. Repair publication without creating another generation or job.
    for batch in holds.chunks(usize::from(u16::MAX)) {
        let events = batch
            .iter()
            .map(|impact| {
                let hold =
                    crate::procedure::mark_procedure_support_review_hold(impact, occurred_at_us)?;
                Ok(JournalEventDraft::runtime(
                    occurred_at_us,
                    config_hash,
                    evertrace_store::projections::STARTUP_PROCEDURE_SUPPORT_HOLD_REVISION,
                    hold,
                ))
            })
            .collect::<Result<Vec<_>, SemanticServiceError>>()?;
        let command = JournalCommand::new(CommandId::new_v7(), events)?;
        writer.commit(&command, occurred_at_us).await?;
    }
    // Re-read committed facts after withdrawing any newly invalid old support above.
    let restorations = writer.missed_legacy_procedure_support_restores(occurred_at_us);
    for batch in restorations.chunks(usize::from(u16::MAX)) {
        let events = batch
            .iter()
            .cloned()
            .map(|payload| {
                JournalEventDraft::runtime(
                    occurred_at_us,
                    config_hash,
                    evertrace_store::projections::STARTUP_LEGACY_PROCEDURE_SUPPORT_RESTORE_REVISION,
                    payload,
                )
            })
            .collect();
        let command = JournalCommand::new(CommandId::new_v7(), events)?;
        writer.commit(&command, occurred_at_us).await?;
    }
    if changed || !restorations.is_empty() {
        writer.project().await?;
    }
    Ok(())
}

pub fn mark_support_pending(
    current: &GlobalSupportValidationEvent,
    trigger_refs: Vec<String>,
    config_hash: [u8; 32],
    occurred_at_us: i64,
) -> Result<Vec<JournalPayload>, SemanticServiceError> {
    evertrace_store::purge::mark_support_pending(current, trigger_refs, config_hash, occurred_at_us)
        .map_err(|_| SemanticServiceError::InvalidInput)
}

fn draft(at: i64, config: [u8; 32], payload: JournalPayload) -> JournalEventDraft {
    JournalEventDraft::runtime(at, config, SCENARIO_CORE_ALGORITHM, payload)
}

fn digest_revisions(tag: &str, values: &[RevisionId]) -> Result<[u8; 32], SemanticServiceError> {
    let mut values = values.to_vec();
    values.sort();
    values.dedup();
    sha256(
        tag,
        1,
        &CanonicalValue::Sequence(
            values
                .into_iter()
                .map(|value| CanonicalValue::String(value.to_string()))
                .collect(),
        ),
    )
    .map_err(|_| SemanticServiceError::InvalidInput)
}

fn same_scenario_content(left: &Scenario, right: &Scenario) -> bool {
    left.scope == right.scope
        && left.status == right.status
        && left.goal == right.goal
        && left.current_state == right.current_state
        && left.active_lineage == right.active_lineage
        && left.active_workstreams == right.active_workstreams
        && left.constraints == right.constraints
        && left.decisions == right.decisions
        && left.open_loops == right.open_loops
        && left.active_failures == right.active_failures
        && left.completed_outcomes == right.completed_outcomes
        && left.relevant_artifacts == right.relevant_artifacts
        && left.support_atom_ids == right.support_atom_ids
        && left.running_experiment_refs == right.running_experiment_refs
        && left.active_worktree_snapshot_id == right.active_worktree_snapshot_id
        && left.worktree_lineage_refs == right.worktree_lineage_refs
}

fn workstream_in_scope(value: &Workstream, scope: &ScenarioScope) -> bool {
    value.task_id == scope.task_id
        && value.repository_instance_id == scope.repository_instance_id
        && value.active_worktree_instance_id == scope.worktree_instance_id
}
fn atom_in_scope(value: &Atom, scope: &ScenarioScope) -> bool {
    match &value.scope {
        AtomScope::Task { task_id } => *task_id == scope.task_id,
        AtomScope::Repository {
            repository_instance_id,
        } => Some(*repository_instance_id) == scope.repository_instance_id,
        AtomScope::Worktree {
            repository_instance_id,
            worktree_instance_id,
        } => {
            Some(*repository_instance_id) == scope.repository_instance_id
                && Some(*worktree_instance_id) == scope.worktree_instance_id
        }
        AtomScope::Global => false,
    }
}

#[derive(Default)]
struct ScenarioView {
    tasks: BTreeMap<evertrace_domain::ids::TaskId, (Task, u64)>,
    workstreams: BTreeMap<evertrace_domain::ids::WorkstreamId, (Workstream, u64)>,
    episodes: BTreeMap<evertrace_domain::ids::WorkEpisodeId, (WorkEpisode, u64)>,
    attempts: BTreeMap<evertrace_domain::ids::AttemptId, (Attempt, u64)>,
    atoms: BTreeMap<evertrace_domain::ids::AtomId, (Atom, u64)>,
    experiments: BTreeMap<evertrace_domain::ids::ExperimentRunId, (ExperimentRun, u64)>,
    artifacts: BTreeMap<evertrace_domain::ids::WorkArtifactId, (WorkArtifact, u64)>,
}
impl ScenarioView {
    fn from_rows(rows: &[evertrace_store::ObjectRow]) -> Result<Self, StoreError> {
        let mut view = Self::default();
        for row in rows
            .iter()
            .filter(|row| row.row_kind == ObjectRowKind::Data)
        {
            let Some(kind) = row.object_kind.as_deref() else {
                continue;
            };
            if !matches!(
                kind,
                "task"
                    | "workstream"
                    | "work_episode"
                    | "attempt"
                    | "atom_revision"
                    | "experiment_run"
                    | "work_artifact"
            ) {
                continue;
            }
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            match payload {
                JournalPayload::TaskRecorded(value) => {
                    replace_seq(&mut view.tasks, value.task_id, *value, row.source_event_seq);
                }
                JournalPayload::WorkstreamRecorded(value) => {
                    replace_seq(
                        &mut view.workstreams,
                        value.workstream_id,
                        *value,
                        row.source_event_seq,
                    );
                }
                JournalPayload::WorkEpisodeRecorded(value) => {
                    replace_generation(
                        &mut view.episodes,
                        value.episode_id,
                        *value,
                        row.source_event_seq,
                        |v| v.revision_generation,
                    );
                }
                JournalPayload::AttemptRecorded(value) => {
                    replace_generation(
                        &mut view.attempts,
                        value.attempt_id,
                        *value,
                        row.source_event_seq,
                        |v| v.revision_generation,
                    );
                }
                JournalPayload::AtomRecorded(value) => {
                    replace_seq(&mut view.atoms, value.atom_id, *value, row.source_event_seq);
                }
                JournalPayload::ExperimentRunRecorded(value) => {
                    replace_seq(
                        &mut view.experiments,
                        value.run_id,
                        *value,
                        row.source_event_seq,
                    );
                }
                JournalPayload::WorkArtifactRecorded(value) => {
                    replace_seq(
                        &mut view.artifacts,
                        value.work_artifact_id,
                        *value,
                        row.source_event_seq,
                    );
                }
                _ => return Err(StoreError::StoreCorrupt),
            }
        }
        Ok(view)
    }
}
fn replace_seq<K: Ord, V>(map: &mut BTreeMap<K, (V, u64)>, key: K, value: V, seq: u64) {
    if map.get(&key).is_none_or(|current| current.1 < seq) {
        map.insert(key, (value, seq));
    }
}
fn replace_generation<K: Ord, V>(
    map: &mut BTreeMap<K, (V, u64)>,
    key: K,
    value: V,
    seq: u64,
    generation: impl Fn(&V) -> u64,
) {
    if map
        .get(&key)
        .is_none_or(|current| generation(&value) > generation(&current.0))
    {
        map.insert(key, (value, seq));
    }
}
