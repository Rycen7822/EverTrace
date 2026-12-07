use std::collections::{BTreeMap, BTreeSet};

use evertrace_domain::{
    evidence::{
        CaptureCompleteness, ContentTrust, ObservationRole, SourceObservation, SourceReceipt,
        SourceRevisionMode, SourceRole, hex, payload_fingerprint,
    },
    ids::{
        AtomId, CommandId, JobId, RepositoryId, ResultEvidenceId, RevisionProposalId,
        SemanticDigestId, SourceObservationId, SourceReceiptId, TaskId, WorkArtifactId, WorktreeId,
    },
    procedure::{ProcedurePublicationState, ProcedureRevision, ProcedureScope},
    purge::ObjectDeletionTarget,
    repository::{RepositoryInstance, WorktreeInstance},
    revision::RevisionId,
    semantic::{
        AcceptedProposalTarget, Atom, AtomAuthority, AtomDraft, AtomLifecycleStatus,
        AtomProposalPayload, AtomScope, EpistemicStatus, GlobalSupportState,
        HUMAN_CREATION_MANIFEST, HumanAtomAuthoring, HumanAuthoringTarget, HumanCreationScope,
        ProcedureProposalPayload, ProposalAcceptance, ProposalAcceptanceAuthority,
        ProposalCreatedBy, ProposalEligibility, ProposalOperation, ProposalPayload, ProposalStatus,
        ProposalTargetId, ProposalTargetKind, RevisionProposal, SemanticDigestStatus,
        UserAuthorizationMode, VerifierStatus, WEB_ACCEPTANCE_EVENT_MANIFEST_REF,
        WebAcceptanceIntent, is_human_authoring_manifest,
    },
    work::{ArtifactPayloadStatus, Task, WorkArtifact},
};

use crate::{
    JournalPayload, ObjectRowClass, SourceIngestWatermark, StoreError,
    projections::{ProjectionSnapshot, SourceObservationFacts, SourceReceiptFacts},
    purge::ObjectDeletionState,
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SemanticCurrentView {
    pub frontier: u64,
    pub atoms: BTreeMap<AtomId, Atom>,
    pub atom_revisions: BTreeMap<RevisionId, Atom>,
    pub proposals: BTreeMap<RevisionProposalId, RevisionProposal>,
    pub proposal_revisions: BTreeMap<RevisionId, RevisionProposal>,
}

impl SemanticCurrentView {
    pub fn unresolved_conflicts(&self) -> BTreeSet<RevisionId> {
        super::scenario_core::unresolved_conflicts(
            self.atom_revisions.values(),
            |id| self.atom_revisions.contains_key(id),
            self.proposals.values(),
        )
    }

    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        Self::from_rows(snapshot.frontier, &snapshot.rows)
    }

    pub fn from_rows(frontier: u64, rows: &[crate::ObjectRow]) -> Result<Self, StoreError> {
        let mut atom_revisions = BTreeMap::new();
        let mut proposal_revisions = BTreeMap::new();
        for row in rows {
            let Some(kind) = row.object_kind.as_deref() else {
                continue;
            };
            if !matches!(kind, "atom_revision" | "revision_proposal_revision") {
                continue;
            }
            if row.row_class != Some(ObjectRowClass::Object) {
                return Err(StoreError::StoreCorrupt);
            }
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(StoreError::StoreCorrupt)?,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
            match payload {
                JournalPayload::AtomRecorded(value) if kind == "atom_revision" => {
                    require_row_identity(
                        row,
                        &value.atom_id.to_string(),
                        &value.revision_id.to_string(),
                    )?;
                    let revision_id = value.revision_id;
                    if atom_revisions
                        .insert(revision_id, (*value, row.source_event_seq))
                        .is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                JournalPayload::RevisionProposalRecorded(value)
                    if kind == "revision_proposal_revision" =>
                {
                    require_row_identity(
                        row,
                        &value.proposal_id.to_string(),
                        &value.proposal_revision_id.to_string(),
                    )?;
                    let revision_id = value.proposal_revision_id;
                    if proposal_revisions
                        .insert(revision_id, (*value, row.source_event_seq))
                        .is_some()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                _ => return Err(StoreError::StoreCorrupt),
            }
        }
        let mut atoms = BTreeMap::new();
        let mut proposals = BTreeMap::new();
        rebuild_atoms(&mut atoms, &atom_revisions)?;
        rebuild_proposals(&mut proposals, &proposal_revisions)?;
        Ok(Self {
            frontier,
            atoms: atoms
                .into_iter()
                .map(|(id, (value, _))| (id, value))
                .collect(),
            atom_revisions: atom_revisions
                .into_iter()
                .map(|(id, (value, _))| (id, value))
                .collect(),
            proposals: proposals
                .into_iter()
                .map(|(id, (value, _))| (id, value))
                .collect(),
            proposal_revisions: proposal_revisions
                .into_iter()
                .map(|(id, (value, _))| (id, value))
                .collect(),
        })
    }
}

fn require_row_identity(
    row: &crate::ObjectRow,
    stable_id: &str,
    revision_id: &str,
) -> Result<(), StoreError> {
    if row.object_id.as_deref() != Some(stable_id)
        || row.current_revision_id.as_deref() != Some(revision_id)
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

pub(super) fn is_forgotten_atom<'a>(
    mut deletions: impl Iterator<Item = &'a evertrace_domain::purge::ObjectDeletionLedgerEvent>,
    revision: &RevisionId,
) -> bool {
    deletions.any(|event| {
        matches!(event.target, ObjectDeletionTarget::Atom { .. })
            && event.exact_revision_ids.binary_search(revision).is_ok()
    })
}

fn introduces_forgotten_predecessor(
    declared: &[RevisionId],
    inherited: &[RevisionId],
    forgotten: &impl Fn(&RevisionId) -> bool,
) -> bool {
    declared
        .iter()
        .any(|reference| inherited.binary_search(reference).is_err() && forgotten(reference))
}

pub(super) fn proposal_introduces_forgotten_predecessor(
    proposal: &RevisionProposal,
    base: Option<&Atom>,
    forgotten: impl Fn(&RevisionId) -> bool,
) -> bool {
    let ProposalPayload::Atom(payload) = &proposal.payload else {
        return false;
    };
    let base = base.filter(|atom| {
        Some(atom.revision_id) == proposal.base_revision_id
            && Some(ProposalTargetId::Atom(atom.atom_id)) == proposal.target_id
    });
    let introduces = |draft: &AtomDraft, base: Option<&Atom>| {
        introduces_forgotten_predecessor(
            &draft.supersedes_revision_refs,
            base.map_or(&[], |a| a.supersedes_revision_refs.as_slice()),
            &forgotten,
        ) || introduces_forgotten_predecessor(
            &draft.contradicts_revision_refs,
            base.map_or(&[], |a| a.contradicts_revision_refs.as_slice()),
            &forgotten,
        )
    };
    match payload.as_ref() {
        AtomProposalPayload::Create { draft } => introduces(draft, None),
        AtomProposalPayload::Replace { draft }
        | AtomProposalPayload::Merge { draft, .. }
        | AtomProposalPayload::Reclassify { draft } => introduces(draft, base),
        AtomProposalPayload::Split { drafts } => drafts.iter().any(|draft| introduces(draft, None)),
        AtomProposalPayload::Deprecate { .. } => false,
    }
}

pub(crate) fn record_atom_event(
    current: &mut BTreeMap<AtomId, (Atom, u64)>,
    revisions: &mut BTreeMap<RevisionId, (Atom, u64)>,
    deletions: &ObjectDeletionState,
    value: Atom,
    seq: u64,
    error: StoreError,
) -> Result<(), StoreError> {
    let base = value
        .parent_revision_id
        .and_then(|id| revisions.get(&id))
        .map(|(atom, _)| atom);
    let forgotten = |id: &RevisionId| is_forgotten_atom(deletions.events(), id);
    if introduces_forgotten_predecessor(
        &value.supersedes_revision_refs,
        base.map_or(&[], |a| a.supersedes_revision_refs.as_slice()),
        &forgotten,
    ) || introduces_forgotten_predecessor(
        &value.contradicts_revision_refs,
        base.map_or(&[], |a| a.contradicts_revision_refs.as_slice()),
        &forgotten,
    ) {
        return Err(error);
    }
    record_atom(current, revisions, value, seq, error)
}

fn record_atom(
    current: &mut BTreeMap<AtomId, (Atom, u64)>,
    revisions: &mut BTreeMap<RevisionId, (Atom, u64)>,
    value: Atom,
    seq: u64,
    error: StoreError,
) -> Result<(), StoreError> {
    value.validate().map_err(|_| error)?;
    if revisions.contains_key(&value.revision_id) {
        return Err(error);
    }
    match value.parent_revision_id {
        None => {
            if current.contains_key(&value.atom_id) {
                return Err(error);
            }
        }
        Some(parent_id) => {
            let (parent, parent_seq) = revisions.get(&parent_id).ok_or(error)?;
            if seq < *parent_seq {
                return Err(error);
            }
            let parent = parent.clone();
            if current
                .get(&value.atom_id)
                .is_none_or(|(current, _)| current.revision_id != parent_id)
            {
                return Err(error);
            }
            parent.validate_successor(&value).map_err(|_| error)?;
        }
    }
    revisions.insert(value.revision_id, (value.clone(), seq));
    current.insert(value.atom_id, (value, seq));
    Ok(())
}

pub(crate) fn record_proposal(
    current: &mut BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    revisions: &mut BTreeMap<RevisionId, (RevisionProposal, u64)>,
    value: RevisionProposal,
    seq: u64,
    error: StoreError,
) -> Result<(), StoreError> {
    value.validate().map_err(|_| error)?;
    if revisions.contains_key(&value.proposal_revision_id) {
        return Err(error);
    }
    if is_unfinished_proposal(&value)
        && current.values().any(|(existing, _)| {
            existing.proposal_id != value.proposal_id
                && blocks_new_unfinished_proposal(existing)
                && existing.fingerprint == value.fingerprint
        })
    {
        return Err(error);
    }
    match value.parent_proposal_revision_id {
        None => {
            if current.contains_key(&value.proposal_id) {
                return Err(error);
            }
        }
        Some(parent_id) => {
            let (parent, parent_seq) = revisions.get(&parent_id).ok_or(error)?;
            if seq < *parent_seq {
                return Err(error);
            }
            let parent = parent.clone();
            if current
                .get(&value.proposal_id)
                .is_none_or(|(current, _)| current.proposal_revision_id != parent_id)
            {
                return Err(error);
            }
            parent.validate_successor(&value).map_err(|_| error)?;
        }
    }
    revisions.insert(value.proposal_revision_id, (value.clone(), seq));
    current.insert(value.proposal_id, (value, seq));
    Ok(())
}

fn is_unfinished_proposal(value: &RevisionProposal) -> bool {
    matches!(
        value.status,
        ProposalStatus::Pending | ProposalStatus::Validating | ProposalStatus::Deferred
    )
}

fn blocks_new_unfinished_proposal(value: &RevisionProposal) -> bool {
    is_unfinished_proposal(value) || value.status == ProposalStatus::Accepted
}

pub(crate) fn rebuild_atoms(
    current: &mut BTreeMap<AtomId, (Atom, u64)>,
    revisions: &BTreeMap<RevisionId, (Atom, u64)>,
) -> Result<(), StoreError> {
    current.clear();
    let mut replayed = BTreeMap::new();
    let mut chains = BTreeMap::<AtomId, BTreeMap<Option<RevisionId>, (Atom, u64)>>::new();
    for (value, seq) in revisions.values().cloned() {
        if chains
            .entry(value.atom_id)
            .or_default()
            .insert(value.parent_revision_id, (value, seq))
            .is_some()
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    for (atom_id, mut chain) in chains {
        let (root, seq) = chain.remove(&None).ok_or(StoreError::StoreCorrupt)?;
        record_atom(current, &mut replayed, root, seq, StoreError::StoreCorrupt)?;
        while !chain.is_empty() {
            let parent = current
                .get(&atom_id)
                .ok_or(StoreError::StoreCorrupt)?
                .0
                .revision_id;
            let (value, seq) = chain
                .remove(&Some(parent))
                .ok_or(StoreError::StoreCorrupt)?;
            record_atom(current, &mut replayed, value, seq, StoreError::StoreCorrupt)?;
        }
    }
    if replayed != *revisions {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

pub(crate) fn rebuild_proposals(
    current: &mut BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    revisions: &BTreeMap<RevisionId, (RevisionProposal, u64)>,
) -> Result<(), StoreError> {
    current.clear();
    let mut replayed = BTreeMap::new();
    let mut chains =
        BTreeMap::<RevisionProposalId, BTreeMap<Option<RevisionId>, (RevisionProposal, u64)>>::new(
        );
    for (value, seq) in revisions.values().cloned() {
        if chains
            .entry(value.proposal_id)
            .or_default()
            .insert(value.parent_proposal_revision_id, (value, seq))
            .is_some()
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    for (proposal_id, mut chain) in chains {
        let (root, seq) = chain.remove(&None).ok_or(StoreError::StoreCorrupt)?;
        record_proposal(current, &mut replayed, root, seq, StoreError::StoreCorrupt)?;
        while !chain.is_empty() {
            let parent = current
                .get(&proposal_id)
                .ok_or(StoreError::StoreCorrupt)?
                .0
                .proposal_revision_id;
            let (value, seq) = chain
                .remove(&Some(parent))
                .ok_or(StoreError::StoreCorrupt)?;
            record_proposal(current, &mut replayed, value, seq, StoreError::StoreCorrupt)?;
        }
    }
    if replayed != *revisions {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

pub(crate) struct SemanticRelationInputs<'a> {
    pub admission_start: Option<u64>,
    pub atom_revisions: &'a BTreeMap<RevisionId, (Atom, u64)>,
    pub deleted_revision_ids: &'a BTreeSet<RevisionId>,
    pub proposal_revisions: &'a BTreeMap<RevisionId, (RevisionProposal, u64)>,
    pub source_observations: &'a SourceObservationFacts,
    pub source_receipts: &'a SourceReceiptFacts,
    pub tasks: &'a BTreeMap<TaskId, (Task, u64)>,
    pub repositories: &'a BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
    pub worktrees: &'a BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
    pub results: &'a BTreeMap<ResultEvidenceId, (evertrace_domain::semantic::ResultEvidence, u64)>,
    pub artifacts: &'a BTreeMap<WorkArtifactId, (WorkArtifact, u64)>,
    pub procedure: &'a super::procedure::ProcedureState,
    pub scenario_core: &'a super::scenario_core::ScenarioCoreState,
    pub semantic_digests:
        &'a BTreeMap<SemanticDigestId, (evertrace_domain::semantic::SemanticDigest, u64)>,
    pub deletions: &'a ObjectDeletionState,
}

pub(crate) fn validate_relations(input: SemanticRelationInputs<'_>) -> Result<(), StoreError> {
    for (atom, _) in input.atom_revisions.values() {
        validate_atom_relations(atom, &input)?;
    }
    for (proposal, seq) in input.proposal_revisions.values() {
        if proposal.target_kind == ProposalTargetKind::CoreMembership
            && proposal.eligibility == ProposalEligibility::AutoEligibleFull
            && proposal.status == ProposalStatus::Accepted
            && !proposal.acceptance.as_ref().is_some_and(|audit| {
                matches!(
                    audit.authority_basis,
                    ProposalAcceptanceAuthority::CoreAutomatic { .. }
                )
            })
            && input.admission_start.is_some_and(|start| *seq >= start)
        {
            return Err(StoreError::StoreCorrupt);
        }
        validate_proposal_relations(proposal, &input)?;
    }
    Ok(())
}

type AuthoringScopes<'a> = (
    &'a BTreeMap<TaskId, (Task, u64)>,
    &'a BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
);

pub const WEB_CONFLICT_SUPPORT_REVISION: &str = "web_conflict_support_v2";
pub const WEB_ATOM_SUCCESSOR_SUPPORT_REVISION: &str = "web_atom_successor_support_v1";

pub fn web_conflict_support_seeds(
    atom: &Atom,
    base: Option<&Atom>,
    kept: Option<RevisionId>,
) -> BTreeSet<RevisionId> {
    if let Some(kept) = kept {
        return atom.parent_revision_id.into_iter().chain([kept]).collect();
    }
    let mut seeds: BTreeSet<_> = atom
        .contradicts_revision_refs
        .iter()
        .copied()
        .filter(|id| {
            base.is_none_or(|base| base.contradicts_revision_refs.binary_search(id).is_err())
        })
        .collect();
    if !seeds.is_empty() {
        seeds.extend(atom.parent_revision_id);
    }
    seeds
}

/// An ordinary local successor ends the exact previous revision, not its history.
pub fn web_atom_support_predecessor(atom: &Atom, base: Option<&Atom>) -> Option<RevisionId> {
    atom.parent_revision_id.filter(|parent| {
        base.is_some_and(|base| {
            base.atom_id == atom.atom_id && base.revision_id == *parent && base.scope == atom.scope
        }) && matches!(
            atom.scope,
            AtomScope::Task { .. } | AtomScope::Repository { .. }
        )
    })
}

impl super::StoreState {
    pub(crate) fn missed_procedure_support_holds(
        &self,
    ) -> Vec<crate::purge::ObjectDeletionProcedureImpact> {
        self.scenario_core
            .current_validations()
            .filter_map(|validation| self.procedure.missed_support_hold(validation))
            .collect()
    }

    pub(crate) fn procedure_restoration(
        &self,
        trigger: &super::ProcedureRestorationTrigger,
    ) -> Option<(JournalPayload, Option<&'static str>)> {
        use super::ProcedureRestorationTrigger;
        match trigger {
            ProcedureRestorationTrigger::Support(valid) => self
                .procedure
                .support_restoration(&self.scenario_core, valid),
            ProcedureRestorationTrigger::Review { negative, at } => self
                .procedure
                .global_review_restoration(&self.scenario_core, *negative, *at),
        }
    }

    pub(crate) fn missed_web_atom_support_impacts(
        &self,
    ) -> Result<Vec<crate::purge::ObjectDeletionSupportImpact>, StoreError> {
        let predecessors = self
            .proposal_revisions
            .values()
            .filter_map(|(proposal, _)| {
                let acceptance = proposal.acceptance.as_ref()?;
                if proposal.core_conflict().is_some()
                    || !matches!(
                        acceptance.authority_basis,
                        ProposalAcceptanceAuthority::WebAcceptance { .. }
                    )
                {
                    return None;
                }
                let (_, revision, _) = acceptance.accepted_atom()?;
                let (atom, _) = self.atom_revisions.get(&revision)?;
                let base = atom
                    .parent_revision_id
                    .and_then(|id| self.atom_revisions.get(&id));
                web_atom_support_predecessor(atom, base.map(|(value, _)| value))
            })
            .collect();
        self.scenario_core
            .missed_atom_support_impacts(&predecessors)
    }
}

pub const CORE_AUTOMATIC_JOB: &str = "core_automatic_membership_v1";

#[allow(clippy::too_many_arguments)]
fn validate_core_automatic_command(
    current_atoms: &BTreeMap<AtomId, (Atom, u64)>,
    all_atoms: &BTreeMap<RevisionId, (Atom, u64)>,
    proposals: &BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    support: &super::scenario_core::ScenarioCoreState,
    jobs: &BTreeMap<evertrace_domain::ids::JobId, (crate::DurableJob, u64)>,
    frontier: u64,
    events: &[(&JournalPayload, i64, [u8; 32], &str)],
    error: StoreError,
) -> Result<(), StoreError> {
    use crate::{JobStatus, JobTerminalReason};
    use evertrace_domain::semantic::CoreScopeIdentity;
    let mut completed = 0;
    for (payload, at, config, algorithm) in events {
        if let JournalPayload::JobState(job) = payload
            && job.kind == CORE_AUTOMATIC_JOB
        {
            if job.state == JobStatus::Succeeded {
                completed += 1;
            }
            if !jobs.contains_key(&job.job_id)
                && (*algorithm != CORE_AUTOMATIC_JOB || job.config_hash != *config || !events.iter().any(|(payload, time, hash, _)| {
                    *time == *at && hash == config && matches!(payload, JournalPayload::RevisionProposalRecorded(nomination)
                        if nomination.proposal_revision_id.to_string() == job.target_revision
                            && nomination.status == ProposalStatus::Pending && nomination.eligibility == ProposalEligibility::ManualRequired
                            && nomination.core_creation().is_some_and(|(_, scope)| *scope == CoreScopeIdentity::Global))
                }))
            {
                return Err(error);
            }
        }
    }
    let mut accepted = 0;
    for (payload, at, config, algorithm) in events {
        let JournalPayload::RevisionProposalRecorded(proposal) = payload else {
            continue;
        };
        let Some(audit) = &proposal.acceptance else {
            continue;
        };
        let ProposalAcceptanceAuthority::CoreAutomatic {
            support_validation_revision_id,
            validator_job_id,
            gate_results,
            ..
        } = &audit.authority_basis
        else {
            continue;
        };
        accepted += 1;
        let (revision, _) = proposal.core_creation().ok_or(error)?;
        let (atom, _) = all_atoms.get(&revision).ok_or(error)?;
        if let Some(gates) = gate_results {
            if gates.validation_frontier != frontier || atom.applicability_expr.validate().is_err()
            {
                return Err(error);
            }
        } else if error == StoreError::InvalidInput {
            return Err(error);
        }
        let pending = &proposals.get(&proposal.proposal_id).ok_or(error)?.0;
        let validation = support
            .validation(*support_validation_revision_id)
            .ok_or(error)?;
        let AcceptedProposalTarget::CoreMembership {
            membership_revision_id,
            ..
        } = audit.accepted_target
        else {
            return Err(error);
        };
        let target = pending.proposal_revision_id.to_string();
        let result = membership_revision_id.to_string();
        let terminal = events
            .iter()
            .filter_map(|(payload, time, hash, algorithm)| match payload {
                JournalPayload::JobState(job)
                    if job.job_id == *validator_job_id
                        && job.kind == CORE_AUTOMATIC_JOB
                        && job.target_revision == target
                        && *time == *at
                        && hash == config
                        && *algorithm == CORE_AUTOMATIC_JOB =>
                {
                    Some(job)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let [terminal] = terminal.as_slice() else {
            return Err(error);
        };
        let (leased, _) = jobs.get(validator_job_id).ok_or(error)?;
        if *algorithm != CORE_AUTOMATIC_JOB
            || leased.config_hash != *config
            || leased.state != JobStatus::Leased
            || leased.lease_until_us.is_none_or(|end| *at >= end)
            || terminal.state != JobStatus::Succeeded
            || !terminal.terminal.as_ref().is_some_and(|audit| {
                audit.reason == JobTerminalReason::Completed
                    && audit.result_ref.as_deref() == Some(result.as_str())
            })
            || pending.status != ProposalStatus::Pending
            || pending.proposal_revision_id != audit.reviewed_proposal_revision_id
            || audit.reviewer_identity != CORE_AUTOMATIC_JOB
            || audit.accepted_at_us != *at
            || current_atoms
                .get(&atom.atom_id)
                .is_none_or(|(current, _)| current != atom)
            || !atom.validity_interval.contains(*at)
            || validation.state != GlobalSupportState::Valid
            || !validation.invalid_or_missing_refs.is_empty()
            || validation.successor_ref != revision.to_string()
            || support.current_validation(validation.support_contract_ref) != Some(validation)
            || super::scenario_core::unresolved_conflicts(
                all_atoms.values().map(|(atom, _)| atom),
                |id| all_atoms.contains_key(id),
                proposals.values().map(|(p, _)| p),
            )
            .contains(&revision)
            || support.all_membership_revisions().any(|member| {
                member.active
                    && member.scope_identity == CoreScopeIdentity::Global
                    && support.current_membership(member.core_membership_id) == Some(member)
                    && all_atoms
                        .get(&member.atom_revision_id)
                        .is_some_and(|(other, _)| atom.core_nomination_equivalent(other))
            })
        {
            return Err(error);
        }
    }
    if accepted != completed || accepted > 1 {
        return Err(error);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_command_boundary<'a>(
    current_atoms: &BTreeMap<AtomId, (Atom, u64)>,
    all_atoms: &BTreeMap<RevisionId, (Atom, u64)>,
    jobs: &BTreeMap<evertrace_domain::ids::JobId, (crate::DurableJob, u64)>,
    current_proposals: &BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    current_procedures: &super::procedure::ProcedureState,
    current_support: &super::scenario_core::ScenarioCoreState,
    frontier: u64,
    command_id: CommandId,
    authoring_scopes: AuthoringScopes<'_>,
    events: impl IntoIterator<Item = (&'a JournalPayload, i64, [u8; 32], &'a str)>,
    error: StoreError,
) -> Result<BTreeSet<RevisionProposalId>, StoreError> {
    let events = events.into_iter().collect::<Vec<_>>();
    validate_core_automatic_command(
        current_atoms,
        all_atoms,
        current_proposals,
        current_support,
        jobs,
        frontier,
        &events,
        error,
    )?;
    validate_deep_dream_descriptive_command(
        current_atoms,
        current_proposals,
        jobs,
        &events,
        error,
    )?;
    validate_mechanical_forgetting_command(current_proposals, &events, error)?;
    if events
        .iter()
        .any(|(_, _, _, revision)| *revision == super::STARTUP_PROCEDURE_SUPPORT_HOLD_REVISION)
    {
        current_procedures.validate_startup_support_holds(current_support, &events, error)?;
    } else {
        current_procedures.validate_support_closure_hold(&events, error)?;
    }
    current_procedures.validate_web_support_holds(&events, error)?;
    current_procedures.validate_web_suspension(&events, error)?;
    current_procedures.validate_support_restoration(current_support, &events, error)?;
    let payloads = events
        .iter()
        .map(|(payload, _, _, _)| *payload)
        .collect::<Vec<_>>();
    validate_human_authoring_boundary(
        current_atoms,
        authoring_scopes,
        command_id,
        &payloads,
        error,
    )?;
    let retirement = validate_web_acceptance_boundary(
        current_atoms,
        current_proposals,
        (current_procedures, current_support),
        frontier,
        &payloads,
        error,
    )?;
    let withdrawal_atom = retirement.as_ref().map(|value| value.revision);
    if let Some(retirement) = retirement {
        let id = retirement.revision;
        let (atom, at, config, revision) = events
            .iter()
            .find_map(|(payload, at, config, revision)| match payload {
                JournalPayload::AtomRecorded(atom) if atom.revision_id == id => {
                    Some((atom.as_ref(), *at, *config, *revision))
                }
                _ => None,
            })
            .ok_or(error)?;
        let (kept, withdrawn_member) = payloads
            .iter()
            .find_map(|payload| {
                let JournalPayload::RevisionProposalRecorded(proposal) = payload else {
                    return None;
                };
                let ProposalAcceptanceAuthority::WebAcceptance { intent, .. } =
                    &proposal.acceptance.as_ref()?.authority_basis
                else {
                    return None;
                };
                let member = proposal.core_withdrawal().map(|(_, prior, _, _)| prior);
                Some((intent.keep_core_atom, member))
            })
            .ok_or(error)?;
        if let Some((old_member, new_support)) = retirement.replacement {
            let seeds = BTreeSet::from([atom.parent_revision_id.ok_or(error)?, old_member]);
            let impacts = current_support.conflict_support_impacts(&seeds, true)?;
            let new_support_ref = new_support.to_string();
            for (payload, event_at, event_config, _) in &events {
                let starts_new_support = match payload {
                    JournalPayload::GlobalSupportValidationRecorded(value)
                        if value.support_contract_ref == new_support =>
                    {
                        if value.dependency_generation != 1 || value.created_at_us != at {
                            return Err(error);
                        }
                        true
                    }
                    JournalPayload::DirtyTarget(value) if value.target_id == new_support_ref => {
                        if value.target_kind != crate::DirtyTargetKind::RuntimeJob
                            || value.source_watermark != 1
                        {
                            return Err(error);
                        }
                        true
                    }
                    JournalPayload::OutboxEnqueued(value)
                        if value.dirty.target_id == new_support_ref =>
                    {
                        if value.dirty.target_kind != crate::DirtyTargetKind::RuntimeJob
                            || value.dirty.source_watermark != 1
                        {
                            return Err(error);
                        }
                        true
                    }
                    _ => false,
                };
                if starts_new_support && (*event_at != at || *event_config != config) {
                    return Err(error);
                }
            }
            let fanout: Vec<_> = payloads
                .iter()
                .copied()
                .filter(|payload| match payload {
                    JournalPayload::GlobalSupportValidationRecorded(value) => {
                        value.support_contract_ref != new_support
                    }
                    JournalPayload::DirtyTarget(value) => value.target_id != new_support_ref,
                    JournalPayload::OutboxEnqueued(value) => {
                        value.dirty.target_id != new_support_ref
                    }
                    _ => true,
                })
                .collect();
            current_support
                .validate_deletion_support_fanout(&impacts, at, config, &fanout, error)?;
        } else if let Some(member) = withdrawn_member {
            if revision != WEB_ATOM_SUCCESSOR_SUPPORT_REVISION {
                return Err(error);
            }
            let seeds = BTreeSet::from([atom.parent_revision_id.ok_or(error)?, member]);
            let impacts = current_support.conflict_support_impacts(&seeds, true)?;
            current_support
                .validate_deletion_support_fanout(&impacts, at, config, &payloads, error)?;
        } else if let Some(kept) = kept {
            if revision != WEB_CONFLICT_SUPPORT_REVISION {
                return Err(error);
            }
            let impacts = current_support.conflict_support_impacts(
                &web_conflict_support_seeds(atom, None, Some(kept)),
                true,
            )?;
            current_support
                .validate_deletion_support_fanout(&impacts, at, config, &payloads, error)?;
        } else {
            current_support.validate_successor_fanout(
                atom.parent_revision_id.ok_or(error)?,
                None,
                at,
                config,
                &payloads,
                error,
            )?;
        }
    }
    validate_support_proposal_boundaries(
        current_atoms,
        current_procedures,
        current_support,
        &payloads,
        error,
    )?;
    let exact_edit_pairs = exact_edit_pairs(current_proposals, &payloads, error)?;
    let mut validated_edit_pairs = BTreeSet::new();
    let mut accepted_edits = BTreeSet::new();
    for proposal in payloads.iter().filter_map(|payload| match payload {
        JournalPayload::RevisionProposalRecorded(value) => Some(value.as_ref()),
        _ => None,
    }) {
        if let ProposalPayload::CoreMembership(value) = &proposal.payload
            && let Some(atom_revision_id) = value.current_member_atom()
            && proposal.parent_proposal_revision_id.is_none()
        {
            let Some(ProposalTargetId::CoreMembership(id)) = proposal.target_id else {
                return Err(error);
            };
            let member = current_support.current_membership(id).ok_or(error)?;
            let scope = value.scope_identity();
            let atoms = current_atoms.values().map(|(atom, _)| atom);
            if Some(member.membership_revision_id) != proposal.base_revision_id
                || !member.active
                || member.atom_revision_id != atom_revision_id
                || &member.scope_identity != scope
                || !atoms
                    .clone()
                    .any(|atom| atom.revision_id == atom_revision_id && scope.permits_atom(atom))
            {
                return Err(error);
            }
            if let Some(revision) = value.replacement_atom() {
                let candidate = scope.reviewable_atom(revision, atoms).ok_or(error)?;
                if candidate.scope == AtomScope::Global
                    && current_support.atom_support_state(revision) != Some("valid")
                {
                    return Err(error);
                }
            }
        }
        if proposal.target_kind != ProposalTargetKind::Atom {
            continue;
        }
        match (proposal.target_id, proposal.base_revision_id) {
            (None, None) if proposal.operation == ProposalOperation::Create => {}
            (Some(ProposalTargetId::Atom(atom_id)), Some(base_revision_id)) => {
                if current_atoms
                    .get(&atom_id)
                    .is_none_or(|(atom, _)| atom.revision_id != base_revision_id)
                {
                    return Err(error);
                }
            }
            _ => return Err(error),
        }
    }
    for accepted in payloads.iter().filter_map(|payload| match payload {
        JournalPayload::RevisionProposalRecorded(value)
            if value.status == ProposalStatus::Accepted =>
        {
            Some(value.as_ref())
        }
        _ => None,
    }) {
        let acceptance = accepted.acceptance.as_ref().ok_or(error)?;
        if let Some((left, right, _)) = accepted.core_conflict_declaration() {
            let (_, at, config, _) = events.iter().find(|(payload,_,_,_)| matches!(payload,
                JournalPayload::RevisionProposalRecorded(value) if value.proposal_revision_id == accepted.proposal_revision_id
            )).ok_or(error)?;
            let impacts =
                current_support.conflict_support_impacts(&BTreeSet::from([left, right]), true)?;
            current_support
                .validate_deletion_support_fanout(&impacts, *at, *config, &payloads, error)?;
        }
        let expected_original_id =
            exact_edit_pairs
                .iter()
                .find_map(|(original_id, candidate_id)| {
                    (*candidate_id == accepted.proposal_id).then_some(*original_id)
                });
        if let Some(original_id) = validate_accepted_edit_boundary(
            current_proposals,
            &payloads,
            accepted,
            expected_original_id,
            error,
        )? {
            if !validated_edit_pairs.insert((original_id, accepted.proposal_id)) {
                return Err(error);
            }
            accepted_edits.insert(accepted.proposal_id);
        }
        if let Some((validation, draft)) = accepted.procedure_support_replacement() {
            if support_validation_ref(accepted, current_support, error)? != Some(validation) {
                return Err(error);
            }
            let base = accepted.base_revision_id.ok_or(error)?;
            let AcceptedProposalTarget::Procedure {
                procedure_id,
                procedure_revision_id,
                auto_full_audit: None,
            } = acceptance.accepted_target
            else {
                return Err(error);
            };
            let Some((_, occurred_at_us, config_hash, _)) = events.iter().find(|(payload, _, _, _)| {
                matches!(payload, JournalPayload::ProcedureRevisionRecorded(revision)
                    if revision.revision_id == procedure_revision_id && revision.procedure_id == procedure_id
                        && revision.parent_revision_id == Some(base) && revision.draft == *draft)
            }) else { return Err(error) };
            current_support.validate_successor_fanout(
                base,
                Some(procedure_revision_id),
                *occurred_at_us,
                *config_hash,
                &payloads,
                error,
            )?;
        }
        if accepted.target_kind == ProposalTargetKind::Procedure
            && accepted.operation == ProposalOperation::Merge
        {
            validate_accepted_procedure_merge_boundary(
                current_procedures,
                &payloads,
                accepted,
                error,
            )?;
        }
        let Some((accepted_atom_id, accepted_atom_revision_id, _)) = acceptance.accepted_atom()
        else {
            continue;
        };
        if accepted.core_conflict().is_some() && withdrawal_atom == Some(accepted_atom_revision_id)
        {
            continue;
        }
        let accepted_atoms = events
            .iter()
            .filter(|(payload, _, _, _)| {
                matches!(
                    payload,
                    JournalPayload::AtomRecorded(atom)
                        if atom.atom_id == accepted_atom_id
                            && atom.revision_id == accepted_atom_revision_id
                            && atom.accepted_proposal_id == Some(accepted.proposal_id)
                            && atom.accepted_proposal_revision_id
                                == Some(accepted.proposal_revision_id)
                )
            })
            .collect::<Vec<_>>();
        let [(accepted_atom_payload, occurred_at_us, effective_config_hash, algorithm)] =
            accepted_atoms.as_slice()
        else {
            return Err(error);
        };
        let JournalPayload::AtomRecorded(accepted_atom) = accepted_atom_payload else {
            return Err(error);
        };
        if matches!(
            acceptance.authority_basis,
            ProposalAcceptanceAuthority::WebAcceptance { .. }
        ) && matches!(
            accepted_atom.scope,
            AtomScope::Task { .. } | AtomScope::Repository { .. }
        ) && withdrawal_atom != Some(accepted_atom_revision_id)
        {
            let base = current_atoms.get(&accepted_atom_id).map(|(value, _)| value);
            let predecessor = web_atom_support_predecessor(accepted_atom, base);
            let mut seeds = web_conflict_support_seeds(accepted_atom, base, None);
            let run_fanout = match (*algorithm, predecessor) {
                (WEB_ATOM_SUCCESSOR_SUPPORT_REVISION, Some(predecessor)) => {
                    seeds.insert(predecessor);
                    true
                }
                (WEB_ATOM_SUCCESSOR_SUPPORT_REVISION, None) | (_, Some(_)) => return Err(error),
                _ if seeds.is_empty() => false,
                (WEB_CONFLICT_SUPPORT_REVISION, None) => true,
                _ => return Err(error),
            };
            if run_fanout {
                let impacts = current_support.conflict_support_impacts(&seeds, true)?;
                current_support.validate_deletion_support_fanout(
                    &impacts,
                    *occurred_at_us,
                    *effective_config_hash,
                    &payloads,
                    error,
                )?;
            }
        }
        if support_validation_ref(accepted, current_support, error)?.is_some() {
            let base_revision_id = accepted.base_revision_id.ok_or(error)?;
            let replacement_successor = match accepted.operation {
                ProposalOperation::Replace => Some(accepted_atom.revision_id),
                ProposalOperation::Deprecate => None,
                _ => return Err(error),
            };
            current_support.validate_successor_fanout(
                base_revision_id,
                replacement_successor,
                *occurred_at_us,
                *effective_config_hash,
                &payloads,
                error,
            )?;
        }
        if accepted.operation == ProposalOperation::Merge {
            validate_accepted_merge_boundary(current_atoms, &payloads, accepted, error)?;
        }
    }
    for atom in payloads.iter().filter_map(|payload| match payload {
        JournalPayload::AtomRecorded(value) if value.accepted_proposal_revision_id.is_some() => {
            Some(value.as_ref())
        }
        _ => None,
    }) {
        if withdrawal_atom == Some(atom.revision_id) {
            continue;
        }
        if payloads
            .iter()
            .filter(|payload| {
                matches!(
                    payload,
                    JournalPayload::RevisionProposalRecorded(proposal)
                        if proposal.status == ProposalStatus::Accepted
                            && Some(proposal.proposal_id) == atom.accepted_proposal_id
                            && Some(proposal.proposal_revision_id)
                                == atom.accepted_proposal_revision_id
                )
            })
            .count()
            != 1
        {
            return Err(error);
        }
    }
    if validated_edit_pairs != exact_edit_pairs {
        return Err(error);
    }
    Ok(accepted_edits)
}

fn validate_support_proposal_boundaries(
    current_atoms: &BTreeMap<AtomId, (Atom, u64)>,
    current_procedures: &super::procedure::ProcedureState,
    current_support: &super::scenario_core::ScenarioCoreState,
    payloads: &[&JournalPayload],
    error: StoreError,
) -> Result<(), StoreError> {
    for proposal in payloads.iter().filter_map(|payload| match payload {
        JournalPayload::RevisionProposalRecorded(value)
            if value.parent_proposal_revision_id.is_none()
                && value.status == ProposalStatus::Pending
                || value.status == ProposalStatus::Accepted =>
        {
            Some(value.as_ref())
        }
        _ => None,
    }) {
        if proposal.evidence_refs.len() == 1
            && proposal.evidence_refs == proposal.source_cohort_refs
            && payloads.iter().any(|payload| {
                matches!(
                    payload,
                    JournalPayload::GlobalSupportValidationRecorded(value)
                        if proposal.evidence_refs[0]
                            == value.validation_revision_id.to_string()
                )
            })
        {
            return Err(error);
        }
        let Some(validation_revision_id) =
            support_validation_ref(proposal, current_support, error)?
        else {
            continue;
        };
        let validation = current_support
            .validation(validation_revision_id)
            .ok_or(error)?;
        if validation.state == GlobalSupportState::Valid
            || current_support
                .current_validation(validation.support_contract_ref)
                .is_none_or(|current| {
                    current.validation_revision_id != validation.validation_revision_id
                })
            || payloads.iter().any(|payload| {
                matches!(
                    payload,
                    JournalPayload::GlobalSupportValidationRecorded(value)
                        if value.support_contract_ref == validation.support_contract_ref
                )
            })
        {
            return Err(error);
        }
        validate_support_proposal_target(
            proposal,
            validation.successor_ref.as_str(),
            |atom_id, base| {
                let atom = current_atoms
                    .get(&atom_id)
                    .map(|(atom, _)| atom)
                    .filter(|atom| {
                        atom.revision_id == base
                            && atom.scope == AtomScope::Global
                            && atom.lifecycle_status == AtomLifecycleStatus::Active
                    })?;
                (!payloads.iter().any(|payload| {
                    matches!(payload, JournalPayload::AtomRecorded(value) if value.revision_id == base)
                }))
                .then_some(atom_replacement_payload(atom))
            },
            |procedure_id, base| {
                let procedure = current_procedures.current_revision(procedure_id)?;
                (procedure.revision_id == base
                    && procedure.draft.scope == ProcedureScope::Global
                    && !payloads.iter().any(|payload| {
                        matches!(
                            payload,
                            JournalPayload::ProcedureRevisionRecorded(value)
                                if value.revision_id == base
                        )
                    }))
                .then_some(procedure_replacement_payload(procedure))
            },
            error,
        )?;
    }
    Ok(())
}

fn support_validation_ref(
    proposal: &RevisionProposal,
    support: &super::scenario_core::ScenarioCoreState,
    error: StoreError,
) -> Result<Option<RevisionId>, StoreError> {
    let evidence = proposal
        .evidence_refs
        .iter()
        .filter_map(|reference| reference.parse::<RevisionId>().ok())
        .filter(|revision_id| support.validation(*revision_id).is_some())
        .collect::<Vec<_>>();
    let sources = proposal
        .source_cohort_refs
        .iter()
        .filter_map(|reference| reference.parse::<RevisionId>().ok())
        .filter(|revision_id| support.validation(*revision_id).is_some())
        .collect::<Vec<_>>();
    if evidence.is_empty() && sources.is_empty() {
        return Ok(None);
    }
    let ([evidence], [source]) = (evidence.as_slice(), sources.as_slice()) else {
        return Err(error);
    };
    if evidence != source
        || proposal.evidence_refs != [evidence.to_string()]
        || proposal.source_cohort_refs != [source.to_string()]
        || proposal.target_kind
            != match proposal.target_id {
                Some(ProposalTargetId::Atom(_)) => ProposalTargetKind::Atom,
                Some(ProposalTargetId::Procedure(_)) => ProposalTargetKind::Procedure,
                _ => return Err(error),
            }
        || proposal.eligibility != ProposalEligibility::ManualRequired
        || proposal.created_by != ProposalCreatedBy::User
    {
        return Err(error);
    }
    match (&proposal.payload, proposal.operation, proposal.target_id) {
        (
            ProposalPayload::Atom(payload),
            ProposalOperation::Replace,
            Some(ProposalTargetId::Atom(_)),
        ) if matches!(payload.as_ref(), AtomProposalPayload::Replace { .. }) => {}
        (
            ProposalPayload::Procedure(payload),
            ProposalOperation::Replace,
            Some(ProposalTargetId::Procedure(_)),
        ) if matches!(payload.as_ref(), ProcedureProposalPayload::Replace { .. }) => {}
        (
            ProposalPayload::Atom(payload),
            ProposalOperation::Deprecate,
            Some(ProposalTargetId::Atom(_)),
        ) if matches!(payload.as_ref(), AtomProposalPayload::Deprecate { .. }) => {}
        _ => return Err(error),
    }
    Ok(Some(*evidence))
}

fn validate_support_proposal_target(
    proposal: &RevisionProposal,
    successor_ref: &str,
    atom_payload: impl FnOnce(AtomId, RevisionId) -> Option<ProposalPayload>,
    procedure_payload: impl FnOnce(
        evertrace_domain::ids::ProcedureId,
        RevisionId,
    ) -> Option<ProposalPayload>,
    error: StoreError,
) -> Result<(), StoreError> {
    let base = proposal.base_revision_id.ok_or(error)?;
    if successor_ref != base.to_string() {
        return Err(error);
    }
    let original = match proposal.target_id {
        Some(ProposalTargetId::Atom(atom_id)) => atom_payload(atom_id, base),
        Some(ProposalTargetId::Procedure(procedure_id)) => procedure_payload(procedure_id, base),
        _ => None,
    }
    .ok_or(error)?;
    match proposal.operation {
        ProposalOperation::Replace => original
            .validate_support_replacement(&proposal.payload)
            .map_err(|_| error),
        ProposalOperation::Deprecate => match &proposal.payload {
            ProposalPayload::Atom(payload)
                if matches!(payload.as_ref(), AtomProposalPayload::Deprecate { .. }) =>
            {
                payload.validate().map_err(|_| error)
            }
            _ => Err(error),
        },
        _ => Err(error),
    }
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

fn exact_edit_pairs(
    current_proposals: &BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    payloads: &[&JournalPayload],
    error: StoreError,
) -> Result<BTreeSet<(RevisionProposalId, RevisionProposalId)>, StoreError> {
    let mut pending = Vec::new();
    let mut superseded_by_id = BTreeMap::<RevisionProposalId, Vec<&RevisionProposal>>::new();
    for payload in payloads {
        let JournalPayload::RevisionProposalRecorded(value) = payload else {
            continue;
        };
        match value.status {
            ProposalStatus::Pending => pending.push(value.as_ref()),
            ProposalStatus::Superseded => superseded_by_id
                .entry(value.proposal_id)
                .or_default()
                .push(value.as_ref()),
            _ => {}
        }
    }
    if pending.is_empty() || superseded_by_id.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut candidate_ids = BTreeSet::new();
    let mut pairs = BTreeSet::new();
    for (original_id, events) in superseded_by_id {
        let Some((original, _)) = current_proposals.get(&original_id) else {
            continue;
        };
        let superseded = events
            .iter()
            .copied()
            .filter(|value| original.validate_successor(value).is_ok())
            .collect::<Vec<_>>();
        if superseded.is_empty() {
            continue;
        }
        let candidates = pending
            .iter()
            .copied()
            .filter(|candidate| original.validate_edit_candidate(candidate).is_ok())
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            continue;
        }
        if superseded.len() != 1 {
            return Err(error);
        }
        let [candidate] = candidates.as_slice() else {
            return Err(error);
        };
        if !candidate_ids.insert(candidate.proposal_id) {
            return Err(error);
        }
        pairs.insert((original_id, candidate.proposal_id));
    }
    Ok(pairs)
}

fn validate_human_authoring_boundary(
    atoms: &BTreeMap<AtomId, (Atom, u64)>,
    (tasks, repositories): AuthoringScopes<'_>,
    command_id: CommandId,
    payloads: &[&JournalPayload],
    error: StoreError,
) -> Result<(), StoreError> {
    let mut receipts = payloads.iter().filter_map(|payload| match payload {
        JournalPayload::SourceReceiptRecorded(receipt)
            if [
                receipt.identity_domain.as_str(),
                receipt.adapter_manifest_ref.as_str(),
                receipt.eligible_event_manifest_ref.as_str(),
            ]
            .into_iter()
            .any(is_human_authoring_manifest) =>
        {
            Some(receipt.as_ref())
        }
        _ => None,
    });
    let Some(receipt) = receipts.next() else {
        return Ok(());
    };
    if receipts.next().is_some() {
        return Err(error);
    }
    let mut observation = None;
    let mut candidate = None;
    for payload in payloads {
        match payload {
            JournalPayload::SourceObservationRecorded(value) if observation.is_none() => {
                observation = Some(value.as_ref())
            }
            JournalPayload::RevisionProposalRecorded(value) if candidate.is_none() => {
                candidate = Some(value.as_ref())
            }
            JournalPayload::SourceReceiptRecorded(value) if value.as_ref() == receipt => (),
            JournalPayload::SourceIngestWatermark(value)
                if value.confirmed_prefix_digest.is_none() && value.earlier_prefix.is_none() => {}
            JournalPayload::DirtyTarget(_) => (),
            _ => return Err(error),
        }
    }
    let (observation, proposal) = (observation.ok_or(error)?, candidate.ok_or(error)?);
    let intent = HumanAtomAuthoring::from_pending(proposal).ok_or(error)?;
    let base = match intent.target() {
        HumanAuthoringTarget::Correct(id, _) => Some(&atoms.get(&id).ok_or(error)?.0),
        HumanAuthoringTarget::Create(HumanCreationScope::Task { task_id })
            if tasks
                .get(&task_id)
                .is_some_and(|(task, _)| !task.lifecycle.is_terminal()) =>
        {
            None
        }
        HumanAuthoringTarget::Create(HumanCreationScope::Repository {
            repository_instance_id,
        }) if repositories
            .get(&repository_instance_id)
            .is_some_and(|(repo, _)| {
                !repo.user_disabled
                    && !repo
                        .capability_state
                        .as_ref()
                        .is_some_and(|state| state.trust_revoked)
            }) =>
        {
            None
        }
        HumanAuthoringTarget::Create(_) => return Err(error),
    };
    let scope = intent.scope(base).ok_or(error)?;
    let expected = intent
        .payload(
            base,
            observation.source_observation_id,
            receipt.recorded_at_us,
        )
        .ok_or(error)?;
    let (AtomProposalPayload::Create { draft } | AtomProposalPayload::Replace { draft }) =
        &expected
    else {
        return Err(error);
    };
    let canonical = intent
        .canonical(proposal.proposal_id, proposal.proposal_revision_id)
        .ok_or(error)?;
    if proposal.proposal_id.as_uuid() != command_id.as_uuid()
        || proposal.created_at_us != receipt.recorded_at_us
        || proposal.review_reason.is_some()
        || proposal.source_cohort_refs != [observation.source_observation_id.to_string()]
        || proposal.evidence_refs != draft.evidence_refs
        || !matches!(&proposal.payload, ProposalPayload::Atom(payload) if payload.as_ref() == &expected)
        || receipt.source_revision_mode != SourceRevisionMode::Append
        || receipt.previous_source_revision.is_some()
        || receipt.cas_ref
            != evertrace_capture::CasDigest::for_protected_bytes(canonical.as_bytes()).to_string()
        || !intent.capture_matches(
            &scope,
            proposal.proposal_id,
            proposal.proposal_revision_id,
            receipt,
            observation,
        )
    {
        return Err(error);
    }
    Ok(())
}

struct CoreRetirement {
    revision: RevisionId,
    replacement: Option<(RevisionId, RevisionId)>,
}

fn validate_web_acceptance_boundary(
    atoms: &BTreeMap<AtomId, (Atom, u64)>,
    proposals: &BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    (procedures, support): (
        &super::procedure::ProcedureState,
        &super::scenario_core::ScenarioCoreState,
    ),
    frontier: u64,
    payloads: &[&JournalPayload],
    error: StoreError,
) -> Result<Option<CoreRetirement>, StoreError> {
    let mut captures = payloads.iter().filter_map(|payload| match payload {
        JournalPayload::SourceReceiptRecorded(receipt)
            if [
                receipt.identity_domain.as_str(),
                receipt.adapter_manifest_ref.as_str(),
                receipt.eligible_event_manifest_ref.as_str(),
            ]
            .contains(&WEB_ACCEPTANCE_EVENT_MANIFEST_REF) =>
        {
            Some(receipt.as_ref())
        }
        _ => None,
    });
    let mut acceptances = payloads.iter().filter_map(|payload| match payload {
        JournalPayload::RevisionProposalRecorded(proposal) => proposal
            .acceptance
            .as_ref()
            .and_then(|acceptance| match &acceptance.authority_basis {
                ProposalAcceptanceAuthority::WebAcceptance {
                    user_source_observation_ref,
                    authorized_scope_ceiling,
                    intent,
                } => Some((
                    proposal.as_ref(),
                    acceptance,
                    *user_source_observation_ref,
                    authorized_scope_ceiling,
                    intent,
                )),
                _ => None,
            }),
        _ => None,
    });
    let (receipt, (proposal, acceptance, observation_id, scope, intent)) =
        match (captures.next(), acceptances.next()) {
            (None, None) => return Ok(None),
            (Some(receipt), Some(acceptance))
                if captures.next().is_none() && acceptances.next().is_none() =>
            {
                (receipt, acceptance)
            }
            _ => return Err(error),
        };
    let original_id = receipt
        .source_ref
        .parse::<RevisionProposalId>()
        .map_err(|_| error)?;
    let (reviewed, seq) = proposals.get(&original_id).ok_or(error)?;
    if (intent.edit().is_none()
        && (original_id != proposal.proposal_id
            || reviewed.proposal_revision_id != acceptance.reviewed_proposal_revision_id))
        || (intent.edit().is_some() && original_id == proposal.proposal_id)
        || !(*seq..=frontier).contains(&intent.reviewed_frontier)
        || intent.reviewed_scope(reviewed).as_ref() != Some(scope)
        || receipt.source_revision_mode != SourceRevisionMode::Append
        || receipt.previous_source_revision.is_some()
        || receipt.recorded_at_us < reviewed.created_at_us
        || receipt.recorded_at_us > acceptance.accepted_at_us
    {
        return Err(error);
    }
    if let Some((revision, identity)) = reviewed.core_creation() {
        let evertrace_domain::semantic::AcceptedProposalTarget::CoreMembership {
            core_membership_id,
            membership_revision_id,
        } = acceptance.accepted_target
        else {
            return Err(error);
        };
        if identity.reviewable_atom(revision, atoms.values().map(|(atom, _)| atom)).is_none()
            || proposals.values().any(|(candidate,_)| candidate.status == ProposalStatus::Accepted
                && candidate.core_conflict_declaration().is_some_and(|(left,right,_)| {
                    let other = if revision == left { right } else if revision == right { left } else { return false };
                    atoms.values().any(|(atom,_)| atom.revision_id == other
                        && atom.lifecycle_status == AtomLifecycleStatus::Active)
                }))
            || !payloads.iter().any(|payload| matches!(payload, JournalPayload::CoreMembershipRecorded(membership)
                if membership.core_membership_id == core_membership_id && membership.membership_revision_id == membership_revision_id
                    && membership.atom_revision_id == revision && &membership.scope_identity == identity
                    && membership.created_by_acceptance_ref == proposal.proposal_revision_id && membership.active))
        {
            return Err(error);
        }
    }
    if let (Some(ProposalTargetId::Procedure(id)), Some(base)) =
        (reviewed.target_id, reviewed.base_revision_id)
    {
        let Some(current) = procedures.current_revision(id) else {
            return Err(error);
        };
        if current.revision_id != base {
            return Err(error);
        }
        if reviewed.operation == ProposalOperation::Deprecate
            && (intent.deprecated_procedure_scope != Some(current.draft.scope)
                || intent.procedure_coverage.is_some())
        {
            return Err(error);
        }
    }
    let observation = payloads
        .iter()
        .find_map(|event| match event {
            JournalPayload::SourceObservationRecorded(observation) => Some(observation.as_ref()),
            _ => None,
        })
        .ok_or(error)?;
    let canonical = intent.canonical(reviewed).ok_or(error)?;
    if observation.source_observation_id != observation_id
        || receipt.cas_ref
            != evertrace_capture::CasDigest::for_protected_bytes(canonical.as_bytes()).to_string()
        || !intent.capture_matches(reviewed, receipt, observation)
        || payloads.iter().any(|event| {
            matches!(event, JournalPayload::SourceIngestWatermark(watermark)
            if watermark.confirmed_prefix_digest.is_some() || watermark.earlier_prefix.is_some())
        })
    {
        return Err(error);
    }
    if let Some((left, right, identity)) = reviewed.core_conflict_declaration() {
        let current = |revision| {
            atoms
                .values()
                .find_map(|(atom, _)| (atom.revision_id == revision).then_some(atom))
        };
        let (a, b) = (current(left).ok_or(error)?, current(right).ok_or(error)?);
        let sources: BTreeSet<_> = a
            .source_observation_refs
            .iter()
            .chain(&b.source_observation_refs)
            .map(ToString::to_string)
            .collect();
        if !sources.iter().eq(&proposal.source_cohort_refs)
            || proposal.evidence_refs != proposal.source_cohort_refs
            || !identity.matches_protected_conflict_pair(a, b)
            || identity.admits_web_conflict(a, b)
            || proposals
                .values()
                .any(|(prior, _)| prior.declares_core_conflict(left, right))
        {
            return Err(error);
        }
        let mut followups = payloads.iter().filter_map(|payload| match payload {
            JournalPayload::RevisionProposalRecorded(value)
                if value.proposal_id != proposal.proposal_id =>
            {
                Some(value.as_ref())
            }
            _ => None,
        });
        let resolution = followups.next().ok_or(error)?;
        if followups.next().is_some()
            || proposals.contains_key(&resolution.proposal_id)
            || *resolution
                != proposal
                    .resolution_after_declaration(
                        resolution.proposal_id,
                        resolution.proposal_revision_id,
                    )
                    .map_err(|_| error)?
        {
            return Err(error);
        }
    }
    if let Some(loser) = intent.core_conflict_loser(reviewed) {
        let (left, right, identity) = reviewed.core_conflict().ok_or(error)?;
        let current = |revision| {
            atoms
                .values()
                .find_map(|(atom, _)| (atom.revision_id == revision).then_some(atom))
        };
        let (left, right) = (current(left).ok_or(error)?, current(right).ok_or(error)?);
        if !identity.matches_protected_conflict_pair(left, right)
            || !(identity.admits_web_conflict(left, right)
                || proposals.values().any(|(prior, _)| {
                    prior.declares_core_conflict(left.revision_id, right.revision_id)
                }))
        {
            return Err(error);
        }
        let base = if left.revision_id == loser {
            left
        } else {
            right
        };
        return validate_core_conflict_cohort(
            base,
            proposal,
            acceptance,
            observation_id,
            support,
            payloads,
            error,
        )
        .map(|revision| {
            Some(CoreRetirement {
                revision,
                replacement: None,
            })
        });
    }
    let Some((id, membership, atom, identity)) = reviewed.core_member_base() else {
        return Ok(None);
    };
    let base_member = support
        .current_membership(id)
        .filter(|value| {
            value.active
                && value.membership_revision_id == membership
                && value.atom_revision_id == atom
                && &value.scope_identity == identity
        })
        .ok_or(error)?;
    let base_atom = atoms
        .values()
        .find_map(|(value, _)| {
            (value.revision_id == atom && identity.permits_atom(value)).then_some(value)
        })
        .ok_or(error)?;
    let cohort = payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::AtomRecorded(atom) => Some(atom.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [successor] = cohort.as_slice() else {
        return Err(error);
    };
    let AcceptedProposalTarget::CoreMembership {
        core_membership_id,
        membership_revision_id,
    } = acceptance.accepted_target
    else {
        return Err(error);
    };
    let members: Vec<_> = payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::CoreMembershipRecorded(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect();
    let [member] = members.as_slice() else {
        return Err(error);
    };
    if id != core_membership_id
        || member.membership_revision_id != membership_revision_id
        || intent.edit().is_some()
        || intent.reauthorization.is_some()
        || intent.keep_core_atom.is_some()
        || **successor
            != base_atom
                .core_withdrawal_successor(
                    successor.revision_id,
                    observation_id,
                    acceptance.accepted_at_us,
                )
                .map_err(|_| error)?
    {
        return Err(error);
    }
    let replacement = if let Some(revision) = reviewed.core_replacement_atom() {
        let current: BTreeMap<_, _> = atoms
            .values()
            .map(|(atom, _)| (atom.revision_id, atom))
            .collect();
        let candidate = identity
            .reviewable_atom(revision, current.values().copied())
            .ok_or(error)?;
        if !identity.matches_protected_conflict_pair(base_atom, candidate)
            || !candidate
                .validity_interval
                .contains(acceptance.accepted_at_us)
            || super::scenario_core::unresolved_conflicts(
                current.values().copied(),
                |id| current.contains_key(id),
                proposals.values().map(|(value, _)| value),
            )
            .contains(&revision)
            || (!candidate.supports_revision_refs.is_empty()
                && !Atom::support_closure_available(
                    Some(base_atom.atom_id),
                    &candidate.supports_revision_refs,
                    |id| current.get(&id).copied(),
                ))
            || (candidate.scope == AtomScope::Global
                && support.atom_support_state(revision) != Some("valid"))
            || support
                .active_memberships_for_atom(revision)
                .next()
                .is_some()
            || support
                .active_memberships_for_atom(base_atom.revision_id)
                .any(|value| value.core_membership_id != id)
            || !member.active
            || member.core_membership_id != id
            || member.atom_revision_id != revision
            || &member.scope_identity != identity
            || member.supersedes_membership_revision_id != Some(membership)
            || member.created_by_acceptance_ref != proposal.proposal_revision_id
            || member.authorization_revision_refs != [proposal.proposal_revision_id]
        {
            return Err(error);
        }
        let threshold = evertrace_domain::semantic::SupportThresholdSnapshot {
            minimum_surviving_support: 1,
            require_authorization: true,
        };
        let contract = super::scenario_core::core_membership_support_contract(
            member,
            candidate,
            threshold,
            acceptance.accepted_at_us,
        )
        .map_err(|_| error)?;
        let recorded: Vec<_> = payloads
            .iter()
            .filter_map(|payload| match payload {
                JournalPayload::GlobalSupportContractRecorded(value) => Some(value.as_ref()),
                _ => None,
            })
            .collect();
        if recorded != [&contract] {
            return Err(error);
        }
        Some((membership, member.support_contract_ref))
    } else {
        if **member
            != base_member.withdrawal_successor(
                membership_revision_id,
                successor.revision_id,
                proposal.proposal_revision_id,
            )
        {
            return Err(error);
        }
        None
    };
    Ok(Some(CoreRetirement {
        revision: successor.revision_id,
        replacement,
    }))
}

fn validate_core_conflict_cohort(
    base: &Atom,
    proposal: &RevisionProposal,
    acceptance: &ProposalAcceptance,
    observation: SourceObservationId,
    support: &super::scenario_core::ScenarioCoreState,
    payloads: &[&JournalPayload],
    error: StoreError,
) -> Result<RevisionId, StoreError> {
    let (atom_id, revision, hash) = acceptance.accepted_atom().ok_or(error)?;
    let expected = base
        .core_withdrawal_successor(revision, observation, acceptance.accepted_at_us)
        .map_err(|_| error)?;
    let mut retiring = support
        .active_memberships_for_atom(base.revision_id)
        .map(|member| (member.core_membership_id, member))
        .collect::<BTreeMap<_, _>>();
    let mut changed = false;
    for payload in payloads {
        match payload {
            JournalPayload::AtomRecorded(atom) => {
                if changed || **atom != expected {
                    return Err(error);
                }
                changed = true;
            }
            JournalPayload::CoreMembershipRecorded(member) => {
                let prior = retiring.remove(&member.core_membership_id).ok_or(error)?;
                if **member
                    != prior.withdrawal_successor(
                        member.membership_revision_id,
                        revision,
                        proposal.proposal_revision_id,
                    )
                {
                    return Err(error);
                }
            }
            _ => {}
        }
    }
    if !changed
        || !retiring.is_empty()
        || atom_id != base.atom_id
        || hash != expected.semantic_structure_hash().map_err(|_| error)?
    {
        return Err(error);
    }
    Ok(revision)
}

fn validate_accepted_edit_boundary(
    current_proposals: &BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    payloads: &[&JournalPayload],
    accepted: &RevisionProposal,
    expected_original_id: Option<RevisionProposalId>,
    error: StoreError,
) -> Result<Option<RevisionProposalId>, StoreError> {
    let Some(acceptance) = accepted.acceptance.as_ref() else {
        return Err(error);
    };
    let intent = match &acceptance.authority_basis {
        ProposalAcceptanceAuthority::WebAcceptance { intent, .. } if intent.edit().is_some() => {
            if expected_original_id.is_none() {
                return Err(error);
            }
            intent
        }
        _ if expected_original_id.is_some() => return Err(error),
        _ => return Ok(None),
    };
    let observation_id = acceptance
        .acceptance_event_ref
        .parse::<SourceObservationId>()
        .map_err(|_| error)?;
    let observations = payloads
        .iter()
        .enumerate()
        .filter_map(|(index, payload)| match payload {
            JournalPayload::SourceObservationRecorded(value)
                if value.source_observation_id == observation_id =>
            {
                Some((index, value.as_ref()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if observations.is_empty() {
        return if expected_original_id.is_some() {
            Err(error)
        } else {
            Ok(None)
        };
    }
    let [observation] = observations.as_slice() else {
        return Err(error);
    };
    let receipts = payloads
        .iter()
        .enumerate()
        .filter_map(|(index, payload)| match payload {
            JournalPayload::SourceReceiptRecorded(value)
                if value.source_receipt_id == observation.1.source_receipt_ref =>
            {
                Some((index, value.as_ref()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let [receipt] = receipts.as_slice() else {
        return Err(error);
    };
    if receipt.1.source_ref == accepted.proposal_id.to_string() {
        return if expected_original_id.is_some() {
            Err(error)
        } else {
            Ok(None)
        };
    }
    let original_id = receipt
        .1
        .source_ref
        .parse::<RevisionProposalId>()
        .map_err(|_| error)?;
    if expected_original_id != Some(original_id) {
        return Err(error);
    }
    let original_revision_id = receipt
        .1
        .source_revision
        .as_str()
        .parse::<RevisionId>()
        .map_err(|_| error)?;
    let original = current_proposals
        .get(&original_id)
        .filter(|(value, _)| value.proposal_revision_id == original_revision_id)
        .map(|(value, _)| value)
        .ok_or(error)?;
    let reviewed = payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::RevisionProposalRecorded(value)
                if value.proposal_revision_id == acceptance.reviewed_proposal_revision_id
                    && value.proposal_id == accepted.proposal_id
                    && value.status == ProposalStatus::Pending =>
            {
                Some(value.as_ref())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let [reviewed] = reviewed.as_slice() else {
        return Err(error);
    };
    original
        .validate_edit_candidate(reviewed)
        .map_err(|_| error)?;
    let capture_matches = intent.matches_reviewed(original, reviewed)
        && intent.capture_matches(original, receipt.1, observation.1);
    if receipt.1.source_revision_mode != SourceRevisionMode::Append
        || receipt.1.previous_source_revision.is_some()
        || !capture_matches
    {
        return Err(error);
    }
    let watermark = SourceIngestWatermark {
        source_instance_id: receipt.1.source_instance_id.clone(),
        source_revision: receipt.1.source_revision.clone(),
        source_sequence: 1,
        confirmed_prefix_digest: None,
        earlier_prefix: None,
    };
    let watermarks = payloads
        .iter()
        .enumerate()
        .filter_map(|(index, payload)| match payload {
            JournalPayload::SourceIngestWatermark(value) if value == &watermark => Some(index),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [watermark_index] = watermarks.as_slice() else {
        return Err(error);
    };
    if payloads
        .iter()
        .filter(|payload| matches!(payload, JournalPayload::SourceReceiptRecorded(_)))
        .count()
        != 1
        || payloads
            .iter()
            .filter(|payload| matches!(payload, JournalPayload::SourceObservationRecorded(_)))
            .count()
            != 1
        || payloads
            .iter()
            .filter(|payload| matches!(payload, JournalPayload::SourceIngestWatermark(_)))
            .count()
            != 1
    {
        return Err(error);
    }
    let proposal_events = payloads
        .iter()
        .enumerate()
        .filter_map(|(index, payload)| match payload {
            JournalPayload::RevisionProposalRecorded(value)
                if value.proposal_id == original.proposal_id
                    || value.proposal_id == reviewed.proposal_id =>
            {
                Some((index, value.as_ref()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let superseded = proposal_events
        .iter()
        .filter(|(_, value)| {
            value.proposal_id == original.proposal_id && value.status == ProposalStatus::Superseded
        })
        .collect::<Vec<_>>();
    let pending = proposal_events
        .iter()
        .filter(|(_, value)| *value == *reviewed)
        .collect::<Vec<_>>();
    let validating = proposal_events
        .iter()
        .filter(|(_, value)| {
            value.proposal_id == reviewed.proposal_id && value.status == ProposalStatus::Validating
        })
        .collect::<Vec<_>>();
    let accepted_events = proposal_events
        .iter()
        .filter(|(_, value)| {
            value.proposal_id == reviewed.proposal_id && value.status == ProposalStatus::Accepted
        })
        .collect::<Vec<_>>();
    let ([superseded], [pending], [validating], [accepted_event]) = (
        superseded.as_slice(),
        pending.as_slice(),
        validating.as_slice(),
        accepted_events.as_slice(),
    ) else {
        return Err(error);
    };
    if proposal_events.len() != 4
        || accepted_event.1 != accepted
        || !(observation.0 < superseded.0
            && receipt.0 < superseded.0
            && *watermark_index < superseded.0
            && superseded.0 < pending.0
            && pending.0 < validating.0
            && validating.0 < accepted_event.0)
        || original.validate_successor(superseded.1).is_err()
        || reviewed.validate_successor(validating.1).is_err()
        || validating.1.validate_successor(accepted_event.1).is_err()
    {
        return Err(error);
    }
    Ok(Some(original_id))
}

fn validate_mechanical_forgetting_command(
    current_proposals: &BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    events: &[(&JournalPayload, i64, [u8; 32], &str)],
    error: StoreError,
) -> Result<(), StoreError> {
    let touches_mechanical = events.iter().any(|(payload, _, _, revision)| {
        *revision == crate::MECHANICAL_FORGETTING_JOB_KIND
            || matches!(
                payload,
                JournalPayload::RevisionProposalRecorded(proposal)
                    if proposal.review_reason.as_deref().is_some_and(|reason| {
                        reason.starts_with(
                            evertrace_domain::semantic::MECHANICAL_FORGETTING_REASON_PREFIX,
                        )
                    })
            )
    });
    if !touches_mechanical {
        return Ok(());
    }
    for (payload, _, _, revision) in events {
        if *revision != crate::MECHANICAL_FORGETTING_JOB_KIND {
            return Err(error);
        }
        let JournalPayload::RevisionProposalRecorded(proposal) = payload else {
            return Err(error);
        };
        let Some((prior, _)) = current_proposals.get(&proposal.proposal_id) else {
            return Err(error);
        };
        if prior.created_by != ProposalCreatedBy::Agent
            || proposal.created_by != ProposalCreatedBy::Agent
            || !matches!(
                prior.status,
                ProposalStatus::Pending | ProposalStatus::Deferred
            )
            || proposal.status != ProposalStatus::Rejected
            || proposal.acceptance.is_some()
            || !proposal.waiting_on.is_empty()
            || !proposal
                .review_reason
                .as_deref()
                .is_some_and(evertrace_domain::semantic::is_mechanical_forgetting_reason)
            || prior.validate_successor(proposal).is_err()
        {
            return Err(error);
        }
    }
    Ok(())
}

fn validate_deep_dream_descriptive_command(
    current_atoms: &BTreeMap<AtomId, (Atom, u64)>,
    current_proposals: &BTreeMap<RevisionProposalId, (RevisionProposal, u64)>,
    jobs: &BTreeMap<JobId, (crate::DurableJob, u64)>,
    events: &[(&JournalPayload, i64, [u8; 32], &str)],
    error: StoreError,
) -> Result<(), StoreError> {
    let mut accepted_atoms_in_command: Vec<&Atom> = Vec::new();
    for (payload, at, _, _) in events {
        let JournalPayload::RevisionProposalRecorded(proposal) = payload else {
            continue;
        };
        let Some(acceptance) = &proposal.acceptance else {
            continue;
        };
        let ProposalAcceptanceAuthority::DeepDreamDescriptive { job_id, .. } =
            &acceptance.authority_basis
        else {
            continue;
        };
        let ProposalPayload::Atom(atom_payload) = &proposal.payload else {
            return Err(error);
        };
        let AtomProposalPayload::Create { draft } = atom_payload.as_ref() else {
            return Err(error);
        };
        let target_repo = match draft.scope {
            AtomScope::Repository {
                repository_instance_id,
            }
            | AtomScope::Worktree {
                repository_instance_id,
                ..
            } => repository_instance_id,
            _ => return Err(error),
        };
        let expected_target = target_repo.to_string();
        let (leased, _) = jobs.get(job_id).ok_or(error)?;
        if leased.kind != crate::DEEP_DREAM_JOB_KIND
            || leased.state != crate::JobStatus::Leased
            || leased.lease_until_us.is_none_or(|end| *at >= end)
            || leased.target_revision != expected_target
            || acceptance.accepted_at_us != *at
        {
            return Err(error);
        }
        if events.iter().any(|(event_payload, _, _, _)| {
            matches!(
                event_payload,
                JournalPayload::JobState(job)
                    if job.job_id == *job_id
                        && (job.kind != crate::DEEP_DREAM_JOB_KIND
                            || job.state != crate::JobStatus::Succeeded
                            || job.target_revision != expected_target)
            )
        }) {
            return Err(error);
        }
        let prior_is_open_non_user = current_proposals
            .get(&proposal.proposal_id)
            .map(|(prior, _)| prior.status.is_open() && prior.created_by != ProposalCreatedBy::User)
            .unwrap_or_else(|| {
                events.iter().any(|(event_payload, _, _, _)| {
                    matches!(
                        event_payload,
                        JournalPayload::RevisionProposalRecorded(prior)
                            if prior.proposal_id == proposal.proposal_id
                                && prior.proposal_revision_id == acceptance.reviewed_proposal_revision_id
                                && prior.status.is_open()
                                && prior.created_by != ProposalCreatedBy::User
                    )
                })
            });
        if !prior_is_open_non_user {
            return Err(error);
        }
        let (accepted_atom_id, accepted_atom_revision_id, _) =
            acceptance.accepted_atom().ok_or(error)?;
        let (matching_atom, atom_at) = events
            .iter()
            .find_map(|(event_payload, event_at, _, _)| match event_payload {
                JournalPayload::AtomRecorded(atom)
                    if atom.atom_id == accepted_atom_id
                        && atom.revision_id == accepted_atom_revision_id =>
                {
                    Some((atom.as_ref(), *event_at))
                }
                _ => None,
            })
            .ok_or(error)?;
        if matching_atom.created_at_us != *at || atom_at != *at {
            return Err(error);
        }
        if current_atoms
            .values()
            .map(|(atom, _)| atom)
            .chain(accepted_atoms_in_command.iter().copied())
            .any(|existing| draft.conflicts_with_active_atom(existing))
        {
            return Err(error);
        }
        accepted_atoms_in_command.push(matching_atom);
    }
    Ok(())
}

fn validate_merge_input_set<Id: Ord>(
    base_revision_id: RevisionId,
    merged_revision_refs: &[RevisionId],
    mut check_input: impl FnMut(RevisionId) -> Result<Id, StoreError>,
    error: StoreError,
) -> Result<(), StoreError> {
    if !merged_revision_refs.contains(&base_revision_id) {
        return Err(error);
    }
    let mut input_ids = BTreeSet::new();
    for &revision_id in merged_revision_refs {
        input_ids.insert(check_input(revision_id)?);
    }
    if input_ids.len() < 2 {
        return Err(error);
    }
    Ok(())
}

fn validate_accepted_merge_boundary(
    current_atoms: &BTreeMap<AtomId, (Atom, u64)>,
    payloads: &[&JournalPayload],
    proposal: &RevisionProposal,
    error: StoreError,
) -> Result<(), StoreError> {
    let (Some(ProposalTargetId::Atom(target_atom_id)), Some(base_revision_id)) =
        (proposal.target_id, proposal.base_revision_id)
    else {
        return Err(error);
    };
    let ProposalPayload::Atom(payload) = &proposal.payload else {
        return Err(error);
    };
    let AtomProposalPayload::Merge {
        draft,
        merged_revision_refs,
    } = payload.as_ref()
    else {
        return Err(error);
    };
    if merged_revision_refs != &draft.supersedes_revision_refs
        || current_atoms
            .get(&target_atom_id)
            .is_none_or(|(atom, _)| atom.revision_id != base_revision_id)
    {
        return Err(error);
    }
    validate_merge_input_set(
        base_revision_id,
        merged_revision_refs,
        |revision_id| {
            let atom = current_atoms
                .values()
                .find_map(|(atom, _)| (atom.revision_id == revision_id).then_some(atom))
                .ok_or(error)?;
            if atom.lifecycle_status != AtomLifecycleStatus::Active
                || atom.kind != draft.kind
                || !atom.scope.contains(&draft.scope)
            {
                return Err(error);
            }
            Ok(atom.atom_id)
        },
        error,
    )?;
    let result_atoms = payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::AtomRecorded(atom) => Some(atom.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [result] = result_atoms.as_slice() else {
        return Err(error);
    };
    if result.atom_id != target_atom_id
        || result.parent_revision_id != Some(base_revision_id)
        || result.lifecycle_status != AtomLifecycleStatus::Active
        || result.kind != draft.kind
        || result.scope != draft.scope
        || result.supersedes_revision_refs != *merged_revision_refs
    {
        return Err(error);
    }
    Ok(())
}

fn validate_accepted_procedure_merge_boundary(
    current_procedures: &super::procedure::ProcedureState,
    payloads: &[&JournalPayload],
    proposal: &RevisionProposal,
    error: StoreError,
) -> Result<(), StoreError> {
    let (Some(ProposalTargetId::Procedure(target_procedure_id)), Some(base_revision_id)) =
        (proposal.target_id, proposal.base_revision_id)
    else {
        return Err(error);
    };
    let ProposalPayload::Procedure(payload) = &proposal.payload else {
        return Err(error);
    };
    let ProcedureProposalPayload::Merge {
        draft,
        merged_revision_refs,
    } = payload.as_ref()
    else {
        return Err(error);
    };
    let base = current_procedures
        .current_revision(target_procedure_id)
        .filter(|current| current.revision_id == base_revision_id)
        .ok_or(error)?;
    validate_merge_input_set(
        base_revision_id,
        merged_revision_refs,
        |revision_id| {
            let revision = current_procedures.revision(revision_id).ok_or(error)?;
            let is_current = current_procedures
                .current_revision(revision.procedure_id)
                .is_some_and(|current| current.revision_id == revision_id);
            let is_active = matches!(
                current_procedures.publication(revision_id),
                Some(
                    ProcedurePublicationState::ActiveProbationary
                        | ProcedurePublicationState::ActiveStable
                )
            );
            if !is_current
                || !is_active
                || revision.draft.kind != draft.kind
                || !revision.draft.scope.contains(&draft.scope)
            {
                return Err(error);
            }
            Ok(revision.procedure_id)
        },
        error,
    )?;
    let results = payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::ProcedureRevisionRecorded(value) => Some(value.as_ref()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let [result] = results.as_slice() else {
        return Err(error);
    };
    if result.procedure_id != target_procedure_id
        || result.parent_revision_id != Some(base_revision_id)
        || result.revision_generation != base.revision_generation + 1
        || result.draft != *draft
    {
        return Err(error);
    }
    Ok(())
}

fn validate_atom_relations(
    atom: &Atom,
    input: &SemanticRelationInputs<'_>,
) -> Result<(), StoreError> {
    validate_scope(&atom.scope, input)?;
    for observation_id in &atom.source_observation_refs {
        let observation = &input
            .source_observations
            .get(observation_id)
            .ok_or(StoreError::StoreCorrupt)?
            .0;
        if !input
            .source_receipts
            .contains_key(&observation.source_receipt_ref)
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    for evidence_ref in &atom.evidence_refs {
        if !evidence_exists(evidence_ref, input)
            && !support_acceptance_evidence_exists(atom, evidence_ref, input)?
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    if atom.epistemic_status == EpistemicStatus::Supported
        && !atom
            .evidence_refs
            .iter()
            .any(|reference| objective_evidence_exists(reference, input))
    {
        return Err(StoreError::StoreCorrupt);
    }
    let retired_base = atom
        .parent_revision_id
        .filter(|_| atom.lifecycle_status == AtomLifecycleStatus::Deprecated)
        .and_then(|id| input.atom_revisions.get(&id))
        .map(|(base, _)| base);
    let predecessors = atom
        .supersedes_revision_refs
        .iter()
        .chain(&atom.contradicts_revision_refs)
        .filter(|revision| {
            input.atom_revisions.contains_key(*revision)
                || !is_forgotten_atom(input.deletions.events(), revision)
        });
    let labelled = predecessors
        .map(|id| (id, false))
        .chain(atom.supports_revision_refs.iter().map(|id| (id, true)));
    for (revision, is_support) in labelled {
        if !input.atom_revisions.contains_key(revision) {
            let support_owner = retired_base
                .filter(|base| {
                    [
                        &base.supports_revision_refs,
                        &base.supersedes_revision_refs,
                        &base.contradicts_revision_refs,
                    ]
                    .into_iter()
                    .any(|refs| refs.binary_search(revision).is_ok())
                })
                .map_or(atom.revision_id, |base| base.revision_id);
            let valid_without_operand = is_support
                && is_forgotten_atom(input.deletions.events(), revision)
                && input
                    .scenario_core
                    .valid_successor_excludes_support(support_owner, *revision);
            if !input.deleted_revision_ids.contains(revision)
                || (input.scenario_core.atom_support_eligible(support_owner)
                    && !valid_without_operand)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
    }
    if let Some(user) = &atom.user_authorization_provenance {
        let observation = &input
            .source_observations
            .get(&user.user_source_observation_ref)
            .ok_or(StoreError::StoreCorrupt)?
            .0;
        let receipt = &input
            .source_receipts
            .get(&observation.source_receipt_ref)
            .ok_or(StoreError::StoreCorrupt)?
            .0;
        if observation.source_role != SourceRole::User
            || is_human_authoring_manifest(&receipt.eligible_event_manifest_ref)
            || observation.content_trust != ContentTrust::UserStatement
            || observation.observation_role != ObservationRole::Message
            || receipt.observation_role != ObservationRole::Message
            || observation.capture_completeness != CaptureCompleteness::Complete
            || receipt.capture_completeness != CaptureCompleteness::Complete
            || observation.source_observation_id != receipt.source_observation_id
            || observation.source_instance_id != receipt.source_instance_id
            || observation.source_revision != receipt.source_revision
            || observation.source_record_identity != receipt.source_record_identity
            || observation.adapter_revision != receipt.adapter_revision
            || observation.canonicalization_revision != receipt.canonicalization_revision
            || observation.correlation.adapter_manifest_ref != receipt.adapter_manifest_ref
            || hex(&user.source_message_hash) != observation.payload_fingerprint
        {
            return Err(StoreError::StoreCorrupt);
        }
        match user.mode {
            UserAuthorizationMode::CurrentTaskExactMessage => {
                let exact_hash = payload_fingerprint(
                    observation.canonicalization_revision,
                    atom.value.text.as_bytes(),
                    None,
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
                if receipt.task_id != atom.scope.task_id()
                    || observation.payload_fingerprint != hex(&exact_hash)
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            UserAuthorizationMode::WebAcceptance => {
                if receipt.eligible_event_manifest_ref != WEB_ACCEPTANCE_EVENT_MANIFEST_REF {
                    return Err(StoreError::StoreCorrupt);
                }
                match &atom.scope {
                    AtomScope::Task { task_id } if receipt.task_id == Some(*task_id) => {}
                    AtomScope::Repository {
                        repository_instance_id,
                    } if receipt.repository_instance_id == Some(*repository_instance_id) => {}
                    AtomScope::Global
                        if matches!(user.authorized_scope_ceiling, AtomScope::Global) => {}
                    _ => return Err(StoreError::StoreCorrupt),
                }
            }
            UserAuthorizationMode::UserStatement => {
                let statement_hash = payload_fingerprint(
                    observation.canonicalization_revision,
                    atom.value.text.as_bytes(),
                    None,
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
                if observation.payload_fingerprint != hex(&statement_hash) {
                    return Err(StoreError::StoreCorrupt);
                }
            }
        }
    }
    if atom.authority == AtomAuthority::ProjectPolicy {
        let policy = atom
            .policy_authority_provenance
            .as_ref()
            .ok_or(StoreError::StoreCorrupt)?;
        let host_scope = policy.host_resolved_scope.as_atom_scope();
        let verified = atom.source_observation_refs.iter().any(|id| {
            let Some((observation, _)) = input.source_observations.get(id) else {
                return false;
            };
            let Some((receipt, _)) = input.source_receipts.get(&observation.source_receipt_ref)
            else {
                return false;
            };
            matches!(observation.source_role, SourceRole::Host | SourceRole::Tool)
                && observation.content_trust == ContentTrust::Observed
                && observation.observation_role == ObservationRole::StateProbe
                && receipt.observation_role == ObservationRole::StateProbe
                && observation.capture_completeness == CaptureCompleteness::Complete
                && receipt.capture_completeness == CaptureCompleteness::Complete
                && observation.source_observation_id == receipt.source_observation_id
                && observation.source_instance_id == receipt.source_instance_id
                && observation.source_revision == receipt.source_revision
                && observation.source_record_identity == receipt.source_record_identity
                && observation.adapter_revision == receipt.adapter_revision
                && observation.canonicalization_revision == receipt.canonicalization_revision
                && receipt.adapter_manifest_ref == policy.adapter_manifest_id
                && observation.correlation.adapter_manifest_ref == policy.adapter_manifest_id
                && observation.source_revision.as_str() == policy.policy_source_revision_ref
                && receipt.source_ref == policy.policy_source_kind
                && observation.payload_fingerprint == hex(&policy.policy_content_hash)
                && atom
                    .evidence_refs
                    .contains(&observation.source_observation_id.to_string())
                && atom
                    .evidence_refs
                    .contains(&receipt.source_receipt_id.to_string())
                && host_scope.contains(&atom.scope)
                && receipt.repository_instance_id == host_scope.repository_id()
                && host_scope
                    .worktree_id()
                    .is_none_or(|worktree_id| receipt.worktree_instance_id == Some(worktree_id))
        });
        if !verified {
            return Err(StoreError::StoreCorrupt);
        }
    }
    match (
        atom.accepted_proposal_id,
        atom.accepted_proposal_revision_id,
    ) {
        (Some(proposal_id), Some(proposal_revision_id)) => {
            let proposal = &input
                .proposal_revisions
                .get(&proposal_revision_id)
                .ok_or(StoreError::StoreCorrupt)?
                .0;
            let acceptance = proposal
                .acceptance
                .as_ref()
                .ok_or(StoreError::StoreCorrupt)?;
            let (accepted_atom_id, accepted_atom_revision_id, accepted_structure_hash) =
                acceptance.accepted_atom().ok_or(StoreError::StoreCorrupt)?;
            if accepted_atom_revision_id != atom.revision_id
                && core_withdrawal_predecessor(
                    atom,
                    input.atom_revisions,
                    input.source_observations,
                    input.source_receipts,
                )?
                .is_some_and(|base| base.revision_id == accepted_atom_revision_id)
            {
                return Ok(());
            }
            if proposal.proposal_id != proposal_id
                || proposal.status != ProposalStatus::Accepted
                || accepted_atom_id != atom.atom_id
                || accepted_atom_revision_id != atom.revision_id
                || accepted_structure_hash
                    != atom
                        .semantic_structure_hash()
                        .map_err(|_| StoreError::StoreCorrupt)?
            {
                return Err(StoreError::StoreCorrupt);
            }
            validate_accepted_authority(atom, proposal, acceptance)?;
        }
        (None, None) => {}
        _ => return Err(StoreError::StoreCorrupt),
    }
    Ok(())
}

pub(super) fn core_withdrawal_predecessor<'a>(
    atom: &Atom,
    atoms: &'a BTreeMap<RevisionId, (Atom, u64)>,
    observations: &SourceObservationFacts,
    receipts: &SourceReceiptFacts,
) -> Result<Option<&'a Atom>, StoreError> {
    if atom.lifecycle_status != AtomLifecycleStatus::Deprecated {
        return Ok(None);
    }
    let Some((base, _)) = atom.parent_revision_id.and_then(|id| atoms.get(&id)) else {
        return Ok(None);
    };
    let mut added = atom
        .source_observation_refs
        .iter()
        .filter(|id| !base.source_observation_refs.contains(id));
    let (Some(source), None) = (added.next(), added.next()) else {
        return Ok(None);
    };
    if !base
        .core_withdrawal_successor(atom.revision_id, *source, atom.created_at_us)
        .is_ok_and(|expected| &expected == atom)
    {
        return Ok(None);
    }
    let (observation, _) = observations.get(source).ok_or(StoreError::StoreCorrupt)?;
    let (receipt, _) = receipts
        .get(&observation.source_receipt_ref)
        .ok_or(StoreError::StoreCorrupt)?;
    let Ok(id) = receipt.source_ref.parse() else {
        return Ok(None);
    };
    let Ok(revision) = receipt.source_revision.as_str().parse() else {
        return Ok(None);
    };
    let exact = receipt.eligible_event_manifest_ref == WEB_ACCEPTANCE_EVENT_MANIFEST_REF
        && receipt.identity_domain == WEB_ACCEPTANCE_EVENT_MANIFEST_REF
        && receipt.adapter_manifest_ref == WEB_ACCEPTANCE_EVENT_MANIFEST_REF
        && receipt.source_record_identity.as_str()
            == WebAcceptanceIntent::withdrawal_record_identity(base.revision_id, id, revision)
        && receipt.source_observation_id == *source
        && receipt.repository_instance_id == atom.scope.repository_id()
        && receipt.recorded_at_us <= atom.created_at_us
        && observation.source_role == SourceRole::User
        && observation.content_trust == ContentTrust::UserStatement;
    Ok(exact.then_some(base))
}

fn support_acceptance_evidence_exists(
    atom: &Atom,
    evidence_ref: &str,
    input: &SemanticRelationInputs<'_>,
) -> Result<bool, StoreError> {
    let (Some(proposal_id), Some(proposal_revision_id)) = (
        atom.accepted_proposal_id,
        atom.accepted_proposal_revision_id,
    ) else {
        return Ok(false);
    };
    let Ok(validation_revision_id) = evidence_ref.parse::<RevisionId>() else {
        return Ok(false);
    };
    if input
        .scenario_core
        .validation(validation_revision_id)
        .is_none()
    {
        return Ok(false);
    }
    if atom.parent_revision_id.is_some_and(|parent_revision_id| {
        input
            .atom_revisions
            .get(&parent_revision_id)
            .is_some_and(|(parent, _)| {
                parent.atom_id == atom.atom_id
                    && parent
                        .evidence_refs
                        .iter()
                        .any(|reference| reference == evidence_ref)
            })
    }) {
        return Ok(true);
    }
    let Some((proposal, _)) = input.proposal_revisions.get(&proposal_revision_id) else {
        return Ok(false);
    };
    if proposal.proposal_id != proposal_id
        || proposal.status != ProposalStatus::Accepted
        || !matches!(atom.scope, AtomScope::Global)
        || proposal
            .acceptance
            .as_ref()
            .and_then(|acceptance| acceptance.accepted_atom())
            != Some((
                atom.atom_id,
                atom.revision_id,
                atom.semantic_structure_hash()
                    .map_err(|_| StoreError::StoreCorrupt)?,
            ))
    {
        return Ok(false);
    }
    Ok(
        support_validation_ref(proposal, input.scenario_core, StoreError::StoreCorrupt)?
            == Some(validation_revision_id),
    )
}

fn validate_proposal_relations(
    proposal: &RevisionProposal,
    input: &SemanticRelationInputs<'_>,
) -> Result<(), StoreError> {
    let support_validation_ref =
        support_validation_ref(proposal, input.scenario_core, StoreError::StoreCorrupt)?;
    if let Some(validation_revision_id) = support_validation_ref {
        let validation = input
            .scenario_core
            .validation(validation_revision_id)
            .ok_or(StoreError::StoreCorrupt)?;
        if validation.state == GlobalSupportState::Valid {
            return Err(StoreError::StoreCorrupt);
        }
        validate_support_proposal_target(
            proposal,
            validation.successor_ref.as_str(),
            |atom_id, base| {
                input
                    .atom_revisions
                    .get(&base)
                    .map(|(atom, _)| atom)
                    .filter(|atom| {
                        atom.atom_id == atom_id
                            && atom.scope == AtomScope::Global
                            && atom.lifecycle_status == AtomLifecycleStatus::Active
                    })
                    .map(atom_replacement_payload)
            },
            |procedure_id, base| {
                input
                    .procedure
                    .revision(base)
                    .filter(|procedure| {
                        procedure.procedure_id == procedure_id
                            && procedure.draft.scope == ProcedureScope::Global
                    })
                    .map(procedure_replacement_payload)
            },
            StoreError::StoreCorrupt,
        )?;
    }
    let support_validation_ref = support_validation_ref.map(|value| value.to_string());
    for reference in &proposal.source_cohort_refs {
        if Some(reference.as_str()) != support_validation_ref.as_deref()
            && !evidence_exists(reference, input)
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    for reference in &proposal.evidence_refs {
        if Some(reference.as_str()) != support_validation_ref.as_deref()
            && !evidence_exists(reference, input)
            && !valid_procedure_negative_reference(proposal, reference, input)
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    if proposal.target_kind == ProposalTargetKind::CoreMembership {
        if let Some((left, right, identity)) = proposal.core_conflict_declaration() {
            for id in [left, right] {
                if !input
                    .atom_revisions
                    .get(&id)
                    .is_some_and(|(atom, _)| atom.scope == identity.atom_scope())
                    && !is_forgotten_atom(input.deletions.events(), &id)
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            if let Some(audit) = &proposal.acceptance {
                let ProposalAcceptanceAuthority::WebAcceptance {
                    user_source_observation_ref,
                    authorized_scope_ceiling,
                    intent,
                } = &audit.authority_basis
                else {
                    return Err(StoreError::StoreCorrupt);
                };
                let sources = validate_acceptance_sources(proposal, input)?;
                if *user_source_observation_ref != sources.observation_id
                    || !validate_web_capture(intent, authorized_scope_ceiling, &sources, input)?
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            return Ok(());
        }
        if let ProposalPayload::CoreMembership(payload) = &proposal.payload
            && let Some(atom_revision_id) = payload.current_member_atom()
        {
            let Some(ProposalTargetId::CoreMembership(id)) = proposal.target_id else {
                return Err(StoreError::StoreCorrupt);
            };
            let (member, _) = proposal
                .base_revision_id
                .and_then(|id| input.scenario_core.membership_revision_entry(id))
                .ok_or(StoreError::StoreCorrupt)?;
            let (atom, _) = input
                .atom_revisions
                .get(&atom_revision_id)
                .ok_or(StoreError::StoreCorrupt)?;
            let scope = payload.scope_identity();
            let mut atoms = vec![atom];
            if let Some(id) = payload.replacement_atom() {
                let (replacement, _) = input
                    .atom_revisions
                    .get(&id)
                    .ok_or(StoreError::StoreCorrupt)?;
                if !scope.matches_protected_conflict_pair(atom, replacement) {
                    return Err(StoreError::StoreCorrupt);
                }
                atoms.push(replacement);
            }
            let cohort: Vec<_> = atoms
                .into_iter()
                .flat_map(|atom| &atom.source_observation_refs)
                .map(ToString::to_string)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if id != member.core_membership_id
                || !member.active
                || member.atom_revision_id != atom_revision_id
                || &member.scope_identity != scope
                || !scope.permits_atom(atom)
                || proposal.source_cohort_refs != cohort
                || proposal.evidence_refs != cohort
            {
                return Err(StoreError::StoreCorrupt);
            }
            if let Some(acceptance) = &proposal.acceptance {
                let sources = validate_acceptance_sources(proposal, input)?;
                let ProposalAcceptanceAuthority::WebAcceptance {
                    user_source_observation_ref,
                    authorized_scope_ceiling,
                    intent,
                } = &acceptance.authority_basis
                else {
                    return Err(StoreError::StoreCorrupt);
                };
                if *user_source_observation_ref != sources.observation_id
                    || authorized_scope_ceiling != &atom.scope
                    || !intent.capture_matches(
                        sources.reviewed,
                        sources.receipt,
                        sources.observation,
                    )
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            return Ok(());
        }
        if proposal.target_id.is_some()
            || proposal.base_revision_id.is_some()
            || proposal.operation != ProposalOperation::Create
        {
            return Err(StoreError::StoreCorrupt);
        }
        if proposal.status == ProposalStatus::Accepted {
            if proposal.core_creation().is_none() && proposal.core_conflict().is_none() {
                return Err(StoreError::StoreCorrupt);
            }
            let acceptance = proposal
                .acceptance
                .as_ref()
                .ok_or(StoreError::StoreCorrupt)?;
            if let ProposalAcceptanceAuthority::CoreAutomatic {
                user_source_observation_ref,
                atom_acceptance_revision_id,
                support_validation_revision_id,
                ..
            } = &acceptance.authority_basis
            {
                let (revision, _) = proposal.core_creation().ok_or(StoreError::StoreCorrupt)?;
                let (atom, _) = input
                    .atom_revisions
                    .get(&revision)
                    .ok_or(StoreError::StoreCorrupt)?;
                let old = input
                    .proposal_revisions
                    .get(atom_acceptance_revision_id)
                    .and_then(|(p, _)| p.acceptance.as_ref());
                if atom.accepted_proposal_revision_id != Some(*atom_acceptance_revision_id)
                    || !old.is_some_and(|old| old.authorizes_exact_global_atom(atom))
                    || atom
                        .user_authorization_provenance
                        .as_ref()
                        .map(|p| p.user_source_observation_ref)
                        != Some(*user_source_observation_ref)
                    || acceptance.acceptance_event_ref != user_source_observation_ref.to_string()
                    || !input
                        .scenario_core
                        .validation(*support_validation_revision_id)
                        .is_some_and(|support| {
                            support.state == GlobalSupportState::Valid
                                && support.successor_ref == revision.to_string()
                        })
                {
                    return Err(StoreError::StoreCorrupt);
                }
                return Ok(());
            }
            let sources = validate_acceptance_sources(proposal, input)?;
            let ProposalAcceptanceAuthority::WebAcceptance {
                user_source_observation_ref,
                authorized_scope_ceiling,
                intent,
            } = &acceptance.authority_basis
            else {
                return Err(StoreError::StoreCorrupt);
            };
            if *user_source_observation_ref != sources.observation_id
                || intent.reviewed_scope(sources.reviewed).as_ref()
                    != Some(authorized_scope_ceiling)
                || !intent.capture_matches(sources.reviewed, sources.receipt, sources.observation)
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        return Ok(());
    }
    if proposal.target_kind == ProposalTargetKind::Procedure {
        let evertrace_domain::semantic::ProposalPayload::Procedure(payload) = &proposal.payload
        else {
            return Err(StoreError::StoreCorrupt);
        };
        let base_procedure = match (
            proposal.operation,
            proposal.target_id,
            proposal.base_revision_id,
        ) {
            (ProposalOperation::Create, None, None) => None,
            (
                ProposalOperation::Replace
                | ProposalOperation::Merge
                | ProposalOperation::Deprecate,
                Some(ProposalTargetId::Procedure(procedure_id)),
                Some(base_revision_id),
            ) => {
                let base = input
                    .procedure
                    .revision(base_revision_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                if base.procedure_id != procedure_id {
                    return Err(StoreError::StoreCorrupt);
                }
                Some(base)
            }
            _ => return Err(StoreError::StoreCorrupt),
        };
        if let ProcedureProposalPayload::Merge {
            draft,
            merged_revision_refs,
        } = payload.as_ref()
        {
            let base_revision_id = proposal.base_revision_id.ok_or(StoreError::StoreCorrupt)?;
            validate_merge_input_set(
                base_revision_id,
                merged_revision_refs,
                |revision_id| {
                    let revision = input
                        .procedure
                        .revision(revision_id)
                        .ok_or(StoreError::StoreCorrupt)?;
                    if revision.draft.kind != draft.kind
                        || !revision.draft.scope.contains(&draft.scope)
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    Ok(revision.procedure_id)
                },
                StoreError::StoreCorrupt,
            )?;
        }
        if proposal.status == ProposalStatus::Accepted {
            let acceptance = proposal
                .acceptance
                .as_ref()
                .ok_or(StoreError::StoreCorrupt)?;
            let evertrace_domain::semantic::AcceptedProposalTarget::Procedure {
                procedure_id,
                procedure_revision_id,
                auto_full_audit,
            } = &acceptance.accepted_target
            else {
                return Err(StoreError::StoreCorrupt);
            };
            if proposal.operation == ProposalOperation::Deprecate {
                let base = base_procedure.ok_or(StoreError::StoreCorrupt)?;
                if auto_full_audit.is_some()
                    || base.procedure_id != *procedure_id
                    || base.revision_id != *procedure_revision_id
                {
                    return Err(StoreError::StoreCorrupt);
                }
            } else if let ProcedureProposalPayload::Merge { draft, .. } = payload.as_ref() {
                let base = base_procedure.ok_or(StoreError::StoreCorrupt)?;
                let accepted = input
                    .procedure
                    .revision(*procedure_revision_id)
                    .ok_or(StoreError::StoreCorrupt)?;
                if auto_full_audit.is_some()
                    || accepted.procedure_id != *procedure_id
                    || accepted.procedure_id != base.procedure_id
                    || accepted.parent_revision_id != Some(base.revision_id)
                    || accepted.draft != *draft
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            match &acceptance.authority_basis {
                ProposalAcceptanceAuthority::WebAcceptance {
                    user_source_observation_ref,
                    authorized_scope_ceiling,
                    intent,
                } => {
                    let sources = validate_acceptance_sources(proposal, input)?;
                    let deprecation_scope_ok = proposal.operation != ProposalOperation::Deprecate
                        || base_procedure.is_some_and(|base| {
                            intent.deprecated_procedure_scope == Some(base.draft.scope)
                                && intent.procedure_coverage.is_none()
                        });
                    if auto_full_audit.is_some()
                        || !deprecation_scope_ok
                        || *user_source_observation_ref != sources.observation_id
                        || !validate_web_capture(intent, authorized_scope_ceiling, &sources, input)?
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                ProposalAcceptanceAuthority::ObjectiveEvidence {
                    user_source_observation_ref,
                } => {
                    if !matches!(
                        proposal.operation,
                        ProposalOperation::Create | ProposalOperation::Replace
                    ) {
                        return Err(StoreError::StoreCorrupt);
                    }
                    let draft = payload.draft().ok_or(StoreError::StoreCorrupt)?;
                    let audit = auto_full_audit.as_deref().ok_or(StoreError::StoreCorrupt)?;
                    audit
                        .validate(matches!(draft.scope, ProcedureScope::Global))
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    if audit.eligibility.verifier_observation_ref
                        != Some(*user_source_observation_ref)
                        || proposal.eligibility != ProposalEligibility::AutoEligibleFull
                        || acceptance.acceptance_event_ref
                            != user_source_observation_ref.to_string()
                        || acceptance.reviewer_identity
                            != format!("objective_evidence:{user_source_observation_ref}")
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    let (observation, _) = input
                        .source_observations
                        .get(user_source_observation_ref)
                        .ok_or(StoreError::StoreCorrupt)?;
                    let (receipt, _) = input
                        .source_receipts
                        .get(&observation.source_receipt_ref)
                        .ok_or(StoreError::StoreCorrupt)?;
                    if !matches!(observation.source_role, SourceRole::Host | SourceRole::Tool)
                        || observation.content_trust != ContentTrust::Observed
                        || observation.capture_completeness != CaptureCompleteness::Complete
                        || receipt.capture_completeness != CaptureCompleteness::Complete
                        || !proposal.evidence_refs.iter().any(|reference| {
                            reference == &observation.source_observation_id.to_string()
                                || reference == &receipt.source_receipt_id.to_string()
                        })
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
                ProposalAcceptanceAuthority::CurrentTaskExactMessage { .. }
                | ProposalAcceptanceAuthority::CoreAutomatic { .. }
                | ProposalAcceptanceAuthority::DeepDreamDescriptive { .. } => {
                    return Err(StoreError::StoreCorrupt);
                }
            }
        }
        return Ok(());
    }
    if proposal.target_kind != ProposalTargetKind::Atom {
        return Ok(());
    }
    match (proposal.target_id, proposal.base_revision_id) {
        (Some(ProposalTargetId::Atom(atom_id)), Some(base_revision_id)) => {
            let base = &input
                .atom_revisions
                .get(&base_revision_id)
                .ok_or(StoreError::StoreCorrupt)?
                .0;
            if base.atom_id != atom_id {
                return Err(StoreError::StoreCorrupt);
            }
        }
        (None, None) if proposal.operation == ProposalOperation::Create => {}
        _ => return Err(StoreError::StoreCorrupt),
    }
    if proposal.status == ProposalStatus::Accepted {
        let acceptance = proposal
            .acceptance
            .as_ref()
            .ok_or(StoreError::StoreCorrupt)?;
        if let ProposalAcceptanceAuthority::DeepDreamDescriptive {
            corroborating_refs, ..
        } = &acceptance.authority_basis
        {
            validate_deep_dream_atom_acceptance(proposal, acceptance, corroborating_refs, input)?;
            return Ok(());
        }
        let sources = validate_acceptance_sources(proposal, input)?;
        let acceptance_observation_id = sources.observation_id;
        let reviewed = sources.reviewed;
        let (_, accepted_atom_revision_id, _) =
            acceptance.accepted_atom().ok_or(StoreError::StoreCorrupt)?;
        let atom = &input
            .atom_revisions
            .get(&accepted_atom_revision_id)
            .ok_or(StoreError::StoreCorrupt)?
            .0;
        if !matches!(
            atom.scope,
            AtomScope::Task { .. } | AtomScope::Repository { .. } | AtomScope::Global
        ) {
            return Err(StoreError::StoreCorrupt);
        }
        let acceptance_receipt = sources.receipt;
        match &acceptance.authority_basis {
            ProposalAcceptanceAuthority::CurrentTaskExactMessage {
                user_source_observation_ref,
            } => {
                if *user_source_observation_ref != acceptance_observation_id
                    || acceptance_receipt.task_id != atom.scope.task_id()
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            ProposalAcceptanceAuthority::WebAcceptance {
                user_source_observation_ref,
                authorized_scope_ceiling,
                intent,
            } => {
                if *user_source_observation_ref != acceptance_observation_id
                    || authorized_scope_ceiling != &atom.scope
                    || acceptance_receipt.task_id != atom.scope.task_id()
                    || !validate_web_capture(intent, authorized_scope_ceiling, &sources, input)?
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            ProposalAcceptanceAuthority::CoreAutomatic { .. }
            | ProposalAcceptanceAuthority::ObjectiveEvidence { .. }
            | ProposalAcceptanceAuthority::DeepDreamDescriptive { .. } => {
                return Err(StoreError::StoreCorrupt);
            }
        }
        let (accepted_atom_id, _, _) =
            acceptance.accepted_atom().ok_or(StoreError::StoreCorrupt)?;
        if atom.atom_id != accepted_atom_id
            || atom.accepted_proposal_id != Some(proposal.proposal_id)
            || atom.accepted_proposal_revision_id != Some(proposal.proposal_revision_id)
        {
            return Err(StoreError::StoreCorrupt);
        }
        match proposal.operation {
            ProposalOperation::Create => {
                if atom.parent_revision_id.is_some() || proposal.target_id.is_some() {
                    return Err(StoreError::StoreCorrupt);
                }
                if let ProposalAcceptanceAuthority::WebAcceptance { intent, .. } =
                    &acceptance.authority_basis
                    && intent.is_plain_global_creation(reviewed)
                {
                    let mut expected = reviewed
                        .web_global_creation_draft()
                        .ok_or(StoreError::StoreCorrupt)?
                        .clone();
                    expected
                        .source_observation_refs
                        .push(acceptance_observation_id);
                    expected.source_observation_refs.sort_unstable();
                    expected.source_observation_refs.dedup();
                    expected
                        .evidence_refs
                        .extend(reviewed.evidence_refs.iter().cloned());
                    expected.evidence_refs.sort_unstable();
                    expected.evidence_refs.dedup();
                    if atom.lifecycle_status != AtomLifecycleStatus::Active
                        || atom.created_at_us != acceptance.accepted_at_us
                        || AtomDraft::from(atom) != expected
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
            }
            ProposalOperation::Replace | ProposalOperation::Reclassify => {
                let base = input
                    .atom_revisions
                    .get(&proposal.base_revision_id.ok_or(StoreError::StoreCorrupt)?)
                    .ok_or(StoreError::StoreCorrupt)?
                    .0
                    .clone();
                let accepted_support_global = proposal.operation == ProposalOperation::Replace
                    && base.scope == AtomScope::Global
                    && support_validation_ref.is_some();
                if !(matches!(
                    base.scope,
                    AtomScope::Task { .. } | AtomScope::Repository { .. }
                ) || accepted_support_global)
                    || atom.parent_revision_id != Some(base.revision_id)
                    || atom.atom_id != base.atom_id
                    || proposal.operation == ProposalOperation::Replace && atom.kind != base.kind
                    || atom.lifecycle_status != AtomLifecycleStatus::Active
                {
                    return Err(StoreError::StoreCorrupt);
                }
                let replacement = proposal.atom_support_replacement();
                if base.scope == AtomScope::Global
                    && let ProposalAcceptanceAuthority::WebAcceptance { intent, .. } =
                        &acceptance.authority_basis
                    && (intent.edit().is_some()
                        || intent.reauthorization.is_some()
                        || replacement.is_none_or(|(_, draft)| {
                            draft.supports_revision_refs == base.supports_revision_refs
                        }))
                {
                    return Err(StoreError::StoreCorrupt);
                }
                if base.scope == AtomScope::Global
                    && (atom.supports_revision_refs != base.supports_revision_refs
                        || replacement.is_some_and(|(_, draft)| {
                            draft.supports_revision_refs != base.supports_revision_refs
                        }))
                {
                    let (validation, draft) = replacement.ok_or(StoreError::StoreCorrupt)?;
                    let validation = validation.to_string();
                    if support_validation_ref.as_deref() != Some(validation.as_str()) {
                        return Err(StoreError::StoreCorrupt);
                    }
                    let mut expected = draft.clone();
                    expected.evidence_refs.push(validation);
                    expected.evidence_refs.sort();
                    expected.evidence_refs.dedup();
                    expected
                        .source_observation_refs
                        .push(acceptance_observation_id);
                    expected.source_observation_refs.sort();
                    expected.source_observation_refs.dedup();
                    if AtomDraft::from(atom) != expected {
                        return Err(StoreError::StoreCorrupt);
                    }
                }
            }
            ProposalOperation::Deprecate => {
                let base = &input
                    .atom_revisions
                    .get(&proposal.base_revision_id.ok_or(StoreError::StoreCorrupt)?)
                    .ok_or(StoreError::StoreCorrupt)?
                    .0;
                let accepted_support_global =
                    base.scope == AtomScope::Global && support_validation_ref.is_some();
                if !(matches!(
                    base.scope,
                    AtomScope::Task { .. } | AtomScope::Repository { .. }
                ) || accepted_support_global)
                    || atom.parent_revision_id != Some(base.revision_id)
                    || atom.atom_id != base.atom_id
                    || atom.lifecycle_status != AtomLifecycleStatus::Deprecated
                    || atom.authority != base.authority
                {
                    return Err(StoreError::StoreCorrupt);
                }
                if matches!(
                    &acceptance.authority_basis,
                    ProposalAcceptanceAuthority::WebAcceptance { .. }
                ) && (!(accepted_support_global
                    || matches!(
                        base.scope,
                        AtomScope::Task { .. } | AtomScope::Repository { .. }
                    ))
                    || *atom
                        != base.deprecation_successor(
                            atom.revision_id,
                            (proposal.proposal_id, proposal.proposal_revision_id),
                            acceptance.accepted_at_us,
                        ))
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            ProposalOperation::Merge => {
                let ProposalPayload::Atom(payload) = &proposal.payload else {
                    return Err(StoreError::StoreCorrupt);
                };
                let AtomProposalPayload::Merge {
                    draft,
                    merged_revision_refs,
                } = payload.as_ref()
                else {
                    return Err(StoreError::StoreCorrupt);
                };
                let base_revision_id = proposal.base_revision_id.ok_or(StoreError::StoreCorrupt)?;
                let Some(ProposalTargetId::Atom(target_atom_id)) = proposal.target_id else {
                    return Err(StoreError::StoreCorrupt);
                };
                if merged_revision_refs != &draft.supersedes_revision_refs {
                    return Err(StoreError::StoreCorrupt);
                }
                validate_merge_input_set(
                    base_revision_id,
                    merged_revision_refs,
                    |revision_id| {
                        let input = &input
                            .atom_revisions
                            .get(&revision_id)
                            .ok_or(StoreError::StoreCorrupt)?
                            .0;
                        if input.lifecycle_status != AtomLifecycleStatus::Active
                            || input.kind != draft.kind
                            || !input.scope.contains(&draft.scope)
                        {
                            return Err(StoreError::StoreCorrupt);
                        }
                        Ok(input.atom_id)
                    },
                    StoreError::StoreCorrupt,
                )?;
                if atom.atom_id != target_atom_id
                    || atom.parent_revision_id != Some(base_revision_id)
                    || atom.lifecycle_status != AtomLifecycleStatus::Active
                    || atom.kind != draft.kind
                    || atom.scope != draft.scope
                    || atom.supersedes_revision_refs != *merged_revision_refs
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            ProposalOperation::Split => return Err(StoreError::StoreCorrupt),
        }
    }
    Ok(())
}

struct AcceptanceSources<'a> {
    observation_id: SourceObservationId,
    observation: &'a SourceObservation,
    receipt: &'a SourceReceipt,
    reviewed: &'a RevisionProposal,
}

fn validate_reviewed_proposal_parent<'a>(
    proposal: &RevisionProposal,
    acceptance: &ProposalAcceptance,
    input: &'a SemanticRelationInputs<'a>,
) -> Result<&'a RevisionProposal, StoreError> {
    let reviewed = &input
        .proposal_revisions
        .get(&acceptance.reviewed_proposal_revision_id)
        .ok_or(StoreError::StoreCorrupt)?
        .0;
    let direct_review_parent =
        proposal.parent_proposal_revision_id == Some(acceptance.reviewed_proposal_revision_id);
    let validating_review_parent = proposal
        .parent_proposal_revision_id
        .and_then(|parent| input.proposal_revisions.get(&parent))
        .is_some_and(|(validating, _)| {
            validating.proposal_id == proposal.proposal_id
                && validating.status == ProposalStatus::Validating
                && validating.parent_proposal_revision_id
                    == Some(acceptance.reviewed_proposal_revision_id)
                && validating.fingerprint == acceptance.reviewed_fingerprint
        });
    if reviewed.proposal_id != proposal.proposal_id
        || reviewed.fingerprint != acceptance.reviewed_fingerprint
        || !matches!(
            reviewed.status,
            ProposalStatus::Pending | ProposalStatus::Validating
        )
        || !(direct_review_parent || validating_review_parent)
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(reviewed)
}

fn validate_deep_dream_atom_acceptance(
    proposal: &RevisionProposal,
    acceptance: &ProposalAcceptance,
    corroborating_refs: &[String],
    input: &SemanticRelationInputs<'_>,
) -> Result<(), StoreError> {
    if proposal.operation != ProposalOperation::Create
        || proposal.target_id.is_some()
        || proposal.base_revision_id.is_some()
        || proposal.created_by == ProposalCreatedBy::User
        || proposal.eligibility != ProposalEligibility::AutoEligible
    {
        return Err(StoreError::StoreCorrupt);
    }
    let reviewed = validate_reviewed_proposal_parent(proposal, acceptance, input)?;
    if reviewed.created_by == ProposalCreatedBy::User {
        return Err(StoreError::StoreCorrupt);
    }
    let ProposalPayload::Atom(payload) = &proposal.payload else {
        return Err(StoreError::StoreCorrupt);
    };
    let AtomProposalPayload::Create { draft } = payload.as_ref() else {
        return Err(StoreError::StoreCorrupt);
    };
    let (accepted_atom_id, accepted_atom_revision_id, _) =
        acceptance.accepted_atom().ok_or(StoreError::StoreCorrupt)?;
    let atom = &input
        .atom_revisions
        .get(&accepted_atom_revision_id)
        .ok_or(StoreError::StoreCorrupt)?
        .0;
    let target_repo = match atom.scope {
        AtomScope::Repository {
            repository_instance_id,
        }
        | AtomScope::Worktree {
            repository_instance_id,
            ..
        } => repository_instance_id,
        _ => return Err(StoreError::StoreCorrupt),
    };
    if atom.atom_id != accepted_atom_id
        || atom.parent_revision_id.is_some()
        || atom.accepted_proposal_id != Some(proposal.proposal_id)
        || atom.accepted_proposal_revision_id != Some(proposal.proposal_revision_id)
        || atom.lifecycle_status != AtomLifecycleStatus::Active
        || atom.kind != draft.kind
        || atom.epistemic_status != draft.epistemic_status
        || atom.value != draft.value
        || atom.scope != draft.scope
        || atom.applicability_expr != draft.applicability_expr
        || atom.future_cue_lifecycle_exprs != draft.future_cue_lifecycle_exprs
        || atom.validity_interval != draft.validity_interval
        || atom.provenance != draft.provenance
        || atom.supersedes_revision_refs != draft.supersedes_revision_refs
        || atom.supports_revision_refs != draft.supports_revision_refs
        || atom.contradicts_revision_refs != draft.contradicts_revision_refs
        || atom.source_observation_refs != draft.source_observation_refs
        || !draft
            .evidence_refs
            .iter()
            .all(|reference| atom.evidence_refs.contains(reference))
    {
        return Err(StoreError::StoreCorrupt);
    }
    validate_accepted_authority(atom, proposal, acceptance)?;
    let mut distinct_digests = BTreeSet::new();
    let mut distinct_sessions = BTreeSet::new();
    for reference in corroborating_refs {
        let cited = proposal.evidence_refs.contains(reference)
            || proposal.source_cohort_refs.contains(reference)
            || atom.evidence_refs.contains(reference)
            || reference
                .parse::<SourceObservationId>()
                .is_ok_and(|obs_id| atom.source_observation_refs.contains(&obs_id));
        if !cited {
            return Err(StoreError::StoreCorrupt);
        }
        if let Ok(digest_id) = reference.parse::<SemanticDigestId>() {
            let (digest, _) = input
                .semantic_digests
                .get(&digest_id)
                .ok_or(StoreError::StoreCorrupt)?;
            if digest.status == SemanticDigestStatus::RejectedInvalid
                || digest.repository_id != Some(target_repo)
            {
                return Err(StoreError::StoreCorrupt);
            }
            distinct_digests.insert(digest_id);
        } else if let Ok(obs_id) = reference.parse::<SourceObservationId>() {
            let (obs, _) = input
                .source_observations
                .get(&obs_id)
                .ok_or(StoreError::StoreCorrupt)?;
            let (receipt, _) = input
                .source_receipts
                .get(&obs.source_receipt_ref)
                .ok_or(StoreError::StoreCorrupt)?;
            if receipt.repository_instance_id != Some(target_repo) {
                return Err(StoreError::StoreCorrupt);
            }
            let session_key = if receipt.source_session_ref.is_empty() {
                receipt.source_instance_id.as_str()
            } else {
                receipt.source_session_ref.as_str()
            };
            distinct_sessions.insert(session_key);
        } else {
            return Err(StoreError::StoreCorrupt);
        }
    }
    if distinct_digests.len() < 2 && distinct_sessions.len() < 2 {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn validate_acceptance_sources<'a>(
    proposal: &RevisionProposal,
    input: &'a SemanticRelationInputs<'a>,
) -> Result<AcceptanceSources<'a>, StoreError> {
    let acceptance = proposal
        .acceptance
        .as_ref()
        .ok_or(StoreError::StoreCorrupt)?;
    let observation_id = acceptance
        .acceptance_event_ref
        .parse::<SourceObservationId>()
        .map_err(|_| StoreError::StoreCorrupt)?;
    let observation = &input
        .source_observations
        .get(&observation_id)
        .ok_or(StoreError::StoreCorrupt)?
        .0;
    if observation.source_role != SourceRole::User
        || observation.content_trust != ContentTrust::UserStatement
        || observation.observation_role != ObservationRole::Message
        || acceptance.reviewer_identity != format!("user_source:{observation_id}")
    {
        return Err(StoreError::StoreCorrupt);
    }
    let reviewed = validate_reviewed_proposal_parent(proposal, acceptance, input)?;
    let receipt = &input
        .source_receipts
        .get(&observation.source_receipt_ref)
        .ok_or(StoreError::StoreCorrupt)?
        .0;
    if receipt.observation_role != ObservationRole::Message
        || observation.capture_completeness != CaptureCompleteness::Complete
        || receipt.capture_completeness != CaptureCompleteness::Complete
        || observation.source_observation_id != receipt.source_observation_id
        || observation.source_instance_id != receipt.source_instance_id
        || observation.source_revision != receipt.source_revision
        || observation.source_record_identity != receipt.source_record_identity
        || observation.adapter_revision != receipt.adapter_revision
        || observation.canonicalization_revision != receipt.canonicalization_revision
        || observation.correlation.adapter_manifest_ref != receipt.adapter_manifest_ref
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(AcceptanceSources {
        observation_id,
        observation,
        receipt,
        reviewed,
    })
}

fn validate_web_capture(
    intent: &WebAcceptanceIntent,
    authorized_scope_ceiling: &AtomScope,
    sources: &AcceptanceSources<'_>,
    input: &SemanticRelationInputs<'_>,
) -> Result<bool, StoreError> {
    let original = if intent.edit().is_some() {
        let revision = sources
            .receipt
            .source_revision
            .as_str()
            .parse::<RevisionId>()
            .map_err(|_| StoreError::StoreCorrupt)?;
        &input
            .proposal_revisions
            .get(&revision)
            .ok_or(StoreError::StoreCorrupt)?
            .0
    } else {
        sources.reviewed
    };
    if HumanAtomAuthoring::creation_scope_for_review(original).is_some() {
        let [source] = original.source_cohort_refs.as_slice() else {
            return Err(StoreError::StoreCorrupt);
        };
        let source = source
            .parse::<SourceObservationId>()
            .map_err(|_| StoreError::StoreCorrupt)?;
        let Some((author, _)) = input.source_observations.get(&source) else {
            return Err(StoreError::StoreCorrupt);
        };
        if input
            .source_receipts
            .get(&author.source_receipt_ref)
            .is_none_or(|(receipt, _)| {
                receipt.eligible_event_manifest_ref != HUMAN_CREATION_MANIFEST
                    || receipt.source_ref != original.proposal_id.to_string()
            })
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    Ok(
        intent.reviewed_scope(original).as_ref() == Some(authorized_scope_ceiling)
            && intent.matches_reviewed(original, sources.reviewed)
            && intent.capture_matches(original, sources.receipt, sources.observation),
    )
}

fn validate_accepted_authority(
    atom: &Atom,
    proposal: &RevisionProposal,
    acceptance: &evertrace_domain::semantic::ProposalAcceptance,
) -> Result<(), StoreError> {
    if proposal.operation == ProposalOperation::Deprecate {
        return match &acceptance.authority_basis {
            ProposalAcceptanceAuthority::WebAcceptance {
                authorized_scope_ceiling: AtomScope::Global,
                ..
            } if atom.scope == AtomScope::Global
                && proposal.support_deprecation_validation().is_some() =>
            {
                Ok(())
            }
            ProposalAcceptanceAuthority::WebAcceptance {
                authorized_scope_ceiling,
                ..
            } if matches!(
                atom.scope,
                AtomScope::Task { .. } | AtomScope::Repository { .. }
            ) && *authorized_scope_ceiling == atom.scope =>
            {
                Ok(())
            }
            _ => Err(StoreError::StoreCorrupt),
        };
    }
    match &acceptance.authority_basis {
        ProposalAcceptanceAuthority::CurrentTaskExactMessage {
            user_source_observation_ref,
        } => {
            let user = atom
                .user_authorization_provenance
                .as_ref()
                .ok_or(StoreError::StoreCorrupt)?;
            if atom.authority != AtomAuthority::UserExplicit
                || user.mode != UserAuthorizationMode::CurrentTaskExactMessage
                || user.user_source_observation_ref != *user_source_observation_ref
                || acceptance.acceptance_event_ref != user_source_observation_ref.to_string()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        ProposalAcceptanceAuthority::WebAcceptance {
            user_source_observation_ref,
            authorized_scope_ceiling,
            ..
        } => {
            let user = atom
                .user_authorization_provenance
                .as_ref()
                .ok_or(StoreError::StoreCorrupt)?;
            if atom.authority != AtomAuthority::UserExplicit
                || user.mode != UserAuthorizationMode::WebAcceptance
                || user.user_source_observation_ref != *user_source_observation_ref
                || user.authorized_scope_ceiling != *authorized_scope_ceiling
                || user.acceptance_event_ref.as_deref()
                    != Some(acceptance.acceptance_event_ref.as_str())
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        ProposalAcceptanceAuthority::CoreAutomatic { .. } => return Err(StoreError::StoreCorrupt),
        ProposalAcceptanceAuthority::ObjectiveEvidence {
            user_source_observation_ref,
        } => {
            if atom.authority != AtomAuthority::ObjectiveEvidence
                || acceptance.acceptance_event_ref != user_source_observation_ref.to_string()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        ProposalAcceptanceAuthority::DeepDreamDescriptive { job_id, .. } => {
            if proposal.operation != ProposalOperation::Create
                || proposal.created_by == ProposalCreatedBy::User
                || proposal.eligibility != ProposalEligibility::AutoEligible
                || atom.authority != AtomAuthority::AgentInferred
                || !atom
                    .kind
                    .is_valid_agent_inferred_descriptive_epistemic(atom.epistemic_status)
                || !matches!(
                    atom.scope,
                    AtomScope::Repository { .. } | AtomScope::Worktree { .. }
                )
                || atom.user_authorization_provenance.is_some()
                || atom.policy_authority_provenance.is_some()
                || acceptance.reviewer_identity != format!("deep_dream_v1:{job_id}")
                || acceptance.acceptance_event_ref != job_id.to_string()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
    }
    Ok(())
}

fn validate_scope(scope: &AtomScope, input: &SemanticRelationInputs<'_>) -> Result<(), StoreError> {
    match scope {
        AtomScope::Task { task_id } if input.tasks.contains_key(task_id) => Ok(()),
        AtomScope::Repository {
            repository_instance_id,
        } if input.repositories.contains_key(repository_instance_id) => Ok(()),
        AtomScope::Worktree {
            repository_instance_id,
            worktree_instance_id,
        } if input
            .worktrees
            .get(worktree_instance_id)
            .is_some_and(|(worktree, _)| {
                worktree.repository_instance_id == *repository_instance_id
                    && input.repositories.contains_key(repository_instance_id)
            }) =>
        {
            Ok(())
        }
        AtomScope::Global => Ok(()),
        _ => Err(StoreError::StoreCorrupt),
    }
}

fn evidence_exists(reference: &str, input: &SemanticRelationInputs<'_>) -> bool {
    reference
        .parse::<SourceReceiptId>()
        .is_ok_and(|id| input.source_receipts.contains_key(&id))
        || reference
            .parse::<SourceObservationId>()
            .is_ok_and(|id| input.source_observations.contains_key(&id))
        || reference
            .parse::<ResultEvidenceId>()
            .is_ok_and(|id| input.results.contains_key(&id))
        || reference
            .parse::<WorkArtifactId>()
            .is_ok_and(|id| input.artifacts.contains_key(&id))
        || reference
            .parse::<RevisionId>()
            .is_ok_and(|id| input.atom_revisions.contains_key(&id))
        || reference
            .parse::<SemanticDigestId>()
            .is_ok_and(|id| input.semantic_digests.contains_key(&id))
}

fn valid_procedure_negative_reference(
    proposal: &RevisionProposal,
    reference: &str,
    input: &SemanticRelationInputs<'_>,
) -> bool {
    let (
        ProposalPayload::Procedure(payload),
        Some(ProposalTargetId::Procedure(procedure_id)),
        Some(base_revision_id),
        Ok(negative_id),
    ) = (
        &proposal.payload,
        proposal.target_id,
        proposal.base_revision_id,
        reference.parse::<evertrace_domain::ids::ProcedureNegativeEvidenceId>(),
    )
    else {
        return false;
    };
    proposal.target_kind == ProposalTargetKind::Procedure
        && proposal.operation == ProposalOperation::Replace
        && matches!(
            payload.as_ref(),
            evertrace_domain::semantic::ProcedureProposalPayload::Replace { .. }
        )
        && payload
            .draft()
            .is_some_and(|draft| draft.evidence_refs.iter().any(|value| value == reference))
        && input
            .procedure
            .negative_entry(negative_id)
            .is_some_and(|(negative, _)| {
                negative.procedure_revision_id == base_revision_id
                    && input
                        .procedure
                        .revision(base_revision_id)
                        .is_some_and(|base| base.procedure_id == procedure_id)
            })
}

fn objective_evidence_exists(reference: &str, input: &SemanticRelationInputs<'_>) -> bool {
    reference.parse::<SourceReceiptId>().is_ok_and(|id| {
        input.source_receipts.get(&id).is_some_and(|(receipt, _)| {
            input
                .source_observations
                .get(&receipt.source_observation_id)
                .is_some_and(|(observation, _)| {
                    matches!(observation.source_role, SourceRole::Tool | SourceRole::Host)
                        && observation.content_trust == ContentTrust::Observed
                })
        })
    }) || reference.parse::<SourceObservationId>().is_ok_and(|id| {
        input
            .source_observations
            .get(&id)
            .is_some_and(|(observation, _)| {
                matches!(observation.source_role, SourceRole::Tool | SourceRole::Host)
                    && observation.content_trust == ContentTrust::Observed
            })
    }) || reference.parse::<ResultEvidenceId>().is_ok_and(|id| {
        input.results.get(&id).is_some_and(|(result, _)| {
            result.completeness == evertrace_domain::semantic::EvidenceCompleteness::Complete
                && result
                    .verifier_receipt
                    .as_ref()
                    .is_some_and(|receipt| receipt.status == VerifierStatus::Passed)
        })
    }) || reference.parse::<WorkArtifactId>().is_ok_and(|id| {
        input.artifacts.get(&id).is_some_and(|(artifact, _)| {
            artifact.revision.payload_status == ArtifactPayloadStatus::Available
        })
    })
}
