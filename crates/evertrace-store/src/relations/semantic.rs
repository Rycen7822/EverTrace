use std::collections::BTreeSet;

use evertrace_domain::procedure::{
    ProcedureNegativeEvidence, ProcedureNegativeReviewEvent, ProcedureRevision,
    ProcedureUsageRevision,
};
use evertrace_domain::semantic::{
    Atom, CoreMembership, GlobalSuccessorSupportContract, ProposalStatus, ProposalTargetId,
    RevisionProposal, SemanticDigest, WikiProjection,
};

use crate::StoreError;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SemanticRelationKind {
    AtomRevisionSuccessor,
    AtomSupersedes,
    AtomSupports,
    AtomContradicts,
    AtomFromSourceObservation,
    ProposalRevisionSuccessor,
    ProposalReviewedRevision,
    ProposalTargetsAtom,
    ProposalAcceptedAtomRevision,
    CoreMembershipToAtomRevision,
    CoreMembershipSuccessor,
    SupportContractSupportsRevision,
    SupportContractAuthorizesRevision,
    ProcedureRevisionSuccessor,
    ProcedureSupportsRevision,
    ProcedureUsageToRevision,
    ProcedureUsageToTask,
    ProcedureUsageToWorkstream,
    ProcedureUsageToExposureEpisode,
    ProcedureUsageToAttempt,
    ProcedureUsageToActionOperation,
    ProcedureUsageToVerificationOperation,
    ProcedureUsageToBindingRevision,
    ProcedureUsageToScopeEffect,
    ProcedureNegativeToUsage,
    ProcedureNegativeToRevision,
    ProcedureNegativeToTask,
    ProcedureReviewToNegative,
    WikiToSourceAtom,
    WikiToSourceEpisode,
    SemanticDigestToEpisode,
    SemanticDigestToTask,
    SemanticDigestToDirectSource,
}

pub fn build_procedure_usage_relation_rows(
    usages: &[ProcedureUsageRevision],
    negatives: &[ProcedureNegativeEvidence],
    reviews: &[ProcedureNegativeReviewEvent],
) -> Result<Vec<SemanticRelationRow>, StoreError> {
    let usage_ids = usages
        .iter()
        .map(|value| value.procedure_usage_id)
        .collect::<BTreeSet<_>>();
    let negative_ids = negatives
        .iter()
        .map(|value| value.negative_evidence_id)
        .collect::<BTreeSet<_>>();
    if usage_ids.len() != usages.len() || negative_ids.len() != negatives.len() {
        return Err(StoreError::InvalidInput);
    }
    let mut rows = BTreeSet::new();
    for usage in usages {
        if !usage.validate() {
            return Err(StoreError::InvalidInput);
        }
        let source = usage.usage_revision_id.to_string();
        let mut add = |kind, target: String| {
            rows.insert(SemanticRelationRow {
                kind,
                source_id: source.clone(),
                target_id: target,
            });
        };
        add(
            SemanticRelationKind::ProcedureUsageToRevision,
            usage.procedure_revision_id.to_string(),
        );
        add(
            SemanticRelationKind::ProcedureUsageToTask,
            usage.task_id.to_string(),
        );
        add(
            SemanticRelationKind::ProcedureUsageToWorkstream,
            usage.workstream_id.to_string(),
        );
        add(
            SemanticRelationKind::ProcedureUsageToExposureEpisode,
            usage.exposure_episode_revision_id.to_string(),
        );
        for value in &usage.attempt_ids {
            add(
                SemanticRelationKind::ProcedureUsageToAttempt,
                value.to_string(),
            );
        }
        for value in &usage.action_operation_refs {
            add(
                SemanticRelationKind::ProcedureUsageToActionOperation,
                value.to_string(),
            );
        }
        for value in &usage.verification_operation_refs {
            add(
                SemanticRelationKind::ProcedureUsageToVerificationOperation,
                value.to_string(),
            );
        }
        for value in &usage.work_binding_revision_refs {
            add(
                SemanticRelationKind::ProcedureUsageToBindingRevision,
                value.to_string(),
            );
        }
        for value in &usage.scope_effect_refs {
            add(
                SemanticRelationKind::ProcedureUsageToScopeEffect,
                value.to_string(),
            );
        }
    }
    for negative in negatives {
        if !negative.validate() || !usage_ids.contains(&negative.procedure_usage_id) {
            return Err(StoreError::InvalidInput);
        }
        let source = negative.negative_evidence_id.to_string();
        for (kind, target) in [
            (
                SemanticRelationKind::ProcedureNegativeToUsage,
                negative.procedure_usage_id.to_string(),
            ),
            (
                SemanticRelationKind::ProcedureNegativeToRevision,
                negative.procedure_revision_id.to_string(),
            ),
            (
                SemanticRelationKind::ProcedureNegativeToTask,
                negative.task_id.to_string(),
            ),
        ] {
            rows.insert(SemanticRelationRow {
                kind,
                source_id: source.clone(),
                target_id: target,
            });
        }
    }
    for review in reviews {
        if !review.validate() || !negative_ids.contains(&review.negative_evidence_id) {
            return Err(StoreError::InvalidInput);
        }
        rows.insert(SemanticRelationRow {
            kind: SemanticRelationKind::ProcedureReviewToNegative,
            source_id: review.review_event_id.to_string(),
            target_id: review.negative_evidence_id.to_string(),
        });
    }
    Ok(rows.into_iter().collect())
}

pub(crate) fn rebuild_procedure_relation_rows(
    procedures: &[ProcedureRevision],
    atoms: &[Atom],
) -> Result<Vec<SemanticRelationRow>, StoreError> {
    let procedure_revisions = procedures
        .iter()
        .map(|value| value.revision_id)
        .collect::<BTreeSet<_>>();
    let atom_revisions = atoms
        .iter()
        .map(|value| value.revision_id)
        .collect::<BTreeSet<_>>();
    if procedure_revisions.len() != procedures.len() {
        return Err(StoreError::InvalidInput);
    }
    let mut rows = BTreeSet::new();
    for procedure in procedures {
        procedure.validate().map_err(|_| StoreError::InvalidInput)?;
        if let Some(parent) = procedure
            .parent_revision_id
            .filter(|parent| procedure_revisions.contains(parent))
        {
            insert(
                &mut rows,
                SemanticRelationKind::ProcedureRevisionSuccessor,
                procedure.revision_id,
                parent,
            );
        }
        for support in procedure
            .draft
            .support_revision_refs
            .iter()
            .filter(|id| atom_revisions.contains(id))
        {
            insert(
                &mut rows,
                SemanticRelationKind::ProcedureSupportsRevision,
                procedure.revision_id,
                *support,
            );
        }
    }
    Ok(rows.into_iter().collect())
}

pub fn build_core_support_relation_rows(
    memberships: &[CoreMembership],
    contracts: &[GlobalSuccessorSupportContract],
) -> Result<Vec<SemanticRelationRow>, StoreError> {
    let membership_revisions = memberships
        .iter()
        .map(|value| value.membership_revision_id)
        .collect::<BTreeSet<_>>();
    let contract_ids = contracts
        .iter()
        .map(|value| value.support_contract_revision_id)
        .collect::<BTreeSet<_>>();
    if membership_revisions.len() != memberships.len() || contract_ids.len() != contracts.len() {
        return Err(StoreError::InvalidInput);
    }
    let mut rows = BTreeSet::new();
    for membership in memberships {
        membership
            .validate()
            .map_err(|_| StoreError::InvalidInput)?;
        if !contract_ids.contains(&membership.support_contract_ref) {
            return Err(StoreError::InvalidInput);
        }
        rows.insert(SemanticRelationRow {
            kind: SemanticRelationKind::CoreMembershipToAtomRevision,
            source_id: membership.membership_revision_id.to_string(),
            target_id: membership.atom_revision_id.to_string(),
        });
        if let Some(parent) = membership.supersedes_membership_revision_id {
            if !membership_revisions.contains(&parent) {
                return Err(StoreError::InvalidInput);
            }
            rows.insert(SemanticRelationRow {
                kind: SemanticRelationKind::CoreMembershipSuccessor,
                source_id: membership.membership_revision_id.to_string(),
                target_id: parent.to_string(),
            });
        }
    }
    for contract in contracts {
        contract.validate().map_err(|_| StoreError::InvalidInput)?;
        for revision in &contract.support_revision_refs {
            rows.insert(SemanticRelationRow {
                kind: SemanticRelationKind::SupportContractSupportsRevision,
                source_id: contract.support_contract_revision_id.to_string(),
                target_id: revision.to_string(),
            });
        }
        for revision in &contract.authorization_revision_refs {
            rows.insert(SemanticRelationRow {
                kind: SemanticRelationKind::SupportContractAuthorizesRevision,
                source_id: contract.support_contract_revision_id.to_string(),
                target_id: revision.to_string(),
            });
        }
    }
    Ok(rows.into_iter().collect())
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SemanticRelationRow {
    pub kind: SemanticRelationKind,
    pub source_id: String,
    pub target_id: String,
}

pub fn build_wiki_relation_rows(
    projections: &[WikiProjection],
) -> Result<Vec<SemanticRelationRow>, StoreError> {
    let mut rows = BTreeSet::new();
    for projection in projections {
        projection
            .validate()
            .map_err(|_| StoreError::InvalidInput)?;
        for atom_id in &projection.source_atom_ids {
            rows.insert(SemanticRelationRow {
                kind: SemanticRelationKind::WikiToSourceAtom,
                source_id: projection.page_id.to_string(),
                target_id: atom_id.to_string(),
            });
        }
        for episode_id in &projection.source_episode_ids {
            rows.insert(SemanticRelationRow {
                kind: SemanticRelationKind::WikiToSourceEpisode,
                source_id: projection.page_id.to_string(),
                target_id: episode_id.to_string(),
            });
        }
    }
    Ok(rows.into_iter().collect())
}

pub fn build_semantic_digest_relation_rows(
    digests: &[SemanticDigest],
) -> Result<Vec<SemanticRelationRow>, StoreError> {
    let mut rows = BTreeSet::new();
    for digest in digests {
        digest.validate().map_err(|_| StoreError::InvalidInput)?;
        let source_id = digest.semantic_digest_id.to_string();
        if let Some(episode_id) = digest.episode_id {
            rows.insert(SemanticRelationRow {
                kind: SemanticRelationKind::SemanticDigestToEpisode,
                source_id: source_id.clone(),
                target_id: episode_id.to_string(),
            });
        }
        if let Some(task_id) = digest.task_id {
            rows.insert(SemanticRelationRow {
                kind: SemanticRelationKind::SemanticDigestToTask,
                source_id: source_id.clone(),
                target_id: task_id.to_string(),
            });
        }
        for reference in &digest.selected_direct_refs {
            rows.insert(SemanticRelationRow {
                kind: SemanticRelationKind::SemanticDigestToDirectSource,
                source_id: source_id.clone(),
                target_id: reference.clone(),
            });
        }
    }
    Ok(rows.into_iter().collect())
}

pub fn build_semantic_relation_rows(
    atoms: &[Atom],
    proposals: &[RevisionProposal],
) -> Result<Vec<SemanticRelationRow>, StoreError> {
    semantic_relation_rows(atoms, proposals, false)
}

/// The object projection has already validated the deletion and repository closures.
pub(crate) fn rebuild_semantic_relation_rows(
    atoms: &[Atom],
    proposals: &[RevisionProposal],
) -> Result<Vec<SemanticRelationRow>, StoreError> {
    semantic_relation_rows(atoms, proposals, true)
}

fn semantic_relation_rows(
    atoms: &[Atom],
    proposals: &[RevisionProposal],
    omit_absent_atom_edges: bool,
) -> Result<Vec<SemanticRelationRow>, StoreError> {
    let atom_revisions = atoms
        .iter()
        .map(|atom| atom.revision_id)
        .collect::<BTreeSet<_>>();
    let atom_ids = atoms
        .iter()
        .map(|atom| atom.atom_id)
        .collect::<BTreeSet<_>>();
    let proposal_revisions = proposals
        .iter()
        .map(|proposal| proposal.proposal_revision_id)
        .collect::<BTreeSet<_>>();
    if atom_revisions.len() != atoms.len() || proposal_revisions.len() != proposals.len() {
        return Err(StoreError::InvalidInput);
    }
    let mut rows = BTreeSet::new();
    for atom in atoms {
        atom.validate().map_err(|_| StoreError::InvalidInput)?;
        for (kind, refs) in [
            (
                SemanticRelationKind::AtomRevisionSuccessor,
                atom.parent_revision_id.as_slice(),
            ),
            (
                SemanticRelationKind::AtomSupersedes,
                atom.supersedes_revision_refs.as_slice(),
            ),
            (
                SemanticRelationKind::AtomSupports,
                atom.supports_revision_refs.as_slice(),
            ),
            (
                SemanticRelationKind::AtomContradicts,
                atom.contradicts_revision_refs.as_slice(),
            ),
        ] {
            for &revision in refs {
                if !atom_revisions.contains(&revision) {
                    if omit_absent_atom_edges {
                        continue;
                    }
                    return Err(StoreError::InvalidInput);
                }
                insert(&mut rows, kind, atom.revision_id, revision);
            }
        }
        for observation in &atom.source_observation_refs {
            rows.insert(SemanticRelationRow {
                kind: SemanticRelationKind::AtomFromSourceObservation,
                source_id: atom.revision_id.to_string(),
                target_id: observation.to_string(),
            });
        }
    }
    for proposal in proposals {
        proposal.validate().map_err(|_| StoreError::InvalidInput)?;
        if let Some((left, right, _)) = proposal.core_conflict_declaration()
            && proposal.declares_core_conflict(left, right)
        {
            if atom_revisions.contains(&left) && atom_revisions.contains(&right) {
                insert(
                    &mut rows,
                    SemanticRelationKind::AtomContradicts,
                    left,
                    right,
                );
            } else if !omit_absent_atom_edges {
                return Err(StoreError::InvalidInput);
            }
        }
        if let Some(parent) = proposal.parent_proposal_revision_id {
            require_target(&proposal_revisions, parent)?;
            insert(
                &mut rows,
                SemanticRelationKind::ProposalRevisionSuccessor,
                proposal.proposal_revision_id,
                parent,
            );
        }
        if let Some(ProposalTargetId::Atom(atom_id)) = proposal.target_id {
            if !atom_ids.contains(&atom_id) {
                return Err(StoreError::InvalidInput);
            }
            rows.insert(SemanticRelationRow {
                kind: SemanticRelationKind::ProposalTargetsAtom,
                source_id: proposal.proposal_revision_id.to_string(),
                target_id: atom_id.to_string(),
            });
        }
        if proposal.status == ProposalStatus::Accepted {
            let acceptance = proposal
                .acceptance
                .as_ref()
                .ok_or(StoreError::InvalidInput)?;
            require_target(
                &proposal_revisions,
                acceptance.reviewed_proposal_revision_id,
            )?;
            insert(
                &mut rows,
                SemanticRelationKind::ProposalReviewedRevision,
                proposal.proposal_revision_id,
                acceptance.reviewed_proposal_revision_id,
            );
            if let Some((_, accepted_atom_revision_id, _)) = acceptance.accepted_atom() {
                require_target(&atom_revisions, accepted_atom_revision_id)?;
                insert(
                    &mut rows,
                    SemanticRelationKind::ProposalAcceptedAtomRevision,
                    proposal.proposal_revision_id,
                    accepted_atom_revision_id,
                );
            }
        }
    }
    Ok(rows.into_iter().collect())
}

fn require_target(
    values: &BTreeSet<evertrace_domain::revision::RevisionId>,
    value: evertrace_domain::revision::RevisionId,
) -> Result<(), StoreError> {
    if values.contains(&value) {
        Ok(())
    } else {
        Err(StoreError::InvalidInput)
    }
}

fn insert(
    rows: &mut BTreeSet<SemanticRelationRow>,
    kind: SemanticRelationKind,
    source: evertrace_domain::revision::RevisionId,
    target: evertrace_domain::revision::RevisionId,
) {
    rows.insert(SemanticRelationRow {
        kind,
        source_id: source.to_string(),
        target_id: target.to_string(),
    });
}
