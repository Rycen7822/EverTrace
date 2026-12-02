use std::collections::BTreeSet;

use evertrace_domain::procedure::ProcedureUsageRevision;
use evertrace_domain::semantic::{
    Atom, CoreMembership, GlobalSuccessorSupportContract, RevisionProposal,
};

use crate::StoreError;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SemanticRelationKind {
    AtomSupersedes,
    AtomSupports,
    AtomContradicts,
    AtomFromSourceObservation,
    CoreMembershipToAtomRevision,
    SupportContractSupportsRevision,
    ProcedureUsageToRevision,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SemanticRelationRow {
    pub kind: SemanticRelationKind,
    pub source_id: String,
    pub target_id: String,
}

pub fn build_procedure_usage_relation_rows(
    usages: &[ProcedureUsageRevision],
) -> Result<Vec<SemanticRelationRow>, StoreError> {
    let usage_ids = usages
        .iter()
        .map(|value| value.procedure_usage_id)
        .collect::<BTreeSet<_>>();
    if usage_ids.len() != usages.len() {
        return Err(StoreError::InvalidInput);
    }
    let mut rows = BTreeSet::new();
    for usage in usages {
        if !usage.validate() {
            return Err(StoreError::InvalidInput);
        }
        rows.insert(SemanticRelationRow {
            kind: SemanticRelationKind::ProcedureUsageToRevision,
            source_id: usage.usage_revision_id.to_string(),
            target_id: usage.procedure_revision_id.to_string(),
        });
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
    }
    Ok(rows.into_iter().collect())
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
