use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use evertrace_domain::{
    ids::{RepositoryId, WorktreeId},
    procedure::{ProcedureRevision, ProcedureScope},
    revision::RevisionId,
    semantic::{
        AtomProposalPayload, AtomScope, ProposalCreatedBy, ProposalPayload, ProposalTargetKind,
        RevisionProposal,
    },
};
use evertrace_store::{SemanticCurrentView, projections::CurrentFacts};

use super::super::asset_extraction::reconcile::{
    atom_search_text, feature_set, lexical_similarity,
};
use super::{KIND, group_indices, procedure_search_text};

const CLUSTER_LEXICAL_THRESHOLD: f64 = 0.28;
const SHARED_REF_LEXICAL_THRESHOLD: f64 = 0.12;
const MAX_CLUSTER_MEMBERS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ScopedTarget {
    pub repo_id: RepositoryId,
    pub worktree_id: Option<WorktreeId>,
}

impl ScopedTarget {
    pub(super) fn compatible_with(self, other: Self) -> bool {
        self.repo_id == other.repo_id
            && (self.worktree_id == other.worktree_id
                || self.worktree_id.is_none()
                || other.worktree_id.is_none())
    }

    pub(super) fn contains(self, other: Self) -> bool {
        self.repo_id == other.repo_id
            && (self.worktree_id.is_none() || self.worktree_id == other.worktree_id)
    }

    pub(super) fn label(self) -> String {
        match self.worktree_id {
            Some(wt) => format!("worktree:{wt}"),
            None => "repository".to_owned(),
        }
    }
}

#[derive(Clone)]
pub(super) struct PendingMember {
    pub proposal: RevisionProposal,
    pub scope: ScopedTarget,
    pub kind_label: String,
    pub seq: u64,
    pub features: BTreeSet<String>,
    pub refs: BTreeSet<String>,
    pub audited_unchanged: bool,
}

#[derive(Clone)]
pub(super) struct PendingCluster {
    pub target_kind: ProposalTargetKind,
    pub members: Vec<PendingMember>,
}

pub(super) fn proposal_scoped_target(
    proposal: &RevisionProposal,
    view: &SemanticCurrentView,
    procedures: &BTreeMap<RevisionId, ProcedureRevision>,
) -> Option<ScopedTarget> {
    match &proposal.payload {
        ProposalPayload::Atom(payload) => {
            let scope = match payload.as_ref() {
                AtomProposalPayload::Create { draft }
                | AtomProposalPayload::Replace { draft }
                | AtomProposalPayload::Merge { draft, .. }
                | AtomProposalPayload::Reclassify { draft } => &draft.scope,
                AtomProposalPayload::Deprecate { .. } => {
                    let base = proposal.base_revision_id?;
                    &view.atom_revisions.get(&base)?.scope
                }
                AtomProposalPayload::Split { .. } => return None,
            };
            match *scope {
                AtomScope::Repository {
                    repository_instance_id,
                } => Some(ScopedTarget {
                    repo_id: repository_instance_id,
                    worktree_id: None,
                }),
                AtomScope::Worktree {
                    repository_instance_id,
                    worktree_instance_id,
                } => Some(ScopedTarget {
                    repo_id: repository_instance_id,
                    worktree_id: Some(worktree_instance_id),
                }),
                AtomScope::Global | AtomScope::Task { .. } => None,
            }
        }
        ProposalPayload::Procedure(payload) => {
            let scope = if let Some(draft) = payload.draft() {
                draft.scope
            } else {
                let base = proposal.base_revision_id?;
                procedures.get(&base)?.draft.scope
            };
            match scope {
                ProcedureScope::Repository { repository_id } => Some(ScopedTarget {
                    repo_id: repository_id,
                    worktree_id: None,
                }),
                ProcedureScope::Worktree {
                    repository_id,
                    worktree_id,
                } => Some(ScopedTarget {
                    repo_id: repository_id,
                    worktree_id: Some(worktree_id),
                }),
                ProcedureScope::Global => None,
            }
        }
        ProposalPayload::CoreMembership(_) | ProposalPayload::ReservedTarget { .. } => None,
    }
}

fn proposal_features_and_kind(
    proposal: &RevisionProposal,
    view: &SemanticCurrentView,
    procedures: &BTreeMap<RevisionId, ProcedureRevision>,
) -> (String, BTreeSet<String>) {
    match &proposal.payload {
        ProposalPayload::Atom(payload) => match payload.as_ref() {
            AtomProposalPayload::Create { draft }
            | AtomProposalPayload::Replace { draft }
            | AtomProposalPayload::Merge { draft, .. }
            | AtomProposalPayload::Reclassify { draft } => (
                format!("{:?}", draft.kind).to_ascii_lowercase(),
                feature_set(&atom_search_text(&draft.value)),
            ),
            AtomProposalPayload::Deprecate { reason } => {
                let text = proposal
                    .base_revision_id
                    .and_then(|rev| view.atom_revisions.get(&rev))
                    .map(|atom| format!("{} {}", atom_search_text(&atom.value), reason))
                    .unwrap_or_else(|| reason.clone());
                ("deprecate".to_owned(), feature_set(&text))
            }
            AtomProposalPayload::Split { .. } => ("split".to_owned(), BTreeSet::new()),
        },
        ProposalPayload::Procedure(payload) => {
            if let Some(draft) = payload.draft() {
                (
                    format!("{:?}", draft.kind).to_ascii_lowercase(),
                    feature_set(&procedure_search_text(draft)),
                )
            } else {
                let reason = match payload.as_ref() {
                    evertrace_domain::semantic::ProcedureProposalPayload::Deprecate { reason } => {
                        reason.as_str()
                    }
                    _ => "",
                };
                let text = proposal
                    .base_revision_id
                    .and_then(|rev| procedures.get(&rev))
                    .map(|proc| format!("{} {}", procedure_search_text(&proc.draft), reason))
                    .unwrap_or_else(|| reason.to_owned());
                ("deprecate".to_owned(), feature_set(&text))
            }
        }
        _ => (String::new(), BTreeSet::new()),
    }
}

pub(super) fn was_already_audited_unchanged(
    proposal: &RevisionProposal,
    view: &SemanticCurrentView,
    seq: u64,
    last_run_seq: u64,
) -> bool {
    if last_run_seq > 0 && seq <= last_run_seq {
        return true;
    }
    if proposal.review_reason.as_deref() == Some(KIND) {
        return true;
    }
    let mut cursor = proposal.parent_proposal_revision_id;
    let mut depth = 0_usize;
    while let Some(parent_id) = cursor {
        depth += 1;
        if depth > 64 {
            break;
        }
        let Some(parent) = view.proposal_revisions.get(&parent_id) else {
            break;
        };
        if parent.review_reason.as_deref() == Some(KIND) {
            let no_new_refs = proposal.evidence_refs == parent.evidence_refs
                && proposal.source_cohort_refs == parent.source_cohort_refs;
            return no_new_refs;
        }
        cursor = parent.parent_proposal_revision_id;
    }
    false
}

pub(super) fn build_pending_clusters(
    snapshot: &CurrentFacts,
    view: &SemanticCurrentView,
    procedures: &BTreeMap<RevisionId, ProcedureRevision>,
    repo_id: RepositoryId,
    last_run_seq: u64,
    max_clusters: usize,
) -> Vec<PendingCluster> {
    if max_clusters == 0 {
        return Vec::new();
    }
    let mut seq_by_rev: BTreeMap<RevisionId, u64> = BTreeMap::new();
    for row in snapshot.other_data_rows() {
        if row.object_kind.as_deref() == Some("revision_proposal_revision")
            && let Some(rev) = row
                .current_revision_id
                .as_deref()
                .and_then(|s| RevisionId::from_str(s).ok())
        {
            seq_by_rev.insert(rev, row.source_event_seq);
        }
    }

    let mut members: Vec<PendingMember> = Vec::new();
    for proposal in view.proposals.values() {
        if !proposal.status.is_open() || proposal.created_by != ProposalCreatedBy::Agent {
            continue;
        }
        if !matches!(
            proposal.target_kind,
            ProposalTargetKind::Atom | ProposalTargetKind::Procedure
        ) {
            continue;
        }
        let Some(scope) = proposal_scoped_target(proposal, view, procedures) else {
            continue;
        };
        if scope.repo_id != repo_id {
            continue;
        }
        let seq = seq_by_rev
            .get(&proposal.proposal_revision_id)
            .copied()
            .unwrap_or(0);
        let (kind_label, features) = proposal_features_and_kind(proposal, view, procedures);
        let refs: BTreeSet<String> = proposal
            .evidence_refs
            .iter()
            .chain(&proposal.source_cohort_refs)
            .cloned()
            .collect();
        let audited_unchanged = was_already_audited_unchanged(proposal, view, seq, last_run_seq);
        members.push(PendingMember {
            proposal: proposal.clone(),
            scope,
            kind_label,
            seq,
            features,
            refs,
            audited_unchanged,
        });
    }
    if members.is_empty() {
        return Vec::new();
    }
    members.sort_by_key(|m| m.proposal.proposal_id);

    let index_groups = group_indices(&members, |a, b| {
        if a.proposal.target_kind != b.proposal.target_kind || !a.scope.compatible_with(b.scope) {
            return false;
        }
        let sim = lexical_similarity(&a.features, &b.features);
        let shared_ref = !a.refs.is_disjoint(&b.refs);
        let same_kind = a.kind_label == b.kind_label;
        sim >= CLUSTER_LEXICAL_THRESHOLD
            || (shared_ref && (sim >= SHARED_REF_LEXICAL_THRESHOLD || same_kind))
    });

    let mut clusters: Vec<PendingCluster> = Vec::new();
    for idxs in index_groups {
        let mut group: Vec<PendingMember> = idxs.into_iter().map(|i| members[i].clone()).collect();
        // Anti-thrashing: skip clusters where EVERY member was already audited unchanged
        // (no new evidence/cohort refs and no new neighbor joined since last run).
        if group.iter().all(|m| m.audited_unchanged) {
            continue;
        }
        group.sort_by(|a, b| {
            b.seq
                .cmp(&a.seq)
                .then_with(|| a.proposal.proposal_id.cmp(&b.proposal.proposal_id))
        });
        let target_kind = group[0].proposal.target_kind;
        for chunk in group.chunks(MAX_CLUSTER_MEMBERS) {
            if chunk.iter().all(|m| m.audited_unchanged) {
                continue;
            }
            clusters.push(PendingCluster {
                target_kind,
                members: chunk.to_vec(),
            });
        }
    }

    clusters.sort_by(|a, b| {
        b.members
            .len()
            .cmp(&a.members.len())
            .then_with(|| {
                let max_a = a.members.iter().map(|m| m.seq).max().unwrap_or(0);
                let max_b = b.members.iter().map(|m| m.seq).max().unwrap_or(0);
                max_b.cmp(&max_a)
            })
            .then_with(|| {
                a.members[0]
                    .proposal
                    .proposal_id
                    .cmp(&b.members[0].proposal.proposal_id)
            })
    });
    clusters.truncate(max_clusters);
    clusters
}
