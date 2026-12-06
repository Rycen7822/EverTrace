use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use evertrace_domain::{
    ids::{
        AtomId, ProcedureId, RepositoryId, SemanticDigestId, SourceObservationId, SourceReceiptId,
    },
    procedure::{ProcedureRevision, ProcedureScope},
    revision::RevisionId,
    semantic::{
        Atom, AtomLifecycleStatus, AtomProposalPayload, AtomScope, ProcedureProposalPayload,
        ProposalOperation, ProposalPayload, ProposalTargetId, ProposalTargetKind, SemanticDigest,
    },
};
use evertrace_store::{
    DurableJob, EventScope, JournalEventDraft, SemanticCurrentView, projections::CurrentFacts,
};

use super::super::asset_extraction::{
    reconcile::{
        EmitCtx, MAX_DOMAIN_REFS, MAX_PROPOSAL_SOURCE_REFS, atom_scope_repo, atom_search_text,
        episode_event_time_us, feature_set, lexical_similarity, merge_bounded_refs,
    },
    sanitize_single_line,
};
use super::{
    ActiveRepoProcedure, KIND, build_refined_atom_draft, build_refined_procedure_draft,
    collect_grounded_digests_and_snippets, deletion_admission_for_refs, group_indices,
    procedure_content_from_draft, procedure_search_text, proposal_already_open_for_atom,
    proposal_already_open_for_procedure,
};
use crate::{
    provider::{
        DeepDreamActiveAction, DeepDreamActiveAssetItem, DeepDreamActiveInspectInput,
        DeepDreamActiveInspectOutput, DeepDreamActiveOp,
    },
    semantic::SemanticServiceError,
};

const ACTIVE_ATOM_SIMILARITY: f64 = 0.30;
const ACTIVE_PROC_SIMILARITY: f64 = 0.25;
const STALE_DIGEST_SIMILARITY: f64 = 0.15;
const MAX_ACTIVE_CLUSTER_ITEMS: usize = 6;

#[derive(Clone)]
pub(super) enum ActiveCluster {
    Atoms(Vec<Atom>),
    Procedures(Vec<ProcedureRevision>),
}

pub(super) struct PreparedActiveCall {
    pub cluster: ActiveCluster,
    pub input: DeepDreamActiveInspectInput,
    pub obs_refs: Vec<String>,
}

pub(super) struct ActiveApplyCtx<'a> {
    pub snapshot: &'a CurrentFacts,
    pub view: &'a SemanticCurrentView,
    pub active_procs: &'a BTreeMap<ProcedureId, ActiveRepoProcedure>,
    pub digests: &'a BTreeMap<SemanticDigestId, (SemanticDigest, u64)>,
    pub job: &'a DurableJob,
    pub repo_id: RepositoryId,
    pub scope: &'a EventScope,
    pub occurred_at_us: i64,
}

fn atom_scope_label(scope: &AtomScope) -> String {
    match scope {
        AtomScope::Repository { .. } => "repository".to_owned(),
        AtomScope::Worktree {
            worktree_instance_id,
            ..
        } => format!("worktree:{worktree_instance_id}"),
        AtomScope::Global => "global".to_owned(),
        AtomScope::Task { task_id } => format!("task:{task_id}"),
    }
}

fn proc_scope_label(scope: ProcedureScope) -> String {
    match scope {
        ProcedureScope::Repository { .. } => "repository".to_owned(),
        ProcedureScope::Worktree { worktree_id, .. } => format!("worktree:{worktree_id}"),
        ProcedureScope::Global => "global".to_owned(),
    }
}

pub(super) fn prepare_active_calls(
    snapshot: &CurrentFacts,
    view: &SemanticCurrentView,
    active_procs: &BTreeMap<ProcedureId, ActiveRepoProcedure>,
    digests: &BTreeMap<SemanticDigestId, (SemanticDigest, u64)>,
    repo_id: RepositoryId,
    last_run_seq: u64,
    remaining_budget: usize,
) -> Vec<PreparedActiveCall> {
    if remaining_budget == 0 {
        return Vec::new();
    }
    let mut atom_seq: BTreeMap<RevisionId, u64> = BTreeMap::new();
    for row in snapshot.other_data_rows() {
        if row.object_kind.as_deref() == Some("atom_revision")
            && let Some(rev) = row
                .current_revision_id
                .as_deref()
                .and_then(|s| RevisionId::from_str(s).ok())
        {
            atom_seq.insert(rev, row.source_event_seq);
        }
    }

    let new_digests: Vec<(&SemanticDigest, BTreeSet<String>)> = digests
        .values()
        .filter(|(_, seq)| *seq > last_run_seq)
        .map(|(d, _)| {
            let mut txt = String::new();
            if let Some(k) = d.application.key_insight.as_deref() {
                txt.push_str(k);
                txt.push(' ');
            }
            if let Some(a) = d.application.approach.as_deref() {
                txt.push_str(a);
            }
            (d, feature_set(&txt))
        })
        .collect();

    let mut active_atoms: Vec<(Atom, u64, BTreeSet<String>)> = view
        .atoms
        .values()
        .filter(|atom| {
            atom.lifecycle_status == AtomLifecycleStatus::Active
                && atom_scope_repo(&atom.scope) == Some(repo_id)
                && !view
                    .proposals
                    .values()
                    .any(|p| proposal_already_open_for_atom(p, atom))
        })
        .map(|atom| {
            let seq = atom_seq.get(&atom.revision_id).copied().unwrap_or(0);
            let feats = feature_set(&atom_search_text(&atom.value));
            (atom.clone(), seq, feats)
        })
        .collect();
    active_atoms.sort_by_key(|(a, _, _)| a.atom_id);

    let mut active_proc_list: Vec<(ProcedureRevision, u64, BTreeSet<String>)> = active_procs
        .values()
        .filter(|active| {
            !view
                .proposals
                .values()
                .any(|p| proposal_already_open_for_procedure(p, &active.revision))
        })
        .map(|active| {
            let feats = feature_set(&procedure_search_text(&active.revision.draft));
            (active.revision.clone(), active.seq, feats)
        })
        .collect();
    active_proc_list.sort_by_key(|(p, _, _)| p.procedure_id);

    let mut clusters: Vec<(usize, ActiveCluster)> = Vec::new();

    // 1. Overlapping active Atom clusters (size >= 2 with at least one new atom or new digest).
    for idxs in group_indices(&active_atoms, |a, b| {
        a.0.kind == b.0.kind
            && (a.0.scope.contains(&b.0.scope) || b.0.scope.contains(&a.0.scope))
            && lexical_similarity(&a.2, &b.2) >= ACTIVE_ATOM_SIMILARITY
    }) {
        if idxs.len() < 2 {
            continue;
        }
        let has_new =
            idxs.iter().any(|&i| active_atoms[i].1 > last_run_seq) || !new_digests.is_empty();
        if !has_new {
            continue;
        }
        let mut items: Vec<Atom> = idxs
            .into_iter()
            .map(|i| active_atoms[i].0.clone())
            .collect();
        items.truncate(MAX_ACTIVE_CLUSTER_ITEMS);
        let len = items.len();
        clusters.push((len, ActiveCluster::Atoms(items)));
    }

    // 2. Overlapping active Procedure clusters (size >= 2).
    for idxs in group_indices(&active_proc_list, |a, b| {
        a.0.draft.kind == b.0.draft.kind
            && (a.0.draft.scope.contains(&b.0.draft.scope)
                || b.0.draft.scope.contains(&a.0.draft.scope))
            && lexical_similarity(&a.2, &b.2) >= ACTIVE_PROC_SIMILARITY
    }) {
        if idxs.len() < 2 {
            continue;
        }
        let has_new =
            idxs.iter().any(|&i| active_proc_list[i].1 > last_run_seq) || !new_digests.is_empty();
        if !has_new {
            continue;
        }
        let mut items: Vec<ProcedureRevision> = idxs
            .into_iter()
            .map(|i| active_proc_list[i].0.clone())
            .collect();
        items.truncate(MAX_ACTIVE_CLUSTER_ITEMS);
        let len = items.len();
        clusters.push((len, ActiveCluster::Procedures(items)));
    }

    // 3. Stale/drift active Procedures & Atoms overlapping new repository digests.
    if !new_digests.is_empty() {
        let already_in_proc: BTreeSet<ProcedureId> = clusters
            .iter()
            .filter_map(|(_, c)| match c {
                ActiveCluster::Procedures(list) => Some(list.iter().map(|p| p.procedure_id)),
                _ => None,
            })
            .flatten()
            .collect();
        let stale_procs: Vec<ProcedureRevision> = active_proc_list
            .iter()
            .filter(|(proc, _, feats)| {
                !already_in_proc.contains(&proc.procedure_id)
                    && new_digests.iter().any(|(_, dfeats)| {
                        lexical_similarity(feats, dfeats) >= STALE_DIGEST_SIMILARITY
                    })
            })
            .map(|(proc, _, _)| proc.clone())
            .take(MAX_ACTIVE_CLUSTER_ITEMS)
            .collect();
        if !stale_procs.is_empty() {
            clusters.push((1, ActiveCluster::Procedures(stale_procs)));
        }

        let already_in_atom: BTreeSet<AtomId> = clusters
            .iter()
            .filter_map(|(_, c)| match c {
                ActiveCluster::Atoms(list) => Some(list.iter().map(|a| a.atom_id)),
                _ => None,
            })
            .flatten()
            .collect();
        let stale_atoms: Vec<Atom> = active_atoms
            .iter()
            .filter(|(atom, _, feats)| {
                !already_in_atom.contains(&atom.atom_id)
                    && new_digests.iter().any(|(_, dfeats)| {
                        lexical_similarity(feats, dfeats) >= STALE_DIGEST_SIMILARITY
                    })
            })
            .map(|(atom, _, _)| atom.clone())
            .take(MAX_ACTIVE_CLUSTER_ITEMS)
            .collect();
        if !stale_atoms.is_empty() {
            clusters.push((1, ActiveCluster::Atoms(stale_atoms)));
        }
    }

    clusters.sort_by(|a, b| b.0.cmp(&a.0));
    clusters.truncate(remaining_budget);

    clusters
        .into_iter()
        .map(|(_, cluster)| build_active_call(snapshot, digests, cluster, repo_id))
        .collect()
}

fn build_active_call(
    snapshot: &CurrentFacts,
    digests: &BTreeMap<SemanticDigestId, (SemanticDigest, u64)>,
    cluster: ActiveCluster,
    repo_id: RepositoryId,
) -> PreparedActiveCall {
    let mut cluster_features = BTreeSet::new();
    let mut cited_refs = BTreeSet::new();
    let (target_kind, items) = match &cluster {
        ActiveCluster::Atoms(atoms) => {
            let items = atoms
                .iter()
                .map(|atom| {
                    cluster_features.extend(feature_set(&atom_search_text(&atom.value)));
                    cited_refs.extend(atom.evidence_refs.iter().cloned());
                    DeepDreamActiveAssetItem {
                        id: atom.atom_id.to_string(),
                        revision_id: atom.revision_id.to_string(),
                        target_kind: "atom",
                        scope: atom_scope_label(&atom.scope),
                        kind: format!("{:?}", atom.kind).to_ascii_lowercase(),
                        title: atom.value.subject.clone(),
                        predicate: Some(atom.value.predicate.clone()),
                        text: atom.value.text.clone(),
                        procedure: None,
                        evidence_refs: atom.evidence_refs.clone(),
                        created_at_us: atom.created_at_us,
                    }
                })
                .collect();
            ("atom", items)
        }
        ActiveCluster::Procedures(procs) => {
            let items = procs
                .iter()
                .map(|proc| {
                    cluster_features.extend(feature_set(&procedure_search_text(&proc.draft)));
                    cited_refs.extend(proc.draft.evidence_refs.iter().cloned());
                    DeepDreamActiveAssetItem {
                        id: proc.procedure_id.to_string(),
                        revision_id: proc.revision_id.to_string(),
                        target_kind: "procedure",
                        scope: proc_scope_label(proc.draft.scope),
                        kind: format!("{:?}", proc.draft.kind).to_ascii_lowercase(),
                        title: proc.draft.title.clone(),
                        predicate: None,
                        text: proc.draft.summary.clone(),
                        procedure: Some(procedure_content_from_draft(&proc.draft)),
                        evidence_refs: proc.draft.evidence_refs.clone(),
                        created_at_us: proc.created_at_us,
                    }
                })
                .collect();
            ("procedure", items)
        }
    };

    let (recent_digests, snippets, obs_refs) = collect_grounded_digests_and_snippets(
        snapshot,
        digests,
        &cited_refs,
        &cluster_features,
        repo_id,
    );
    let latest_evidence_time_us = recent_digests
        .iter()
        .filter_map(|summary| {
            let id = SemanticDigestId::from_str(&summary.digest_id).ok()?;
            let (digest, _) = digests.get(&id)?;
            Some(episode_event_time_us(
                snapshot,
                digest,
                digest.created_at_us,
            ))
        })
        .max()
        .unwrap_or(0);

    PreparedActiveCall {
        cluster,
        input: DeepDreamActiveInspectInput {
            target_kind,
            items,
            recent_digests,
            evidence_snippets: snippets,
            latest_evidence_time_us,
        },
        obs_refs,
    }
}

fn source_ref_event_time_in_repo(
    snapshot: &CurrentFacts,
    repo_id: RepositoryId,
    reference: &str,
) -> Option<i64> {
    if let Ok(obs_id) = SourceObservationId::from_str(reference) {
        let (obs, _) = snapshot.source_observation(obs_id)?;
        let (receipt, _) = snapshot.source_receipt(obs.source_receipt_ref)?;
        return (receipt.repository_instance_id == Some(repo_id)).then_some(receipt.event_time_us);
    }
    if let Ok(receipt_id) = SourceReceiptId::from_str(reference) {
        let (receipt, _) = snapshot.source_receipt(receipt_id)?;
        return (receipt.repository_instance_id == Some(repo_id)).then_some(receipt.event_time_us);
    }
    None
}

fn select_op_evidence(
    ctx: &ActiveApplyCtx<'_>,
    op: &DeepDreamActiveOp,
    fallback_refs: &[String],
) -> Option<(Vec<String>, Vec<String>, i64)> {
    let mut digest_ids = Vec::new();
    let mut valid_direct_refs = BTreeSet::new();
    let mut fallback_direct = Vec::new();
    let mut max_time_us = 0_i64;
    for raw in &op.supporting_digests {
        if let Ok(id) = SemanticDigestId::from_str(raw)
            && let Some((digest, _)) = ctx.digests.get(&id)
        {
            digest_ids.push(raw.clone());
            let t = episode_event_time_us(ctx.snapshot, digest, digest.created_at_us);
            max_time_us = max_time_us.max(t);
            for direct in &digest.selected_direct_refs {
                valid_direct_refs.insert(direct.as_str());
            }
            for direct in digest.selected_direct_refs.iter().take(4) {
                fallback_direct.push(direct.clone());
            }
        }
    }
    // Fail closed if the LLM cited supporting_digests and none resolved in this repo.
    if !op.supporting_digests.is_empty() && digest_ids.is_empty() {
        return None;
    }
    digest_ids.sort();
    digest_ids.dedup();
    let mut source_refs: Vec<String> = Vec::new();
    for r in &op.supporting_refs {
        let repo_ref_time = source_ref_event_time_in_repo(ctx.snapshot, ctx.repo_id, r);
        if valid_direct_refs.contains(r.as_str())
            || fallback_refs.contains(r)
            || repo_ref_time.is_some()
        {
            source_refs.push(r.clone());
            if let Some(t) = repo_ref_time {
                max_time_us = max_time_us.max(t);
            }
        }
    }
    source_refs.sort();
    source_refs.dedup();
    source_refs.truncate(MAX_PROPOSAL_SOURCE_REFS);
    if source_refs.is_empty() {
        fallback_direct.sort();
        fallback_direct.dedup();
        fallback_direct.truncate(MAX_PROPOSAL_SOURCE_REFS);
        for r in &fallback_direct {
            if let Some(t) = source_ref_event_time_in_repo(ctx.snapshot, ctx.repo_id, r) {
                max_time_us = max_time_us.max(t);
            }
        }
        source_refs = fallback_direct;
    }
    if source_refs.is_empty() {
        source_refs = fallback_refs
            .iter()
            .take(MAX_PROPOSAL_SOURCE_REFS)
            .cloned()
            .collect();
        source_refs.sort();
        source_refs.dedup();
    }
    let evidence_refs = if digest_ids.is_empty() {
        source_refs.clone()
    } else {
        merge_bounded_refs(&digest_ids, &source_refs, MAX_DOMAIN_REFS)
    };
    Some((evidence_refs, source_refs, max_time_us))
}

fn atom_to_draft(atom: &Atom) -> evertrace_domain::semantic::AtomDraft {
    evertrace_domain::semantic::AtomDraft {
        kind: atom.kind,
        epistemic_status: atom.epistemic_status,
        value: atom.value.clone(),
        scope: atom.scope.clone(),
        applicability_expr: atom.applicability_expr.clone(),
        future_cue_lifecycle_exprs: atom.future_cue_lifecycle_exprs.clone(),
        validity_interval: atom.validity_interval.clone(),
        provenance: atom.provenance.clone(),
        source_observation_refs: atom.source_observation_refs.clone(),
        evidence_refs: atom.evidence_refs.clone(),
        supersedes_revision_refs: atom.supersedes_revision_refs.clone(),
        supports_revision_refs: atom.supports_revision_refs.clone(),
        contradicts_revision_refs: atom.contradicts_revision_refs.clone(),
    }
}

pub(super) fn apply_active_ops(
    ctx: &ActiveApplyCtx<'_>,
    cluster: &ActiveCluster,
    output: DeepDreamActiveInspectOutput,
    targeted_atoms: &mut BTreeSet<AtomId>,
    targeted_procs: &mut BTreeSet<ProcedureId>,
) -> Result<(Vec<JournalEventDraft>, usize), SemanticServiceError> {
    let mut events = Vec::new();
    let mut applied = 0_usize;

    match cluster {
        ActiveCluster::Atoms(cluster_atoms) => {
            let by_id: BTreeMap<AtomId, &Atom> =
                cluster_atoms.iter().map(|a| (a.atom_id, a)).collect();
            for op in output.ops {
                if op.action == DeepDreamActiveAction::NoOp {
                    continue;
                }
                let Ok(atom_id) = AtomId::from_str(&op.target_id) else {
                    continue;
                };
                if targeted_atoms.contains(&atom_id) {
                    continue;
                }
                let Some(snap_atom) = by_id.get(&atom_id).copied() else {
                    continue;
                };
                let Some(live) = ctx.view.atoms.get(&atom_id) else {
                    continue;
                };
                if live.revision_id != snap_atom.revision_id
                    || live.lifecycle_status != AtomLifecycleStatus::Active
                    || ctx
                        .view
                        .proposals
                        .values()
                        .any(|p| proposal_already_open_for_atom(p, live))
                {
                    continue;
                }

                let Some((evidence_refs, source_refs, cited_time_us)) =
                    select_op_evidence(ctx, &op, &live.evidence_refs)
                else {
                    continue;
                };
                if evidence_refs.is_empty() || source_refs.is_empty() {
                    continue;
                }

                match op.action {
                    DeepDreamActiveAction::NoOp => {}
                    DeepDreamActiveAction::Replace => {
                        if cited_time_us == 0 || cited_time_us < live.created_at_us {
                            continue;
                        }
                        let Some(refined) = op.refined_atom.as_deref() else {
                            continue;
                        };
                        let base_draft = atom_to_draft(live);
                        let merged_ev =
                            merge_bounded_refs(&live.evidence_refs, &source_refs, MAX_DOMAIN_REFS);
                        let Some(next_draft) =
                            build_refined_atom_draft(&base_draft, refined, merged_ev)
                        else {
                            continue;
                        };
                        if next_draft.value == live.value && next_draft.kind == live.kind {
                            continue;
                        }
                        let payload = AtomProposalPayload::Replace { draft: next_draft };
                        if payload.validate().is_err() {
                            continue;
                        }
                        let admission = deletion_admission_for_refs(ctx.snapshot, &evidence_refs)?;
                        let emit = EmitCtx {
                            view: ctx.view,
                            deletion_admission: &admission,
                            scope: ctx.scope,
                            config_hash: ctx.job.config_hash,
                            occurred_at_us: ctx.occurred_at_us,
                            algorithm_revision: KIND,
                            evidence_digests: Vec::new(),
                        };
                        if emit.submit_proposal(
                            &mut events,
                            &evidence_refs,
                            &source_refs,
                            ProposalTargetKind::Atom,
                            Some(ProposalTargetId::Atom(live.atom_id)),
                            Some(live.revision_id),
                            ProposalOperation::Replace,
                            ProposalPayload::Atom(Box::new(payload)),
                        ) {
                            targeted_atoms.insert(atom_id);
                            applied = applied.saturating_add(1);
                        }
                    }
                    DeepDreamActiveAction::Merge => {
                        let Some(refined) = op.refined_atom.as_deref() else {
                            continue;
                        };
                        let mut inputs: Vec<&Atom> = vec![live];
                        let mut seen = BTreeSet::from([live.atom_id]);
                        for raw in &op.merge_target_ids {
                            let Ok(other_id) = AtomId::from_str(raw) else {
                                continue;
                            };
                            if !seen.insert(other_id) || targeted_atoms.contains(&other_id) {
                                continue;
                            }
                            let Some(snap_other) = by_id.get(&other_id).copied() else {
                                continue;
                            };
                            let Some(live_other) = ctx.view.atoms.get(&other_id) else {
                                continue;
                            };
                            if live_other.revision_id != snap_other.revision_id
                                || live_other.lifecycle_status != AtomLifecycleStatus::Active
                                || live_other.kind != live.kind
                                || !live_other.scope.contains(&live.scope)
                                || ctx
                                    .view
                                    .proposals
                                    .values()
                                    .any(|p| proposal_already_open_for_atom(p, live_other))
                            {
                                continue;
                            }
                            inputs.push(live_other);
                        }
                        if inputs.len() < 2 {
                            continue;
                        }
                        let mut merged_revision_refs: Vec<RevisionId> =
                            inputs.iter().map(|a| a.revision_id).collect();
                        merged_revision_refs.sort();
                        merged_revision_refs.dedup();
                        let mut merged_ev = source_refs.clone();
                        for atom in &inputs {
                            merged_ev = merge_bounded_refs(
                                &merged_ev,
                                &atom.evidence_refs,
                                MAX_DOMAIN_REFS,
                            );
                        }
                        let mut base_draft = atom_to_draft(live);
                        base_draft.supersedes_revision_refs = merged_revision_refs.clone();
                        let Some(mut next_draft) =
                            build_refined_atom_draft(&base_draft, refined, merged_ev.clone())
                        else {
                            continue;
                        };
                        if next_draft.kind != live.kind {
                            continue;
                        }
                        next_draft.supersedes_revision_refs = merged_revision_refs.clone();
                        let payload = AtomProposalPayload::Merge {
                            draft: next_draft,
                            merged_revision_refs,
                        };
                        if payload.validate().is_err() {
                            continue;
                        }
                        let combined_evidence =
                            merge_bounded_refs(&merged_ev, &evidence_refs, MAX_DOMAIN_REFS);
                        let admission =
                            deletion_admission_for_refs(ctx.snapshot, &combined_evidence)?;
                        let emit = EmitCtx {
                            view: ctx.view,
                            deletion_admission: &admission,
                            scope: ctx.scope,
                            config_hash: ctx.job.config_hash,
                            occurred_at_us: ctx.occurred_at_us,
                            algorithm_revision: KIND,
                            evidence_digests: Vec::new(),
                        };
                        if emit.submit_proposal(
                            &mut events,
                            &combined_evidence,
                            &source_refs,
                            ProposalTargetKind::Atom,
                            Some(ProposalTargetId::Atom(live.atom_id)),
                            Some(live.revision_id),
                            ProposalOperation::Merge,
                            ProposalPayload::Atom(Box::new(payload)),
                        ) {
                            for atom in inputs {
                                targeted_atoms.insert(atom.atom_id);
                            }
                            applied = applied.saturating_add(1);
                        }
                    }
                    DeepDreamActiveAction::Deprecate => {
                        if cited_time_us == 0 || cited_time_us < live.created_at_us {
                            continue;
                        }
                        let reason = op
                            .reason
                            .as_deref()
                            .map(|r| sanitize_single_line(r, 1024))
                            .unwrap_or_default();
                        if reason.is_empty() {
                            continue;
                        }
                        let payload = AtomProposalPayload::Deprecate { reason };
                        if payload.validate().is_err() {
                            continue;
                        }
                        let admission = deletion_admission_for_refs(ctx.snapshot, &evidence_refs)?;
                        let emit = EmitCtx {
                            view: ctx.view,
                            deletion_admission: &admission,
                            scope: ctx.scope,
                            config_hash: ctx.job.config_hash,
                            occurred_at_us: ctx.occurred_at_us,
                            algorithm_revision: KIND,
                            evidence_digests: Vec::new(),
                        };
                        if emit.submit_proposal(
                            &mut events,
                            &evidence_refs,
                            &source_refs,
                            ProposalTargetKind::Atom,
                            Some(ProposalTargetId::Atom(live.atom_id)),
                            Some(live.revision_id),
                            ProposalOperation::Deprecate,
                            ProposalPayload::Atom(Box::new(payload)),
                        ) {
                            targeted_atoms.insert(atom_id);
                            applied = applied.saturating_add(1);
                        }
                    }
                }
            }
        }
        ActiveCluster::Procedures(cluster_procs) => {
            let by_id: BTreeMap<ProcedureId, &ProcedureRevision> =
                cluster_procs.iter().map(|p| (p.procedure_id, p)).collect();
            for op in output.ops {
                if op.action == DeepDreamActiveAction::NoOp {
                    continue;
                }
                let Ok(proc_id) = ProcedureId::from_str(&op.target_id) else {
                    continue;
                };
                if targeted_procs.contains(&proc_id) {
                    continue;
                }
                let Some(snap_proc) = by_id.get(&proc_id).copied() else {
                    continue;
                };
                let Some(live_entry) = ctx.active_procs.get(&proc_id) else {
                    continue;
                };
                let live = &live_entry.revision;
                if live.revision_id != snap_proc.revision_id
                    || ctx
                        .view
                        .proposals
                        .values()
                        .any(|p| proposal_already_open_for_procedure(p, live))
                {
                    continue;
                }

                let Some((evidence_refs, source_refs, cited_time_us)) =
                    select_op_evidence(ctx, &op, &live.draft.evidence_refs)
                else {
                    continue;
                };
                if evidence_refs.is_empty() || source_refs.is_empty() {
                    continue;
                }

                match op.action {
                    DeepDreamActiveAction::NoOp => {}
                    DeepDreamActiveAction::Replace => {
                        if cited_time_us == 0 || cited_time_us < live.created_at_us {
                            continue;
                        }
                        let Some(refined) = op.refined_procedure.as_deref() else {
                            continue;
                        };
                        let merged_ev = merge_bounded_refs(
                            &live.draft.evidence_refs,
                            &source_refs,
                            MAX_DOMAIN_REFS,
                        );
                        let Some(next_draft) =
                            build_refined_procedure_draft(&live.draft, refined, merged_ev.clone())
                        else {
                            continue;
                        };
                        if next_draft == live.draft {
                            continue;
                        }
                        let payload = ProcedureProposalPayload::Replace { draft: next_draft };
                        if payload.validate().is_err() {
                            continue;
                        }
                        let combined_evidence =
                            merge_bounded_refs(&merged_ev, &evidence_refs, MAX_DOMAIN_REFS);
                        let admission =
                            deletion_admission_for_refs(ctx.snapshot, &combined_evidence)?;
                        let emit = EmitCtx {
                            view: ctx.view,
                            deletion_admission: &admission,
                            scope: ctx.scope,
                            config_hash: ctx.job.config_hash,
                            occurred_at_us: ctx.occurred_at_us,
                            algorithm_revision: KIND,
                            evidence_digests: Vec::new(),
                        };
                        if emit.submit_proposal(
                            &mut events,
                            &combined_evidence,
                            &source_refs,
                            ProposalTargetKind::Procedure,
                            Some(ProposalTargetId::Procedure(live.procedure_id)),
                            Some(live.revision_id),
                            ProposalOperation::Replace,
                            ProposalPayload::Procedure(Box::new(payload)),
                        ) {
                            targeted_procs.insert(proc_id);
                            applied = applied.saturating_add(1);
                        }
                    }
                    DeepDreamActiveAction::Merge => {
                        let Some(refined) = op.refined_procedure.as_deref() else {
                            continue;
                        };
                        let mut inputs: Vec<&ProcedureRevision> = vec![live];
                        let mut seen = BTreeSet::from([live.procedure_id]);
                        for raw in &op.merge_target_ids {
                            let Ok(other_id) = ProcedureId::from_str(raw) else {
                                continue;
                            };
                            if !seen.insert(other_id) || targeted_procs.contains(&other_id) {
                                continue;
                            }
                            let Some(snap_other) = by_id.get(&other_id).copied() else {
                                continue;
                            };
                            let Some(live_other_entry) = ctx.active_procs.get(&other_id) else {
                                continue;
                            };
                            let live_other = &live_other_entry.revision;
                            if live_other.revision_id != snap_other.revision_id
                                || live_other.draft.kind != live.draft.kind
                                || !live_other.draft.scope.contains(&live.draft.scope)
                                || ctx
                                    .view
                                    .proposals
                                    .values()
                                    .any(|p| proposal_already_open_for_procedure(p, live_other))
                            {
                                continue;
                            }
                            inputs.push(live_other);
                        }
                        if inputs.len() < 2 {
                            continue;
                        }
                        let mut merged_revision_refs: Vec<RevisionId> =
                            inputs.iter().map(|p| p.revision_id).collect();
                        merged_revision_refs.sort();
                        merged_revision_refs.dedup();
                        let mut merged_ev = source_refs.clone();
                        for proc in &inputs {
                            merged_ev = merge_bounded_refs(
                                &merged_ev,
                                &proc.draft.evidence_refs,
                                MAX_DOMAIN_REFS,
                            );
                        }
                        let Some(next_draft) =
                            build_refined_procedure_draft(&live.draft, refined, merged_ev.clone())
                        else {
                            continue;
                        };
                        if next_draft.kind != live.draft.kind {
                            continue;
                        }
                        let payload = ProcedureProposalPayload::Merge {
                            draft: next_draft,
                            merged_revision_refs,
                        };
                        if payload.validate().is_err() {
                            continue;
                        }
                        let combined_evidence =
                            merge_bounded_refs(&merged_ev, &evidence_refs, MAX_DOMAIN_REFS);
                        let admission =
                            deletion_admission_for_refs(ctx.snapshot, &combined_evidence)?;
                        let emit = EmitCtx {
                            view: ctx.view,
                            deletion_admission: &admission,
                            scope: ctx.scope,
                            config_hash: ctx.job.config_hash,
                            occurred_at_us: ctx.occurred_at_us,
                            algorithm_revision: KIND,
                            evidence_digests: Vec::new(),
                        };
                        if emit.submit_proposal(
                            &mut events,
                            &combined_evidence,
                            &source_refs,
                            ProposalTargetKind::Procedure,
                            Some(ProposalTargetId::Procedure(live.procedure_id)),
                            Some(live.revision_id),
                            ProposalOperation::Merge,
                            ProposalPayload::Procedure(Box::new(payload)),
                        ) {
                            for proc in inputs {
                                targeted_procs.insert(proc.procedure_id);
                            }
                            applied = applied.saturating_add(1);
                        }
                    }
                    DeepDreamActiveAction::Deprecate => {
                        if cited_time_us == 0 || cited_time_us < live.created_at_us {
                            continue;
                        }
                        let reason = op
                            .reason
                            .as_deref()
                            .map(|r| sanitize_single_line(r, 1024))
                            .unwrap_or_default();
                        if reason.is_empty() {
                            continue;
                        }
                        let payload = ProcedureProposalPayload::Deprecate { reason };
                        if payload.validate().is_err() {
                            continue;
                        }
                        let admission = deletion_admission_for_refs(ctx.snapshot, &evidence_refs)?;
                        let emit = EmitCtx {
                            view: ctx.view,
                            deletion_admission: &admission,
                            scope: ctx.scope,
                            config_hash: ctx.job.config_hash,
                            occurred_at_us: ctx.occurred_at_us,
                            algorithm_revision: KIND,
                            evidence_digests: Vec::new(),
                        };
                        if emit.submit_proposal(
                            &mut events,
                            &evidence_refs,
                            &source_refs,
                            ProposalTargetKind::Procedure,
                            Some(ProposalTargetId::Procedure(live.procedure_id)),
                            Some(live.revision_id),
                            ProposalOperation::Deprecate,
                            ProposalPayload::Procedure(Box::new(payload)),
                        ) {
                            targeted_procs.insert(proc_id);
                            applied = applied.saturating_add(1);
                        }
                    }
                }
            }
        }
    }

    Ok((events, applied))
}
