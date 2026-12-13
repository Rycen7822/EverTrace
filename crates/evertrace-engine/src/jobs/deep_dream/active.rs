use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use evertrace_domain::{
    ids::{
        AtomId, ProcedureId, RepositoryId, SemanticDigestId, SourceObservationId, SourceReceiptId,
    },
    procedure::{ProcedureRevision, ProcedureScope},
    revision::RevisionId,
    semantic::{
        Atom, AtomDraft, AtomLifecycleStatus, AtomProposalPayload, AtomScope,
        ProcedureProposalPayload, ProposalPayload, ProposalTargetId, ProposalTargetKind,
        SemanticDigest,
    },
};
use evertrace_store::{
    DurableJob, EventScope, JournalEventDraft, NegativePairEntry, SemanticCurrentView,
    VitalityStore, projections::CurrentFacts,
};

use super::super::asset_extraction::{
    reconcile::{
        EmitCtx, MAX_DOMAIN_REFS, MAX_PROPOSAL_SOURCE_REFS, atom_scope_repo, atom_search_text,
        episode_event_time_us, feature_set, lexical_similarity, merge_bounded_refs,
    },
    repository_display_name, sanitize_single_line,
};
use super::{
    ActiveRepoProcedure, KIND, build_refined_atom_draft, build_refined_procedure_draft,
    collect_grounded_digests_and_snippets, deletion_admission_for_refs, digest_feature_set,
    group_indices, procedure_content_from_draft, procedure_search_text,
    proposal_already_open_for_atom, proposal_already_open_for_procedure, push_negative_pairs,
};
use crate::{
    provider::{
        DeepDreamActiveAction, DeepDreamActiveAssetItem, DeepDreamActiveInspectInput,
        DeepDreamActiveInspectOutput, DeepDreamActiveOp, ProcedureUsageFeedback,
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

impl ActiveApplyCtx<'_> {
    fn emit_proposal(
        &self,
        events: &mut Vec<JournalEventDraft>,
        evidence_refs: &[String],
        source_refs: &[String],
        target: (ProposalTargetId, RevisionId),
        payload: ProposalPayload,
    ) -> Result<bool, SemanticServiceError> {
        let (target_kind, operation) = match &payload {
            ProposalPayload::Atom(pl) => (ProposalTargetKind::Atom, pl.operation()),
            ProposalPayload::Procedure(pl) => (ProposalTargetKind::Procedure, pl.operation()),
            _ => return Ok(false),
        };
        let admission = deletion_admission_for_refs(self.snapshot, evidence_refs)?;
        let emit = EmitCtx {
            view: self.view,
            deletion_admission: &admission,
            scope: self.scope,
            config_hash: self.job.config_hash,
            occurred_at_us: self.occurred_at_us,
            algorithm_revision: KIND,
            evidence_digests: Vec::new(),
        };
        Ok(emit.submit_proposal(
            events,
            evidence_refs,
            source_refs,
            target_kind,
            Some(target.0),
            Some(target.1),
            operation,
            payload,
        ))
    }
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

fn collect_overlapping_clusters<T: Clone>(
    items: &[(T, u64, BTreeSet<String>)],
    last_run_seq: u64,
    has_new_digests: bool,
    are_related: impl Fn(&(T, u64, BTreeSet<String>), &(T, u64, BTreeSet<String>)) -> bool,
    wrap: impl Fn(Vec<T>) -> ActiveCluster,
) -> Vec<(usize, ActiveCluster)> {
    group_indices(items, are_related)
        .into_iter()
        .filter(|idxs| {
            idxs.len() >= 2 && (has_new_digests || idxs.iter().any(|&i| items[i].1 > last_run_seq))
        })
        .map(|idxs| {
            let group: Vec<T> = idxs
                .into_iter()
                .take(MAX_ACTIVE_CLUSTER_ITEMS)
                .map(|i| items[i].0.clone())
                .collect();
            (group.len(), wrap(group))
        })
        .collect()
}

fn collect_stale_items<T: Clone, Id: Ord>(
    items: &[(T, u64, BTreeSet<String>)],
    already_clustered: &BTreeSet<Id>,
    new_digests: &[(&SemanticDigest, BTreeSet<String>)],
    id_of: impl Fn(&T) -> Id,
) -> Vec<T> {
    items
        .iter()
        .filter(|(item, _, feats)| {
            !already_clustered.contains(&id_of(item))
                && new_digests
                    .iter()
                    .any(|(_, dfeats)| lexical_similarity(feats, dfeats) >= STALE_DIGEST_SIMILARITY)
        })
        .map(|(item, _, _)| item.clone())
        .take(MAX_ACTIVE_CLUSTER_ITEMS)
        .collect()
}

#[derive(Default)]
pub(super) struct ActiveRunState {
    pub targeted_atoms: BTreeSet<AtomId>,
    pub targeted_procs: BTreeSet<ProcedureId>,
    pub negative_pairs: Vec<NegativePairEntry>,
}

fn atoms_overlap(a: &Atom, fa: &BTreeSet<String>, b: &Atom, fb: &BTreeSet<String>) -> bool {
    a.kind == b.kind
        && (a.scope.contains(&b.scope) || b.scope.contains(&a.scope))
        && lexical_similarity(fa, fb) >= ACTIVE_ATOM_SIMILARITY
}

fn procs_overlap(
    a: &ProcedureRevision,
    fa: &BTreeSet<String>,
    b: &ProcedureRevision,
    fb: &BTreeSet<String>,
) -> bool {
    a.draft.kind == b.draft.kind
        && (a.draft.scope.contains(&b.draft.scope) || b.draft.scope.contains(&a.draft.scope))
        && lexical_similarity(fa, fb) >= ACTIVE_PROC_SIMILARITY
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_active_calls(
    snapshot: &CurrentFacts,
    view: &SemanticCurrentView,
    active_procs: &BTreeMap<ProcedureId, ActiveRepoProcedure>,
    digests: &BTreeMap<SemanticDigestId, (SemanticDigest, u64)>,
    repo_id: RepositoryId,
    last_run_seq: u64,
    remaining_budget: usize,
    vitality: Option<&VitalityStore>,
) -> Vec<PreparedActiveCall> {
    if remaining_budget == 0 {
        return Vec::new();
    }
    let dormant_ids = vitality.map(|v| v.overlay().dormant_ids);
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
        .map(|(d, _)| (d, digest_feature_set(d)))
        .collect();

    let mut active_atoms: Vec<(Atom, u64, BTreeSet<String>)> = view
        .atoms
        .values()
        .filter(|atom| {
            atom.lifecycle_status == AtomLifecycleStatus::Active
                && atom_scope_repo(&atom.scope) == Some(repo_id)
                && !dormant_ids
                    .as_ref()
                    .is_some_and(|ids| ids.contains(&atom.atom_id.to_string()))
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
            !dormant_ids
                .as_ref()
                .is_some_and(|ids| ids.contains(&active.revision.procedure_id.to_string()))
                && !view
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
    let has_new_digests = !new_digests.is_empty();
    clusters.extend(collect_overlapping_clusters(
        &active_atoms,
        last_run_seq,
        has_new_digests,
        |a, b| {
            atoms_overlap(&a.0, &a.2, &b.0, &b.2)
                && !vitality.is_some_and(|v| {
                    v.is_negative_pair(
                        "active_atom",
                        &a.0.atom_id.to_string(),
                        &a.0.revision_id.to_string(),
                        &b.0.atom_id.to_string(),
                        &b.0.revision_id.to_string(),
                    )
                })
        },
        ActiveCluster::Atoms,
    ));
    clusters.extend(collect_overlapping_clusters(
        &active_proc_list,
        last_run_seq,
        has_new_digests,
        |a, b| {
            procs_overlap(&a.0, &a.2, &b.0, &b.2)
                && !vitality.is_some_and(|v| {
                    v.is_negative_pair(
                        "active_procedure",
                        &a.0.procedure_id.to_string(),
                        &a.0.revision_id.to_string(),
                        &b.0.procedure_id.to_string(),
                        &b.0.revision_id.to_string(),
                    )
                })
        },
        ActiveCluster::Procedures,
    ));

    let clustered_procs: BTreeSet<ProcedureId> = clusters
        .iter()
        .filter_map(|(_, c)| match c {
            ActiveCluster::Procedures(list) => Some(list.iter().map(|p| p.procedure_id)),
            _ => None,
        })
        .flatten()
        .collect();
    let unhealthy_procs: Vec<ProcedureRevision> = active_proc_list
        .iter()
        .filter(|(proc, _, _)| {
            !clustered_procs.contains(&proc.procedure_id)
                && active_procs
                    .get(&proc.procedure_id)
                    .and_then(|active| active.usage.as_ref())
                    .is_some_and(|u| {
                        u.has_active_negative_signal() && u.latest_negative_seq > last_run_seq
                    })
        })
        .map(|(proc, _, _)| proc.clone())
        .take(MAX_ACTIVE_CLUSTER_ITEMS)
        .collect();
    if !unhealthy_procs.is_empty() {
        clusters.push((
            MAX_ACTIVE_CLUSTER_ITEMS + 1,
            ActiveCluster::Procedures(unhealthy_procs),
        ));
    }

    if has_new_digests {
        let clustered_procs: BTreeSet<ProcedureId> = clusters
            .iter()
            .filter_map(|(_, c)| match c {
                ActiveCluster::Procedures(list) => Some(list.iter().map(|p| p.procedure_id)),
                _ => None,
            })
            .flatten()
            .collect();
        let stale_procs =
            collect_stale_items(&active_proc_list, &clustered_procs, &new_digests, |p| {
                p.procedure_id
            });
        if !stale_procs.is_empty() {
            clusters.push((1, ActiveCluster::Procedures(stale_procs)));
        }

        let clustered_atoms: BTreeSet<AtomId> = clusters
            .iter()
            .filter_map(|(_, c)| match c {
                ActiveCluster::Atoms(list) => Some(list.iter().map(|a| a.atom_id)),
                _ => None,
            })
            .flatten()
            .collect();
        let stale_atoms =
            collect_stale_items(&active_atoms, &clustered_atoms, &new_digests, |a| a.atom_id);
        if !stale_atoms.is_empty() {
            clusters.push((1, ActiveCluster::Atoms(stale_atoms)));
        }
    }

    clusters.sort_by_key(|b| std::cmp::Reverse(b.0));
    clusters.truncate(remaining_budget);

    clusters
        .into_iter()
        .map(|(_, cluster)| build_active_call(snapshot, active_procs, digests, cluster, repo_id))
        .collect()
}

fn build_active_call(
    snapshot: &CurrentFacts,
    active_procs: &BTreeMap<ProcedureId, ActiveRepoProcedure>,
    digests: &BTreeMap<SemanticDigestId, (SemanticDigest, u64)>,
    cluster: ActiveCluster,
    repo_id: RepositoryId,
) -> PreparedActiveCall {
    let mut cluster_features = BTreeSet::new();
    let mut cited_refs = BTreeSet::new();
    let (target_kind, mut items): (&'static str, Vec<DeepDreamActiveAssetItem>) = match &cluster {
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
                        is_newer_than_latest_evidence: false,
                        usage: None,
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
                        is_newer_than_latest_evidence: false,
                        usage: active_procs
                            .get(&proc.procedure_id)
                            .and_then(|active| active.usage.as_ref())
                            .map(ProcedureUsageFeedback::from),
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
    for item in &mut items {
        item.is_newer_than_latest_evidence =
            latest_evidence_time_us > 0 && item.created_at_us > latest_evidence_time_us;
    }

    PreparedActiveCall {
        cluster,
        input: DeepDreamActiveInspectInput {
            repository_name: repository_display_name(snapshot, repo_id),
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

fn validated_deprecate_reason(
    op: &DeepDreamActiveOp,
    cited_time_us: i64,
    live_created_at_us: i64,
) -> Option<String> {
    if cited_time_us == 0 || cited_time_us < live_created_at_us {
        return None;
    }
    let reason = op
        .reason
        .as_deref()
        .map(|r| sanitize_single_line(r, 1024))
        .unwrap_or_default();
    (!reason.is_empty()).then_some(reason)
}

fn sorted_unique_revs(revs: impl Iterator<Item = RevisionId>) -> Vec<RevisionId> {
    let mut out: Vec<RevisionId> = revs.collect();
    out.sort();
    out.dedup();
    out
}

fn record_attempted_merge_ids<Id: FromStr + Ord>(
    op: &DeepDreamActiveOp,
    target_id: Id,
    attempted: &mut BTreeSet<Id>,
) {
    if op.action == DeepDreamActiveAction::Merge {
        attempted.insert(target_id);
        for raw in &op.merge_target_ids {
            if let Ok(other_id) = Id::from_str(raw) {
                attempted.insert(other_id);
            }
        }
    }
}

pub(super) fn apply_active_ops(
    ctx: &ActiveApplyCtx<'_>,
    cluster: &ActiveCluster,
    output: DeepDreamActiveInspectOutput,
    run: &mut ActiveRunState,
) -> Result<(Vec<JournalEventDraft>, usize), SemanticServiceError> {
    match cluster {
        ActiveCluster::Atoms(atoms) => apply_active_atom_ops(ctx, atoms, output.ops, run),
        ActiveCluster::Procedures(procs) => apply_active_procedure_ops(ctx, procs, output.ops, run),
    }
}

fn apply_active_atom_ops(
    ctx: &ActiveApplyCtx<'_>,
    cluster_atoms: &[Atom],
    ops: Vec<DeepDreamActiveOp>,
    run: &mut ActiveRunState,
) -> Result<(Vec<JournalEventDraft>, usize), SemanticServiceError> {
    let mut events = Vec::new();
    let mut applied = 0_usize;
    let mut attempted_merges: BTreeSet<AtomId> = BTreeSet::new();
    let by_id: BTreeMap<AtomId, &Atom> = cluster_atoms.iter().map(|a| (a.atom_id, a)).collect();

    for op in ops {
        if op.action == DeepDreamActiveAction::NoOp {
            continue;
        }
        let Ok(atom_id) = AtomId::from_str(&op.target_id) else {
            continue;
        };
        record_attempted_merge_ids(&op, atom_id, &mut attempted_merges);
        if run.targeted_atoms.contains(&atom_id) {
            continue;
        }
        let (Some(snap_atom), Some(live)) =
            (by_id.get(&atom_id).copied(), ctx.view.atoms.get(&atom_id))
        else {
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
        let target = (ProposalTargetId::Atom(live.atom_id), live.revision_id);

        match op.action {
            DeepDreamActiveAction::NoOp => {}
            DeepDreamActiveAction::Replace => {
                if cited_time_us == 0 || cited_time_us < live.created_at_us {
                    continue;
                }
                let Some(refined) = op.refined_atom.as_deref() else {
                    continue;
                };
                let base_draft = AtomDraft::from(live);
                let merged_ev =
                    merge_bounded_refs(&live.evidence_refs, &source_refs, MAX_DOMAIN_REFS);
                let Some(next_draft) = build_refined_atom_draft(&base_draft, refined, merged_ev)
                else {
                    continue;
                };
                if next_draft.value == live.value && next_draft.kind == live.kind {
                    continue;
                }
                if super::super::text_guard::atom_refine_strips_all_anchors(
                    &live.value,
                    &next_draft.value,
                ) {
                    tracing::warn!(
                        target: "evertrace_lifecycle",
                        job_kind = KIND,
                        atom_id = %live.atom_id,
                        "rejected anchor-stripping deep dream active atom replace"
                    );
                    continue;
                }
                let payload = AtomProposalPayload::Replace { draft: next_draft };
                if payload.validate().is_ok()
                    && ctx.emit_proposal(
                        &mut events,
                        &evidence_refs,
                        &source_refs,
                        target,
                        ProposalPayload::Atom(Box::new(payload)),
                    )?
                {
                    run.targeted_atoms.insert(atom_id);
                    applied = applied.saturating_add(1);
                }
            }
            DeepDreamActiveAction::Merge => {
                let Some(refined) = op.refined_atom.as_deref() else {
                    continue;
                };
                let mut inputs = vec![live];
                let mut seen = BTreeSet::from([live.atom_id]);
                for raw in &op.merge_target_ids {
                    let Ok(other_id) = AtomId::from_str(raw) else {
                        continue;
                    };
                    if !seen.insert(other_id) || run.targeted_atoms.contains(&other_id) {
                        continue;
                    }
                    let (Some(snap_other), Some(live_other)) =
                        (by_id.get(&other_id).copied(), ctx.view.atoms.get(&other_id))
                    else {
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
                let merged_revision_refs = sorted_unique_revs(inputs.iter().map(|a| a.revision_id));
                let merged_ev = inputs.iter().fold(source_refs.clone(), |acc, atom| {
                    merge_bounded_refs(&acc, &atom.evidence_refs, MAX_DOMAIN_REFS)
                });
                let mut base_draft = AtomDraft::from(live);
                base_draft.supersedes_revision_refs = merged_revision_refs.clone();
                let Some(mut next_draft) =
                    build_refined_atom_draft(&base_draft, refined, merged_ev.clone())
                else {
                    continue;
                };
                if next_draft.kind != live.kind {
                    continue;
                }
                let old_texts: Vec<String> = inputs
                    .iter()
                    .map(|a| super::super::text_guard::atom_full_text(&a.value))
                    .collect();
                let old_slices: Vec<&str> = old_texts.iter().map(String::as_str).collect();
                let new_text = super::super::text_guard::atom_full_text(&next_draft.value);
                let missing =
                    super::super::text_guard::missing_merge_specifics(&old_slices, &new_text);
                if !missing.is_empty() {
                    tracing::warn!(
                        target: "evertrace_lifecycle",
                        job_kind = KIND,
                        atom_id = %live.atom_id,
                        missing = ?missing.iter().take(6).collect::<Vec<_>>(),
                        "rejected lossy deep dream active atom merge"
                    );
                    continue;
                }
                next_draft.supersedes_revision_refs = merged_revision_refs.clone();
                let payload = AtomProposalPayload::Merge {
                    draft: next_draft,
                    merged_revision_refs,
                };
                let combined_ev = merge_bounded_refs(&merged_ev, &evidence_refs, MAX_DOMAIN_REFS);
                if payload.validate().is_ok()
                    && ctx.emit_proposal(
                        &mut events,
                        &combined_ev,
                        &source_refs,
                        target,
                        ProposalPayload::Atom(Box::new(payload)),
                    )?
                {
                    run.targeted_atoms.extend(inputs.iter().map(|a| a.atom_id));
                    applied = applied.saturating_add(1);
                }
            }
            DeepDreamActiveAction::Deprecate => {
                let Some(reason) =
                    validated_deprecate_reason(&op, cited_time_us, live.created_at_us)
                else {
                    continue;
                };
                let payload = AtomProposalPayload::Deprecate { reason };
                if payload.validate().is_ok()
                    && ctx.emit_proposal(
                        &mut events,
                        &evidence_refs,
                        &source_refs,
                        target,
                        ProposalPayload::Atom(Box::new(payload)),
                    )?
                {
                    run.targeted_atoms.insert(atom_id);
                    applied = applied.saturating_add(1);
                }
            }
        }
    }

    if cluster_atoms.len() >= 2 {
        let untouched: Vec<(&Atom, BTreeSet<String>)> = cluster_atoms
            .iter()
            .filter(|a| {
                !run.targeted_atoms.contains(&a.atom_id)
                    && !attempted_merges.contains(&a.atom_id)
                    && ctx
                        .view
                        .atoms
                        .get(&a.atom_id)
                        .is_some_and(|live| live.revision_id == a.revision_id)
            })
            .map(|a| (a, feature_set(&atom_search_text(&a.value))))
            .collect();
        push_negative_pairs(
            &mut run.negative_pairs,
            "active_atom",
            &untouched,
            |a, b| atoms_overlap(a.0, &a.1, b.0, &b.1),
            |a| (a.0.atom_id.to_string(), a.0.revision_id.to_string()),
        );
    }

    Ok((events, applied))
}

fn apply_active_procedure_ops(
    ctx: &ActiveApplyCtx<'_>,
    cluster_procs: &[ProcedureRevision],
    ops: Vec<DeepDreamActiveOp>,
    run: &mut ActiveRunState,
) -> Result<(Vec<JournalEventDraft>, usize), SemanticServiceError> {
    let mut events = Vec::new();
    let mut applied = 0_usize;
    let mut attempted_merges: BTreeSet<ProcedureId> = BTreeSet::new();
    let by_id: BTreeMap<ProcedureId, &ProcedureRevision> =
        cluster_procs.iter().map(|p| (p.procedure_id, p)).collect();

    for op in ops {
        if op.action == DeepDreamActiveAction::NoOp {
            continue;
        }
        let Ok(proc_id) = ProcedureId::from_str(&op.target_id) else {
            continue;
        };
        record_attempted_merge_ids(&op, proc_id, &mut attempted_merges);
        if run.targeted_procs.contains(&proc_id) {
            continue;
        }
        let (Some(snap_proc), Some(live_entry)) =
            (by_id.get(&proc_id).copied(), ctx.active_procs.get(&proc_id))
        else {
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
        let target = (
            ProposalTargetId::Procedure(live.procedure_id),
            live.revision_id,
        );

        match op.action {
            DeepDreamActiveAction::NoOp => {}
            DeepDreamActiveAction::Replace => {
                if cited_time_us == 0 || cited_time_us < live.created_at_us {
                    continue;
                }
                let Some(refined) = op.refined_procedure.as_deref() else {
                    continue;
                };
                let merged_ev =
                    merge_bounded_refs(&live.draft.evidence_refs, &source_refs, MAX_DOMAIN_REFS);
                let Some(next_draft) =
                    build_refined_procedure_draft(&live.draft, refined, merged_ev.clone())
                else {
                    continue;
                };
                if next_draft == live.draft {
                    continue;
                }
                if super::super::text_guard::procedure_rewrite_collapses_content(
                    &live.draft,
                    &next_draft,
                ) {
                    tracing::warn!(
                        target: "evertrace_lifecycle",
                        job_kind = KIND,
                        procedure_id = %live.procedure_id,
                        "rejected collapsed deep dream active procedure replace"
                    );
                    continue;
                }
                let payload = ProcedureProposalPayload::Replace { draft: next_draft };
                let combined_ev = merge_bounded_refs(&merged_ev, &evidence_refs, MAX_DOMAIN_REFS);
                if payload.validate().is_ok()
                    && ctx.emit_proposal(
                        &mut events,
                        &combined_ev,
                        &source_refs,
                        target,
                        ProposalPayload::Procedure(Box::new(payload)),
                    )?
                {
                    run.targeted_procs.insert(proc_id);
                    applied = applied.saturating_add(1);
                }
            }
            DeepDreamActiveAction::Merge => {
                let Some(refined) = op.refined_procedure.as_deref() else {
                    continue;
                };
                let mut inputs = vec![live];
                let mut seen = BTreeSet::from([live.procedure_id]);
                for raw in &op.merge_target_ids {
                    let Ok(other_id) = ProcedureId::from_str(raw) else {
                        continue;
                    };
                    if !seen.insert(other_id) || run.targeted_procs.contains(&other_id) {
                        continue;
                    }
                    let (Some(snap_other), Some(live_other_entry)) = (
                        by_id.get(&other_id).copied(),
                        ctx.active_procs.get(&other_id),
                    ) else {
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
                let merged_revision_refs = sorted_unique_revs(inputs.iter().map(|p| p.revision_id));
                let merged_ev = inputs.iter().fold(source_refs.clone(), |acc, proc| {
                    merge_bounded_refs(&acc, &proc.draft.evidence_refs, MAX_DOMAIN_REFS)
                });
                let Some(next_draft) =
                    build_refined_procedure_draft(&live.draft, refined, merged_ev.clone())
                else {
                    continue;
                };
                if next_draft.kind != live.draft.kind {
                    continue;
                }
                let old_texts: Vec<String> = inputs
                    .iter()
                    .map(|p| super::super::text_guard::procedure_full_text(&p.draft))
                    .collect();
                let old_slices: Vec<&str> = old_texts.iter().map(String::as_str).collect();
                let new_text = super::super::text_guard::procedure_full_text(&next_draft);
                let missing =
                    super::super::text_guard::missing_merge_specifics(&old_slices, &new_text);
                if !missing.is_empty() {
                    tracing::warn!(
                        target: "evertrace_lifecycle",
                        job_kind = KIND,
                        procedure_id = %live.procedure_id,
                        missing = ?missing.iter().take(6).collect::<Vec<_>>(),
                        "rejected lossy deep dream active procedure merge"
                    );
                    continue;
                }
                let payload = ProcedureProposalPayload::Merge {
                    draft: next_draft,
                    merged_revision_refs,
                };
                let combined_ev = merge_bounded_refs(&merged_ev, &evidence_refs, MAX_DOMAIN_REFS);
                if payload.validate().is_ok()
                    && ctx.emit_proposal(
                        &mut events,
                        &combined_ev,
                        &source_refs,
                        target,
                        ProposalPayload::Procedure(Box::new(payload)),
                    )?
                {
                    run.targeted_procs
                        .extend(inputs.iter().map(|p| p.procedure_id));
                    applied = applied.saturating_add(1);
                }
            }
            DeepDreamActiveAction::Deprecate => {
                let Some(reason) =
                    validated_deprecate_reason(&op, cited_time_us, live.created_at_us)
                else {
                    continue;
                };
                let payload = ProcedureProposalPayload::Deprecate { reason };
                if payload.validate().is_ok()
                    && ctx.emit_proposal(
                        &mut events,
                        &evidence_refs,
                        &source_refs,
                        target,
                        ProposalPayload::Procedure(Box::new(payload)),
                    )?
                {
                    run.targeted_procs.insert(proc_id);
                    applied = applied.saturating_add(1);
                }
            }
        }
    }

    if cluster_procs.len() >= 2 {
        let untouched: Vec<(&ProcedureRevision, BTreeSet<String>)> = cluster_procs
            .iter()
            .filter(|p| {
                !run.targeted_procs.contains(&p.procedure_id)
                    && !attempted_merges.contains(&p.procedure_id)
                    && ctx
                        .active_procs
                        .get(&p.procedure_id)
                        .is_some_and(|live| live.revision.revision_id == p.revision_id)
            })
            .map(|p| (p, feature_set(&procedure_search_text(&p.draft))))
            .collect();
        push_negative_pairs(
            &mut run.negative_pairs,
            "active_procedure",
            &untouched,
            |a, b| procs_overlap(a.0, &a.1, b.0, &b.1),
            |a| (a.0.procedure_id.to_string(), a.0.revision_id.to_string()),
        );
    }

    Ok((events, applied))
}
