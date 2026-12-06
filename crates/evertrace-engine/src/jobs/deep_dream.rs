use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use evertrace_domain::{
    config::DreamingConfig,
    ids::{CommandId, RepositoryId, SemanticDigestId, SourceObservationId, SourceReceiptId},
    procedure::{ProcedureDraft, ProcedurePublicationState, ProcedureRevision},
    revision::RevisionId,
    semantic::{
        ApplicabilityExpr, Atom, AtomDraft, AtomLifecycleStatus, DerivationQuotaUsage,
        EpistemicStatus, RevisionProposal, SemanticDigest, SemanticDigestStatus,
    },
};
use evertrace_store::{
    DurableJob, EventScope, JobStatus, JobTerminalAudit, JobTerminalOutcome, JobTerminalReason,
    JournalCommand, JournalPayload, ObjectDeletionCandidateAdmissionView,
    ObjectDeletionCurrentView, RuntimeSchedulerView, SemanticCurrentView,
    projections::CurrentFacts,
};

use super::SynthesisPlanner;
use super::asset_extraction::{
    check_refs_chunked, current_digests_with_seq, normalize_atom_value, normalize_constraint_expr,
    normalize_procedure_draft,
    reconcile::{MAX_DOMAIN_REFS, MAX_PROPOSAL_SOURCE_REFS, feature_set, lexical_similarity},
    sanitize_single_line, system_event,
};
use crate::{
    procedure::ProcedureUsageCurrentView,
    provider::{
        DeepDreamDigestSummary, DeepDreamEvidenceSnippet, DeepDreamRefinedAtom, ProviderError,
        ProviderProcedureContent,
    },
    semantic::SemanticServiceError,
};

mod active;
mod cleanup;
mod cluster;
mod plan;
#[cfg(test)]
mod tests;

pub const KIND: &str = evertrace_store::DEEP_DREAM_JOB_KIND;
pub const MANUAL_KEY_PREFIX: &str = "deep_dream_v1:manual:";
const DEEP_DREAM_MAX_INPUT_TOKENS: u64 = 24_576;
const DEEP_DREAM_MAX_OUTPUT_TOKENS: u64 = 4_096;
const MAX_DIGESTS_PER_PROMPT: usize = 6;
const MAX_SNIPPETS_PER_PROMPT: usize = 6;
const MAX_SNIPPET_BYTES: usize = 600;
const MAX_ACTIVE_CONTEXT_ITEMS: usize = 6;

pub use plan::plan_manual_jobs;
pub(crate) use plan::{is_current, plan_jobs, target_repository_and_refs};

pub fn is_manual_job(job: &DurableJob) -> bool {
    job.kind == KIND && job.idempotency_key.starts_with(MANUAL_KEY_PREFIX)
}

pub(crate) struct DeepDreamExecutionOutcome {
    pub command: JournalCommand,
}

fn current_time_us() -> Result<i64, SemanticServiceError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    i64::try_from(elapsed.as_micros()).map_err(|_| SemanticServiceError::InvalidInput)
}

fn record_provider_usage(
    spent: &Mutex<DerivationQuotaUsage>,
    input_tokens: u64,
    output_tokens: u64,
    calls: u32,
    wall_time_us: u64,
) {
    if let Ok(mut guard) = spent.lock() {
        guard.input_tokens = guard.input_tokens.saturating_add(input_tokens);
        guard.output_tokens = guard.output_tokens.saturating_add(output_tokens);
        guard.calls = guard.calls.saturating_add(calls);
        guard.wall_time_us = guard.wall_time_us.saturating_add(wall_time_us);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute<F, Fut>(
    writer: &crate::WriterHandle,
    planner: &SynthesisPlanner,
    dreaming: &DreamingConfig,
    current: CurrentFacts,
    job: &DurableJob,
    remaining_calls: u32,
    spent_usage: &Mutex<DerivationQuotaUsage>,
    admission: F,
) -> Result<DeepDreamExecutionOutcome, SemanticServiceError>
where
    F: Fn(Vec<String>) -> Fut + Sync,
    Fut: std::future::Future<Output = Result<(), ProviderError>> + Send,
{
    let started = Instant::now();
    let repo_id = RepositoryId::from_str(&job.target_revision)
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    if !is_current(&current, job) {
        return Err(SemanticServiceError::BaseConflict);
    }
    let Some(provider) = planner.provider.as_ref() else {
        return Err(SemanticServiceError::InvalidInput);
    };

    let runtime_view = RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows())?;
    let (last_run_seq, _) =
        plan::repo_last_succeeded_run(&current, &runtime_view, &job.target_revision);
    let semantic_view = SemanticCurrentView::from_rows(current.frontier(), current.other_rows())?;
    let usage_view =
        ProcedureUsageCurrentView::from_promotion_rows(current.frontier(), current.other_rows())?;
    let repo_digests = collect_repo_valid_digests(&current, repo_id);
    let active_procs = collect_active_repo_procedures(&usage_view, &current, repo_id);
    let all_proc_revs = collect_all_procedure_revisions(&current);

    let max_clusters = usize::from(dreaming.deep_max_clusters_per_run)
        .min(usize::try_from(remaining_calls).unwrap_or(usize::MAX));
    let max_out = job
        .budget
        .max_output_tokens
        .unwrap_or(DEEP_DREAM_MAX_OUTPUT_TOKENS);

    let stage1_clusters = cluster::build_pending_clusters(
        &current,
        &semantic_view,
        &all_proc_revs,
        repo_id,
        last_run_seq,
        max_clusters,
    );
    let stage1_prompts: Vec<(cluster::PendingCluster, cleanup::PreparedCleanupCall)> =
        stage1_clusters
            .into_iter()
            .map(|cluster| {
                let call = cleanup::prepare_cleanup_call(
                    &current,
                    &semantic_view,
                    &active_procs,
                    &repo_digests,
                    &cluster,
                    repo_id,
                    dreaming.deep_auto_accept_descriptive,
                );
                (cluster, call)
            })
            .collect();

    let remaining_after_stage1 = max_clusters.saturating_sub(stage1_prompts.len());
    let stage2_prompts = active::prepare_active_calls(
        &current,
        &semantic_view,
        &active_procs,
        &repo_digests,
        repo_id,
        last_run_seq,
        remaining_after_stage1,
    );

    let mut all_prompt_obs_refs: BTreeSet<String> = BTreeSet::new();
    for (_, call) in &stage1_prompts {
        all_prompt_obs_refs.extend(call.obs_refs.iter().cloned());
    }
    for call in &stage2_prompts {
        all_prompt_obs_refs.extend(call.obs_refs.iter().cloned());
    }
    drop(current);

    let mut stage1_results = Vec::new();
    for (cluster, call) in stage1_prompts {
        let obs_refs = call.obs_refs.clone();
        let check_refs = || check_refs_chunked(&obs_refs, &admission);
        match provider
            .deep_dream_cleanup(&call.input, max_out, &check_refs)
            .await
        {
            Ok(outcome) => {
                record_provider_usage(
                    spent_usage,
                    outcome.input_tokens,
                    outcome.output_tokens,
                    1,
                    outcome.wall_time_us,
                );
                stage1_results.push((cluster, outcome.output));
            }
            Err(ProviderError::Disabled) => return Err(SemanticServiceError::BaseConflict),
            Err(err) => {
                tracing::warn!(
                    target: "evertrace_lifecycle",
                    job_kind = KIND,
                    repo = %repo_id,
                    error = ?err,
                    "deep dream cleanup provider call failed"
                );
                if matches!(err, ProviderError::Transport | ProviderError::Timeout) {
                    return Err(SemanticServiceError::BaseConflict);
                }
            }
        }
    }

    let mut stage2_results = Vec::new();
    for call in stage2_prompts {
        let obs_refs = call.obs_refs.clone();
        let check_refs = || check_refs_chunked(&obs_refs, &admission);
        match provider
            .deep_dream_inspect_active(&call.input, max_out, &check_refs)
            .await
        {
            Ok(outcome) => {
                record_provider_usage(
                    spent_usage,
                    outcome.input_tokens,
                    outcome.output_tokens,
                    1,
                    outcome.wall_time_us,
                );
                stage2_results.push((call.cluster, outcome.output));
            }
            Err(ProviderError::Disabled) => return Err(SemanticServiceError::BaseConflict),
            Err(err) => {
                tracing::warn!(
                    target: "evertrace_lifecycle",
                    job_kind = KIND,
                    repo = %repo_id,
                    error = ?err,
                    "deep dream active inspect provider call failed"
                );
                if matches!(err, ProviderError::Transport | ProviderError::Timeout) {
                    return Err(SemanticServiceError::BaseConflict);
                }
            }
        }
    }

    let obs_vec: Vec<String> = all_prompt_obs_refs.into_iter().collect();
    if !obs_vec.is_empty() {
        check_refs_chunked(&obs_vec, &admission)
            .await
            .map_err(|_| SemanticServiceError::BaseConflict)?;
    }

    let fresh = writer
        .project_current(true)
        .await
        .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;
    let commit_at_us = current_time_us()?;
    if !is_current(&fresh, job) || job.lease_until_us.is_none_or(|end| commit_at_us >= end) {
        return Err(SemanticServiceError::BaseConflict);
    }
    let fresh_view = SemanticCurrentView::from_rows(fresh.frontier(), fresh.other_rows())?;
    let fresh_usage =
        ProcedureUsageCurrentView::from_promotion_rows(fresh.frontier(), fresh.other_rows())?;
    let fresh_procs = collect_active_repo_procedures(&fresh_usage, &fresh, repo_id);
    let fresh_digests = collect_repo_valid_digests(&fresh, repo_id);
    let deletions = ObjectDeletionCurrentView::from_rows(0, fresh.other_rows().iter())?;

    let scope = EventScope::default();
    let mut events = Vec::new();
    let mut applied = 0_usize;
    let mut accepted_atoms_in_run: Vec<Atom> = Vec::new();

    for (cluster, output) in stage1_results {
        let (mut cluster_events, count) = cleanup::apply_cleanup_decisions(
            &cleanup::CleanupApplyCtx {
                snapshot: &fresh,
                view: &fresh_view,
                deletions: &deletions,
                digests: &fresh_digests,
                job,
                dreaming,
                repo_id,
                scope: &scope,
                occurred_at_us: commit_at_us,
            },
            &cluster,
            output,
            &mut accepted_atoms_in_run,
        )?;
        events.append(&mut cluster_events);
        applied = applied.saturating_add(count);
    }

    let mut targeted_active_atoms = BTreeSet::new();
    let mut targeted_active_procs = BTreeSet::new();
    for (cluster, output) in stage2_results {
        let (mut active_events, count) = active::apply_active_ops(
            &active::ActiveApplyCtx {
                snapshot: &fresh,
                view: &fresh_view,
                active_procs: &fresh_procs,
                digests: &fresh_digests,
                job,
                repo_id,
                scope: &scope,
                occurred_at_us: commit_at_us,
            },
            &cluster,
            output,
            &mut targeted_active_atoms,
            &mut targeted_active_procs,
        )?;
        events.append(&mut active_events);
        applied = applied.saturating_add(count);
    }

    let mut terminal = job.clone();
    terminal.state = JobStatus::Succeeded;
    terminal.lease_until_us = None;
    terminal.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Succeeded,
        reason: JobTerminalReason::Completed,
        result_ref: Some(format!("{repo_id}:{commit_at_us}:{applied}")),
    }));
    events.push(system_event(
        commit_at_us,
        &scope,
        job.config_hash,
        KIND,
        JournalPayload::JobState(terminal),
    ));

    let command = JournalCommand::new(CommandId::new_v7(), events)
        .map_err(|_| SemanticServiceError::InvalidInput)?;
    if let Ok(mut guard) = spent_usage.lock() {
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(0);
        guard.wall_time_us = guard.wall_time_us.max(elapsed_us);
    }
    Ok(DeepDreamExecutionOutcome { command })
}

pub(super) fn group_indices<T>(
    items: &[T],
    mut edge: impl FnMut(&T, &T) -> bool,
) -> Vec<Vec<usize>> {
    let mut parent: Vec<usize> = (0..items.len()).collect();
    let find = |p: &mut Vec<usize>, mut x: usize| {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    };
    for i in 0..items.len() {
        for j in (i + 1)..items.len() {
            if edge(&items[i], &items[j]) {
                let ra = find(&mut parent, i);
                let rb = find(&mut parent, j);
                if ra != rb {
                    parent[rb] = ra;
                }
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..items.len() {
        let root = find(&mut parent, i);
        groups.entry(root).or_default().push(i);
    }
    groups.into_values().collect()
}

pub(super) struct ActiveRepoProcedure {
    pub revision: ProcedureRevision,
    pub seq: u64,
}

pub(super) fn collect_all_procedure_revisions(
    snapshot: &CurrentFacts,
) -> BTreeMap<RevisionId, ProcedureRevision> {
    let mut out = BTreeMap::new();
    for row in snapshot.other_data_rows() {
        if row.object_kind.as_deref() != Some("procedure_revision") {
            continue;
        }
        let Some(json) = row.payload_json.as_deref() else {
            continue;
        };
        if let Ok(JournalPayload::ProcedureRevisionRecorded(rev)) =
            serde_json::from_str::<JournalPayload>(json)
        {
            out.insert(rev.revision_id, *rev);
        }
    }
    out
}

pub(super) fn collect_active_repo_procedures(
    usage: &ProcedureUsageCurrentView,
    snapshot: &CurrentFacts,
    repo_id: RepositoryId,
) -> BTreeMap<evertrace_domain::ids::ProcedureId, ActiveRepoProcedure> {
    let mut seq_by_rev: BTreeMap<RevisionId, u64> = BTreeMap::new();
    for row in snapshot.other_data_rows() {
        if row.object_kind.as_deref() == Some("procedure_revision")
            && let Some(rev) = row
                .current_revision_id
                .as_deref()
                .and_then(|s| RevisionId::from_str(s).ok())
        {
            seq_by_rev.insert(rev, row.source_event_seq);
        }
    }
    let mut out = BTreeMap::new();
    for revision in super::asset_extraction::reconcile::latest_repo_procedures(snapshot, repo_id) {
        let Some(current_rev) = usage.current_procedure_by_revision(revision.revision_id) else {
            continue;
        };
        let Some(publication) = usage.publication_state(revision.revision_id) else {
            continue;
        };
        if !matches!(
            publication,
            ProcedurePublicationState::ActiveProbationary | ProcedurePublicationState::ActiveStable
        ) {
            continue;
        }
        let seq = seq_by_rev.get(&revision.revision_id).copied().unwrap_or(0);
        out.insert(
            current_rev.procedure_id,
            ActiveRepoProcedure {
                revision: current_rev.clone(),
                seq,
            },
        );
    }
    out
}

pub(super) fn collect_repo_valid_digests(
    snapshot: &CurrentFacts,
    repo_id: RepositoryId,
) -> BTreeMap<SemanticDigestId, (SemanticDigest, u64)> {
    current_digests_with_seq(snapshot)
        .into_iter()
        .filter(|(_, (digest, _))| {
            digest.status != SemanticDigestStatus::RejectedInvalid
                && digest.repository_id == Some(repo_id)
        })
        .collect()
}

pub(super) fn procedure_content_from_draft(draft: &ProcedureDraft) -> ProviderProcedureContent {
    ProviderProcedureContent {
        title: draft.title.clone(),
        summary: draft.summary.clone(),
        procedure_kind: draft.kind,
        when: draft.when.clone(),
        applicability_expr: draft.applicability_expr.clone(),
        avoid_expr: draft.avoid_expr.clone(),
        completion_expr: draft.completion_expr.clone(),
        stage_alignment: draft.stage_alignment.clone(),
        actions: draft.actions.clone(),
        done: draft.done.clone(),
        pitfalls: draft.pitfalls.clone(),
    }
}

pub(super) fn procedure_search_text(draft: &ProcedureDraft) -> String {
    format!(
        "{} {} {} {}",
        draft.title,
        draft.summary,
        draft.actions.stages.join(" "),
        draft.pitfalls.join(" ")
    )
}

pub(super) fn digest_to_summary(digest: &SemanticDigest) -> DeepDreamDigestSummary {
    let app = &digest.application;
    let mut direct_refs = digest.selected_direct_refs.clone();
    direct_refs.sort();
    direct_refs.dedup();
    direct_refs.truncate(MAX_PROPOSAL_SOURCE_REFS);
    DeepDreamDigestSummary {
        digest_id: digest.semantic_digest_id.to_string(),
        created_at_us: digest.created_at_us,
        key_insight: app.key_insight.clone(),
        approach: app.approach.as_deref().map(|s| truncate_utf8(s, 800)),
        outcome_score: app.outcome_score,
        decision_highlights: app
            .decision_delta
            .iter()
            .take(6)
            .map(|d| format!("{}: {}", d.label, d.value))
            .collect(),
        failed_routes: app
            .failed_routes
            .iter()
            .take(6)
            .map(|d| format!("{}: {}", d.label, d.value))
            .collect(),
        direct_refs,
    }
}

pub(super) fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

pub(super) fn collect_digest_direct_obs_refs(
    snapshot: &CurrentFacts,
    digest: &SemanticDigest,
    out: &mut BTreeSet<String>,
) {
    for direct in &digest.selected_direct_refs {
        if SourceObservationId::from_str(direct).is_ok() {
            out.insert(direct.clone());
        } else if let Ok(receipt_id) = SourceReceiptId::from_str(direct)
            && let Some((receipt, _)) = snapshot.source_receipt(receipt_id)
        {
            out.insert(receipt.source_observation_id.to_string());
        }
    }
}

pub(super) fn digest_has_suppressed_direct_ref(
    snapshot: &CurrentFacts,
    digest: &SemanticDigest,
    suppressed_obs: &BTreeSet<String>,
    deleted_exact: &BTreeSet<RevisionId>,
    has_deletions: bool,
) -> bool {
    digest.selected_direct_refs.iter().any(|direct| {
        if let Ok(obs_id) = SourceObservationId::from_str(direct) {
            suppressed_obs.contains(direct.as_str())
                || (has_deletions && snapshot.source_observation(obs_id).is_none())
        } else if let Ok(receipt_id) = SourceReceiptId::from_str(direct) {
            match snapshot.source_receipt(receipt_id) {
                Some((r, _)) => {
                    suppressed_obs.contains(r.source_observation_id.to_string().as_str())
                }
                None => has_deletions,
            }
        } else if let Ok(rev) = RevisionId::from_str(direct) {
            deleted_exact.contains(&rev)
        } else {
            false
        }
    })
}

pub(super) fn collect_grounded_digests_and_snippets(
    snapshot: &CurrentFacts,
    digests: &BTreeMap<SemanticDigestId, (SemanticDigest, u64)>,
    cited_refs: &BTreeSet<String>,
    cluster_features: &BTreeSet<String>,
    repo_id: RepositoryId,
) -> (
    Vec<DeepDreamDigestSummary>,
    Vec<DeepDreamEvidenceSnippet>,
    Vec<String>,
) {
    let deletions = ObjectDeletionCurrentView::from_rows(0, snapshot.other_rows().iter()).ok();
    let has_deletions = deletions.as_ref().is_none_or(|d| !d.events.is_empty());
    let deleted_exact: BTreeSet<RevisionId> = deletions
        .as_ref()
        .map(|d| {
            d.events
                .values()
                .flat_map(|ev| ev.exact_revision_ids.iter().copied())
                .collect()
        })
        .unwrap_or_default();

    let mut ranked_digests: Vec<(bool, f64, u64, &SemanticDigest)> = digests
        .values()
        .filter(|(d, _)| {
            !d.selected_direct_refs.iter().any(|direct| {
                RevisionId::from_str(direct).is_ok_and(|rev| deleted_exact.contains(&rev))
            })
        })
        .map(|(d, seq)| {
            let id_str = d.semantic_digest_id.to_string();
            let directly_cited = cited_refs.contains(&id_str);
            let mut text = String::new();
            if let Some(k) = d.application.key_insight.as_deref() {
                text.push_str(k);
                text.push(' ');
            }
            if let Some(a) = d.application.approach.as_deref() {
                text.push_str(a);
            }
            let sim = lexical_similarity(cluster_features, &feature_set(&text));
            (directly_cited, sim, *seq, d)
        })
        .filter(|(cited, sim, _, _)| *cited || *sim >= 0.12)
        .collect();
    ranked_digests.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.semantic_digest_id.cmp(&b.3.semantic_digest_id))
    });

    let mut obs_to_check: BTreeSet<String> = BTreeSet::new();
    let mut snippet_candidates: BTreeSet<String> = BTreeSet::new();
    for r in cited_refs {
        if SourceObservationId::from_str(r).is_ok() {
            obs_to_check.insert(r.clone());
            snippet_candidates.insert(r.clone());
        } else if let Ok(receipt_id) = SourceReceiptId::from_str(r)
            && let Some((receipt, _)) = snapshot.source_receipt(receipt_id)
        {
            let obs_str = receipt.source_observation_id.to_string();
            obs_to_check.insert(obs_str.clone());
            snippet_candidates.insert(obs_str);
        }
    }
    for (_, _, _, d) in &ranked_digests {
        collect_digest_direct_obs_refs(snapshot, d, &mut obs_to_check);
    }

    let check_vec: Vec<String> = obs_to_check.into_iter().collect();
    let suppressed_obs = collect_suppressed_obs_refs(snapshot, &check_vec);

    let mut selected_digests = Vec::new();
    for (_, _, _, digest) in ranked_digests {
        if digest_has_suppressed_direct_ref(
            snapshot,
            digest,
            &suppressed_obs,
            &deleted_exact,
            has_deletions,
        ) {
            continue;
        }
        selected_digests.push(digest_to_summary(digest));
        for direct in digest.selected_direct_refs.iter().take(4) {
            if SourceObservationId::from_str(direct).is_ok() {
                snippet_candidates.insert(direct.clone());
            } else if let Ok(receipt_id) = SourceReceiptId::from_str(direct)
                && let Some((receipt, _)) = snapshot.source_receipt(receipt_id)
            {
                snippet_candidates.insert(receipt.source_observation_id.to_string());
            }
        }
        if selected_digests.len() >= MAX_DIGESTS_PER_PROMPT {
            break;
        }
    }

    let mut snippets = Vec::new();
    let mut admitted_obs = Vec::new();
    for obs_ref in &snippet_candidates {
        if suppressed_obs.contains(obs_ref.as_str()) {
            continue;
        }
        let Ok(obs_id) = SourceObservationId::from_str(obs_ref) else {
            continue;
        };
        let Some((surface, _)) = snapshot.evidence_surface(obs_id) else {
            continue;
        };
        if surface.repository_instance_id != Some(repo_id) || surface.validate().is_err() {
            continue;
        }
        admitted_obs.push(obs_ref.clone());
        if snippets.len() < MAX_SNIPPETS_PER_PROMPT {
            snippets.push(DeepDreamEvidenceSnippet {
                observation_id: obs_ref.clone(),
                text: truncate_utf8(&surface.protected_text, MAX_SNIPPET_BYTES),
            });
        }
    }
    (selected_digests, snippets, admitted_obs)
}

pub(super) fn collect_suppressed_obs_refs(
    snapshot: &CurrentFacts,
    obs_refs: &[String],
) -> BTreeSet<String> {
    let mut suppressed = BTreeSet::new();
    let mut sorted: Vec<String> = obs_refs
        .iter()
        .filter(|r| SourceObservationId::from_str(r).is_ok())
        .cloned()
        .collect();
    sorted.sort();
    sorted.dedup();
    for chunk in sorted.chunks(MAX_DOMAIN_REFS) {
        let Ok(admission) =
            ObjectDeletionCandidateAdmissionView::for_candidate_refs_current(snapshot, chunk)
        else {
            suppressed.extend(chunk.iter().cloned());
            continue;
        };
        for r in chunk {
            if admission
                .source_refs_suppressed(std::slice::from_ref(r))
                .unwrap_or(true)
            {
                suppressed.insert(r.clone());
            }
        }
    }
    suppressed
}

pub(super) fn deletion_admission_for_refs(
    snapshot: &CurrentFacts,
    refs: &[String],
) -> Result<ObjectDeletionCandidateAdmissionView, SemanticServiceError> {
    let mut sorted: Vec<String> = refs.to_vec();
    sorted.sort();
    sorted.dedup();
    sorted.truncate(MAX_DOMAIN_REFS);
    if sorted.is_empty() {
        return Ok(ObjectDeletionCandidateAdmissionView::from_rows(
            snapshot.other_rows(),
        )?);
    }
    Ok(ObjectDeletionCandidateAdmissionView::for_candidate_refs_current(snapshot, &sorted)?)
}

pub(super) fn build_refined_atom_draft(
    base: &AtomDraft,
    refined: &DeepDreamRefinedAtom,
    merged_evidence_refs: Vec<String>,
) -> Option<AtomDraft> {
    if base.kind.is_normative() && !refined.atom_kind.is_normative() {
        return None;
    }
    let mut value: evertrace_domain::semantic::AtomValue = refined.value.clone().into();
    normalize_atom_value(&mut value);
    let mut applicability_expr = refined
        .applicability_expr
        .clone()
        .unwrap_or_else(|| base.applicability_expr.clone());
    if let ApplicabilityExpr::Constraint(expr) = &mut applicability_expr {
        normalize_constraint_expr(expr);
    }
    if applicability_expr.validate().is_err() {
        applicability_expr = base.applicability_expr.clone();
    }
    let epistemic_status = if refined.atom_kind.is_normative() {
        EpistemicStatus::NotApplicable
    } else if base.epistemic_status == EpistemicStatus::NotApplicable
        && refined.atom_kind != evertrace_domain::semantic::AtomKind::Annotation
    {
        EpistemicStatus::Unverified
    } else {
        base.epistemic_status
    };
    let mut draft = base.clone();
    draft.kind = refined.atom_kind;
    draft.epistemic_status = epistemic_status;
    draft.value = value;
    draft.applicability_expr = applicability_expr;
    draft.evidence_refs = merged_evidence_refs;
    draft.validate_unprivileged().ok()?;
    Some(draft)
}

pub(super) fn build_refined_procedure_draft(
    base: &ProcedureDraft,
    refined: &ProviderProcedureContent,
    merged_evidence_refs: Vec<String>,
) -> Option<ProcedureDraft> {
    if refined.stage_alignment.is_some() {
        return None;
    }
    let mut draft = ProcedureDraft {
        scope: base.scope,
        title: refined.title.clone(),
        summary: refined.summary.clone(),
        kind: refined.procedure_kind,
        when: refined.when.clone(),
        condition_ir_version: 1,
        applicability_expr: refined.applicability_expr.clone(),
        avoid_expr: refined.avoid_expr.clone(),
        completion_expr: refined.completion_expr.clone(),
        stage_alignment: None,
        actions: refined.actions.clone(),
        done: refined.done.clone(),
        pitfalls: refined.pitfalls.clone(),
        evidence_refs: merged_evidence_refs,
        support_revision_refs: base.support_revision_refs.clone(),
    };
    normalize_procedure_draft(&mut draft);
    draft.validate().ok()?;
    Some(draft)
}

pub(super) fn format_review_reason(short_reason: Option<&str>) -> String {
    let Some(raw) = short_reason else {
        return KIND.to_owned();
    };
    let clean = sanitize_single_line(raw, 120);
    if clean.is_empty() {
        KIND.to_owned()
    } else {
        format!("{KIND}:{clean}")
    }
}

pub(super) fn normalize_conflict_text(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

pub(super) fn deep_dream_atom_conflicts(draft: &AtomDraft, existing: &Atom) -> bool {
    if existing.lifecycle_status != AtomLifecycleStatus::Active
        || !(existing.scope.contains(&draft.scope) || draft.scope.contains(&existing.scope))
    {
        return false;
    }
    if normalize_conflict_text(&existing.value.text) == normalize_conflict_text(&draft.value.text) {
        return true;
    }
    if (existing.kind == draft.kind || existing.kind.is_normative())
        && normalize_conflict_text(&existing.value.subject)
            == normalize_conflict_text(&draft.value.subject)
        && normalize_conflict_text(&existing.value.predicate)
            == normalize_conflict_text(&draft.value.predicate)
    {
        return true;
    }
    if existing.kind.is_normative() {
        let draft_features = feature_set(&super::asset_extraction::reconcile::atom_search_text(
            &draft.value,
        ));
        let existing_features = feature_set(&super::asset_extraction::reconcile::atom_search_text(
            &existing.value,
        ));
        if lexical_similarity(&draft_features, &existing_features) >= 0.45 {
            return true;
        }
    }
    false
}

pub(super) fn proposal_already_open_for_atom(proposal: &RevisionProposal, atom: &Atom) -> bool {
    proposal.status.is_open()
        && (proposal.target_id
            == Some(evertrace_domain::semantic::ProposalTargetId::Atom(
                atom.atom_id,
            ))
            || proposal
                .atom_merge_inputs()
                .is_some_and(|refs| refs.contains(&atom.revision_id)))
}

pub(super) fn proposal_already_open_for_procedure(
    proposal: &RevisionProposal,
    proc_rev: &ProcedureRevision,
) -> bool {
    proposal.status.is_open()
        && (proposal.target_id
            == Some(evertrace_domain::semantic::ProposalTargetId::Procedure(
                proc_rev.procedure_id,
            ))
            || proposal
                .procedure_merge_inputs()
                .is_some_and(|refs| refs.contains(&proc_rev.revision_id)))
}
