use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use evertrace_domain::{
    ids::{CommandId, JobId, RepositoryId, RevisionProposalId, SemanticDigestId},
    procedure::{ProcedureDraft, ProcedureRevision, ProcedureScope},
    revision::RevisionId,
    semantic::{
        ProcedureProposalPayload, ProposalOperation, ProposalPayload, ProposalStatus,
        ProposalTargetId, ProposalTargetKind, RevisionProposal, SemanticDigest,
    },
    work::WorkEpisode,
};
use evertrace_store::{
    DurableJob, EventScope, JobBudget, JobStatus, JobTerminalAudit, JobTerminalOutcome,
    JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    ObjectDeletionCandidateAdmissionView, RuntimeSchedulerView, SemanticCurrentView,
    projections::CurrentFacts,
};

use super::SynthesisPlanner;
use super::asset_extraction::{
    capped_wall_time_ms, check_refs_chunked, current_digests_with_seq,
    digest_has_distillation_signal, normalize_procedure_draft,
    reconcile::{
        EmitCtx, MAX_DOMAIN_REFS, MAX_PROPOSAL_SOURCE_REFS, cosine_similarity,
        episode_event_time_us, feature_set, latest_repo_procedures, lexical_similarity,
        merge_bounded_refs, procedure_scope_repo,
    },
    repository_display_name, system_event,
};
use crate::{
    procedure::{ProcedureUsageCurrentView, ProcedureUsageFeedbackSummary},
    provider::{
        ProcedureDistillationAction, ProcedureDistillationDigest, ProcedureDistillationExisting,
        ProcedureDistillationInput, ProcedureDistillationOp, ProcedurePatchOp,
        ProcedureUsageFeedback, ProviderError, ProviderProcedureContent,
    },
};

pub(crate) const KIND: &str = evertrace_store::PROCEDURE_DISTILLATION_JOB_KIND;
const DISTILLATION_MAX_INPUT_TOKENS: u64 = 24_576;
const DISTILLATION_MAX_OUTPUT_TOKENS: u64 = 4_096;
const MIN_SUCCESS_OUTCOME_SCORE: u8 = 60;
const MIN_NEW_DIGESTS_INITIAL: usize = 3;
const MIN_SUCCESS_DIGESTS_INITIAL: usize = 2;
const MIN_NEW_DIGESTS_INCREMENTAL: usize = 2;
const MIN_CORROBORATING_DIGESTS_FOR_ADD: usize = 2;
const MAX_BATCH_DIGESTS: usize = 8;
const MAX_SUPPORTING_DIGESTS: usize = 6;
const MAX_EXISTING_PROCEDURES: usize = 10;
const FALLBACK_REFS_PER_DIGEST: usize = 4;
const TOPIC_LEXICAL_THRESHOLD: f64 = 0.22;
const TOPIC_HYBRID_THRESHOLD: f64 = 0.42;
const MAX_CLUSTER_HISTORY_DIGESTS: usize = 24;

#[derive(Clone)]
struct RepoDigestEntry {
    digest_id: SemanticDigestId,
    seq: u64,
    episode: WorkEpisode,
    digest: SemanticDigest,
    is_failure_only: bool,
    features: BTreeSet<String>,
}

impl RepoDigestEntry {
    fn to_prompt_digest(&self) -> ProcedureDistillationDigest {
        let app = &self.digest.application;
        let mut refs = self.digest.selected_direct_refs.clone();
        refs.sort();
        refs.dedup();
        refs.truncate(MAX_PROPOSAL_SOURCE_REFS);
        ProcedureDistillationDigest {
            digest_id: self.digest_id.to_string(),
            episode_label: self.episode.phase_contract.phase_label.clone(),
            episode_goal: self.episode.phase_contract.local_goal.clone(),
            outcome_score: app.outcome_score,
            is_failure_only: self.is_failure_only,
            key_insight: app.key_insight.clone(),
            approach: app.approach.clone(),
            decision_highlights: app
                .decision_delta
                .iter()
                .map(|d| format!("{}: {}", d.label, d.value))
                .collect(),
            failed_routes: app
                .failed_routes
                .iter()
                .map(|d| format!("{}: {}", d.label, d.value))
                .collect(),
            direct_refs: refs,
        }
    }
}

#[derive(Clone)]
enum ExistingProcedureTarget {
    Active(Box<ProcedureRevision>),
    Pending(Box<RevisionProposal>),
}

#[derive(Clone)]
struct ExistingProcedureEntry {
    candidate_id: String,
    source: &'static str,
    draft: ProcedureDraft,
    evidence_refs: Vec<String>,
    created_at_us: i64,
    features: BTreeSet<String>,
    usage: Option<ProcedureUsageFeedbackSummary>,
    target: ExistingProcedureTarget,
}

impl ExistingProcedureEntry {
    fn to_prompt_existing(&self, latest_episode_time_us: i64) -> ProcedureDistillationExisting {
        ProcedureDistillationExisting {
            candidate_id: self.candidate_id.clone(),
            source: self.source,
            kind: format!("{:?}", self.draft.kind).to_ascii_lowercase(),
            title: self.draft.title.clone(),
            summary: self.draft.summary.clone(),
            stages: self.draft.actions.stages.clone(),
            pitfalls: self.draft.pitfalls.clone(),
            evidence_count: self.evidence_refs.len().max(1),
            created_at_us: self.created_at_us,
            is_newer_than_batch: self.created_at_us > latest_episode_time_us,
            usage: self.usage.as_ref().map(ProcedureUsageFeedback::from),
        }
    }
}

fn is_failure_only_digest(digest: &SemanticDigest) -> bool {
    digest
        .application
        .outcome_score
        .is_some_and(|score| score < MIN_SUCCESS_OUTCOME_SCORE)
}

fn digest_search_text(episode: &WorkEpisode, digest: &SemanticDigest) -> String {
    let mut parts = vec![
        episode.phase_contract.phase_label.as_str(),
        episode.phase_contract.local_goal.as_str(),
    ];
    for target in episode.phase_contract.primary_targets.iter().take(12) {
        parts.push(target.as_str());
    }
    if let Some(insight) = digest.application.key_insight.as_deref() {
        parts.push(insight);
    }
    if let Some(approach) = digest.application.approach.as_deref() {
        parts.push(approach);
    }
    for delta in digest
        .application
        .decision_delta
        .iter()
        .chain(&digest.application.failed_routes)
    {
        parts.push(delta.label.as_str());
        parts.push(delta.value.as_str());
    }
    parts.join(" ")
}

fn procedure_features(draft: &ProcedureDraft) -> BTreeSet<String> {
    feature_set(&format!(
        "{} {} {} {}",
        draft.title,
        draft.summary,
        draft.actions.stages.join(" "),
        draft.pitfalls.join(" ")
    ))
}

fn collect_repo_digests(
    snapshot: &CurrentFacts,
) -> Result<BTreeMap<RepositoryId, Vec<RepoDigestEntry>>, crate::semantic::SemanticServiceError> {
    let episodes = super::synthesis::current_synthesis_episodes(snapshot)?;
    let digests = current_digests_with_seq(snapshot);
    let mut by_repo: BTreeMap<RepositoryId, Vec<RepoDigestEntry>> = BTreeMap::new();
    for episode in episodes.values() {
        let Some(repo_id) = episode.repository_instance_id else {
            continue;
        };
        for digest_ref in &episode.semantic_digest_refs {
            let Ok(digest_id) = SemanticDigestId::from_str(digest_ref) else {
                continue;
            };
            let Some((digest, seq)) = digests.get(&digest_id) else {
                continue;
            };
            if !digest_has_distillation_signal(digest, episode) {
                continue;
            }
            let features = feature_set(&digest_search_text(episode, digest));
            by_repo.entry(repo_id).or_default().push(RepoDigestEntry {
                digest_id,
                seq: *seq,
                episode: episode.clone(),
                digest: digest.clone(),
                is_failure_only: is_failure_only_digest(digest),
                features,
            });
        }
    }
    for entries in by_repo.values_mut() {
        entries.sort_by(|a, b| {
            a.seq
                .cmp(&b.seq)
                .then_with(|| a.digest_id.cmp(&b.digest_id))
        });
    }
    Ok(by_repo)
}

fn collect_existing_procedures(
    snapshot: &CurrentFacts,
    view: &SemanticCurrentView,
    usage: Option<&ProcedureUsageCurrentView>,
    repo_id: RepositoryId,
) -> Vec<ExistingProcedureEntry> {
    let mut out = Vec::new();
    for rev in latest_repo_procedures(snapshot, repo_id) {
        let draft = rev.draft.clone();
        let features = procedure_features(&draft);
        let usage_summary = usage.and_then(|u| u.usage_feedback_for_revision(rev.revision_id));
        out.push(ExistingProcedureEntry {
            candidate_id: rev.procedure_id.to_string(),
            source: "active_procedure",
            evidence_refs: draft.evidence_refs.clone(),
            created_at_us: rev.created_at_us,
            draft,
            features,
            usage: usage_summary,
            target: ExistingProcedureTarget::Active(Box::new(rev)),
        });
    }
    for proposal in view.proposals.values() {
        if !matches!(
            proposal.status,
            ProposalStatus::Pending | ProposalStatus::Validating | ProposalStatus::Deferred
        ) {
            continue;
        }
        let ProposalPayload::Procedure(payload) = &proposal.payload else {
            continue;
        };
        let Some(draft) = payload.draft() else {
            continue;
        };
        if procedure_scope_repo(&draft.scope) != Some(repo_id) {
            continue;
        }
        out.push(ExistingProcedureEntry {
            candidate_id: proposal.proposal_id.to_string(),
            source: "pending_proposal",
            draft: draft.clone(),
            evidence_refs: proposal.evidence_refs.clone(),
            created_at_us: proposal.created_at_us,
            features: procedure_features(draft),
            usage: None,
            target: ExistingProcedureTarget::Pending(Box::new(proposal.clone())),
        });
    }
    out
}

fn repo_last_succeeded_watermark(
    view: &RuntimeSchedulerView,
    repo_key: &str,
    config_hash: [u8; 32],
) -> u64 {
    view.jobs
        .iter()
        .filter(|job| {
            job.kind == KIND
                && job.config_hash == config_hash
                && job.target_revision == repo_key
                && job.state == JobStatus::Succeeded
        })
        .map(|job| job.target_watermark)
        .max()
        .unwrap_or(0)
}

fn repo_has_active_job(view: &RuntimeSchedulerView, repo_key: &str, config_hash: [u8; 32]) -> bool {
    view.jobs.iter().any(|job| {
        job.kind == KIND
            && job.config_hash == config_hash
            && job.target_revision == repo_key
            && matches!(job.state, JobStatus::Queued | JobStatus::Leased)
    })
}

pub(crate) fn job_budget(
    planner: &SynthesisPlanner,
    max_wall_time: Duration,
) -> Result<JobBudget, crate::semantic::SemanticServiceError> {
    let max_wall_time_ms = capped_wall_time_ms(planner, max_wall_time)?;
    Ok(JobBudget {
        max_items: MAX_BATCH_DIGESTS as u32,
        max_bytes: Some(256 * 1024),
        max_input_tokens: Some(
            planner
                .llm
                .daily_input_token_budget
                .clamp(1, DISTILLATION_MAX_INPUT_TOKENS),
        ),
        max_output_tokens: Some(
            planner
                .llm
                .daily_output_token_budget
                .clamp(1, DISTILLATION_MAX_OUTPUT_TOKENS),
        ),
        max_calls: Some(1),
        max_wall_time_ms,
    })
}

fn idempotency_key(repo_id: RepositoryId, watermark: u64) -> String {
    format!("{KIND}:{repo_id}:{watermark}")
}

pub(crate) fn plan_jobs(
    snapshot: &CurrentFacts,
    view: &RuntimeSchedulerView,
    planner: &SynthesisPlanner,
    mode: evertrace_domain::config::ProcedureDistillationMode,
    effective_config_hash: [u8; 32],
    max_wall_time: Duration,
    limit: usize,
) -> Result<Vec<DurableJob>, crate::semantic::SemanticServiceError> {
    use evertrace_domain::config::ProcedureDistillationMode;
    if limit == 0
        || !planner.llm.enabled
        || planner.provider.is_none()
        || mode == ProcedureDistillationMode::Off
    {
        return Ok(Vec::new());
    }
    let Ok(budget) = job_budget(planner, max_wall_time) else {
        return Ok(Vec::new());
    };
    let by_repo = collect_repo_digests(snapshot)?;
    if by_repo.is_empty() {
        return Ok(Vec::new());
    }
    let semantic_view = SemanticCurrentView::from_rows(snapshot.frontier(), snapshot.other_rows())?;
    let covered: BTreeSet<(String, [u8; 32])> = view
        .jobs
        .iter()
        .filter(|job| job.kind == KIND && job.config_hash == effective_config_hash)
        .map(|job| (job.idempotency_key.clone(), job.config_hash))
        .collect();

    let mut planned = Vec::new();
    for (repo_id, entries) in by_repo {
        let repo_key = repo_id.to_string();
        if repo_has_active_job(view, &repo_key, effective_config_hash) {
            continue;
        }
        let last_watermark = repo_last_succeeded_watermark(view, &repo_key, effective_config_hash);
        let new_items: Vec<&RepoDigestEntry> = entries
            .iter()
            .filter(|entry| entry.seq > last_watermark)
            .take(MAX_BATCH_DIGESTS)
            .collect();
        let has_existing =
            !collect_existing_procedures(snapshot, &semantic_view, None, repo_id).is_empty();
        let eligible = if has_existing {
            new_items.len() >= MIN_NEW_DIGESTS_INCREMENTAL
        } else if mode == ProcedureDistillationMode::SeededOnly {
            false
        } else {
            let success_count = new_items.iter().filter(|e| !e.is_failure_only).count();
            new_items.len() >= MIN_NEW_DIGESTS_INITIAL
                && success_count >= MIN_SUCCESS_DIGESTS_INITIAL
        };
        if !eligible {
            continue;
        }
        let Some(batch_watermark) = new_items.last().map(|entry| entry.seq.max(1)) else {
            continue;
        };
        let key = idempotency_key(repo_id, batch_watermark);
        if covered.contains(&(key.clone(), effective_config_hash)) {
            continue;
        }
        planned.push(DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: key,
            target_revision: repo_key,
            target_watermark: batch_watermark,
            target_generation: 1,
            kind: KIND.into(),
            algorithm_revision: KIND.into(),
            model_id: Some(planner.llm.model.clone()),
            priority: 3,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: effective_config_hash,
            budget: budget.clone(),
            terminal: None,
            lease_until_us: None,
        });
        if planned.len() >= limit {
            break;
        }
    }
    Ok(planned)
}

fn select_batch_and_history(
    snapshot: &CurrentFacts,
    job: &DurableJob,
) -> Option<(RepositoryId, Vec<RepoDigestEntry>, Vec<RepoDigestEntry>)> {
    let repo_id = RepositoryId::from_str(&job.target_revision).ok()?;
    let mut entries = collect_repo_digests(snapshot).ok()?.remove(&repo_id)?;
    entries.retain(|entry| entry.seq <= job.target_watermark);
    if entries.is_empty() {
        return None;
    }
    let view = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows()).ok()?;
    let prev_watermark =
        repo_last_succeeded_watermark(&view, &job.target_revision, job.config_hash);
    let mut new_batch = Vec::new();
    let mut history = Vec::new();
    for entry in entries {
        if entry.seq > prev_watermark {
            new_batch.push(entry);
        } else {
            history.push(entry);
        }
    }
    if new_batch.is_empty() {
        return None;
    }
    new_batch.truncate(MAX_BATCH_DIGESTS);
    Some((repo_id, new_batch, history))
}

pub(crate) fn is_current(snapshot: &CurrentFacts, job: &DurableJob) -> bool {
    job.kind == KIND
        && job.algorithm_revision == KIND
        && select_batch_and_history(snapshot, job).is_some()
}

fn collect_source_refs<'a>(entries: impl IntoIterator<Item = &'a RepoDigestEntry>) -> Vec<String> {
    let mut refs = Vec::new();
    for entry in entries {
        refs.extend(entry.digest.selected_direct_refs.iter().cloned());
    }
    refs.sort();
    refs.dedup();
    refs
}

fn push_unique_capped(list: &mut Vec<String>, value: String, cap: usize) {
    let trimmed = value.trim();
    if trimmed.is_empty() || list.len() >= cap || list.iter().any(|item| item == trimmed) {
        return;
    }
    list.push(trimmed.to_owned());
}

pub(crate) fn apply_procedure_patch_ops(
    base: &ProcedureDraft,
    ops: &[ProcedurePatchOp],
    evidence_refs: Vec<String>,
) -> Option<ProcedureDraft> {
    if ops.is_empty() {
        return None;
    }
    let mut next = base.clone();
    for op in ops {
        match op {
            ProcedurePatchOp::SetDescription { summary } => {
                if !summary.trim().is_empty() {
                    next.summary = summary.trim().to_owned();
                }
            }
            ProcedurePatchOp::AddWhenGoal { value } => {
                push_unique_capped(&mut next.when.goals, value.clone(), 8);
            }
            ProcedurePatchOp::AddWhenSignal { value } => {
                push_unique_capped(&mut next.when.signals, value.clone(), 8);
            }
            ProcedurePatchOp::AddWhenTarget { value } => {
                push_unique_capped(&mut next.when.targets, value.clone(), 8);
            }
            ProcedurePatchOp::AddWhenRequire { value } => {
                push_unique_capped(&mut next.when.requires, value.clone(), 8);
            }
            ProcedurePatchOp::AddWhenExclude { value } => {
                push_unique_capped(&mut next.when.excludes, value.clone(), 8);
            }
            ProcedurePatchOp::ReplaceStage { index, stage } => {
                if let Some(slot) = next.actions.stages.get_mut(*index)
                    && !stage.trim().is_empty()
                {
                    *slot = stage.trim().to_owned();
                } else {
                    tracing::debug!(
                        target: "evertrace_lifecycle",
                        index,
                        stages_len = next.actions.stages.len(),
                        "skipped out-of-range ReplaceStage patch op"
                    );
                }
            }
            ProcedurePatchOp::AppendStage { stage } => {
                push_unique_capped(&mut next.actions.stages, stage.clone(), 5);
            }
            ProcedurePatchOp::AppendPitfall { pitfall } => {
                push_unique_capped(&mut next.pitfalls, pitfall.clone(), 4);
            }
            ProcedurePatchOp::AppendAvoid { item } => {
                push_unique_capped(&mut next.actions.avoid, item.clone(), 8);
            }
            ProcedurePatchOp::UpsertBranch { label, stages } => {
                let clean_label = label.trim();
                let clean_stages: Vec<String> = stages
                    .iter()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .take(5)
                    .collect();
                if clean_label.is_empty() || clean_stages.is_empty() {
                    continue;
                }
                if let Some(existing) = next
                    .actions
                    .branches
                    .iter_mut()
                    .find(|b| b.label == clean_label)
                {
                    existing.stages = clean_stages;
                } else if next.actions.branches.len() < 8 {
                    next.actions
                        .branches
                        .push(evertrace_domain::procedure::ProcedureBranch {
                            label: clean_label.to_owned(),
                            condition: super::asset_extraction::default_procedure_constraint_expr(
                                true,
                            ),
                            stages: clean_stages,
                        });
                }
            }
        }
    }
    next.evidence_refs = evidence_refs;
    normalize_procedure_draft(&mut next);
    if next == *base || !super::text_guard::validate_procedure_content_quality(&next) {
        return None;
    }
    next.validate().ok()?;
    Some(next)
}

fn build_validated_procedure_draft(
    scope: ProcedureScope,
    content: ProviderProcedureContent,
    evidence_refs: Vec<String>,
) -> Option<ProcedureDraft> {
    if content.stage_alignment.is_some() {
        return None;
    }
    let mut draft = ProcedureDraft {
        scope,
        title: content.title,
        summary: content.summary,
        kind: content.procedure_kind,
        when: content.when,
        condition_ir_version: 1,
        applicability_expr: content.applicability_expr,
        avoid_expr: content.avoid_expr,
        completion_expr: content.completion_expr,
        stage_alignment: None,
        actions: content.actions,
        done: content.done,
        pitfalls: content.pitfalls,
        evidence_refs,
        support_revision_refs: Vec::new(),
    };
    normalize_procedure_draft(&mut draft);
    if !super::text_guard::validate_procedure_content_quality(&draft) {
        return None;
    }
    draft.validate().ok()?;
    Some(draft)
}

pub(crate) fn target_repository_and_refs(
    snapshot: &CurrentFacts,
    job: &DurableJob,
) -> Option<(RepositoryId, Vec<String>)> {
    let (repo_id, new_batch, history) = select_batch_and_history(snapshot, job)?;
    Some((
        repo_id,
        collect_source_refs(new_batch.iter().chain(history.iter())),
    ))
}

fn select_existing_for_prompt(
    mut existing: Vec<ExistingProcedureEntry>,
    batch_features: &BTreeSet<String>,
) -> Vec<ExistingProcedureEntry> {
    if existing.len() <= MAX_EXISTING_PROCEDURES {
        existing.sort_by(|a, b| {
            b.created_at_us
                .cmp(&a.created_at_us)
                .then_with(|| a.candidate_id.cmp(&b.candidate_id))
        });
        return existing;
    }
    existing.sort_by(|a, b| {
        let sa = lexical_similarity(batch_features, &a.features);
        let sb = lexical_similarity(batch_features, &b.features);
        sb.total_cmp(&sa)
            .then_with(|| b.created_at_us.cmp(&a.created_at_us))
            .then_with(|| a.candidate_id.cmp(&b.candidate_id))
    });
    existing.truncate(MAX_EXISTING_PROCEDURES);
    existing
}

fn select_supporting_digests(
    history: Vec<RepoDigestEntry>,
    existing: &[ExistingProcedureEntry],
    batch_features: &BTreeSet<String>,
) -> Vec<RepoDigestEntry> {
    if history.is_empty() {
        return Vec::new();
    }
    let lineage_ids: BTreeSet<&str> = existing
        .iter()
        .flat_map(|proc| proc.evidence_refs.iter().map(String::as_str))
        .collect();
    let mut ranked: Vec<(bool, f64, u8, RepoDigestEntry)> = history
        .into_iter()
        .map(|entry| {
            let in_lineage = lineage_ids.contains(entry.digest_id.to_string().as_str());
            let sim = lexical_similarity(batch_features, &entry.features);
            let score = entry.digest.application.outcome_score.unwrap_or(60);
            (in_lineage, sim, score, entry)
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.3.seq.cmp(&a.3.seq))
    });
    ranked
        .into_iter()
        .take(MAX_SUPPORTING_DIGESTS)
        .map(|(_, _, _, entry)| entry)
        .collect()
}

fn select_op_source_refs(
    cited_digests: &[String],
    cited_refs: &[String],
    digest_map: &BTreeMap<String, &RepoDigestEntry>,
) -> Vec<String> {
    let mut valid = BTreeSet::new();
    let mut fallback = Vec::new();
    for sdig in cited_digests {
        let Some(entry) = digest_map.get(sdig) else {
            continue;
        };
        for r in &entry.digest.selected_direct_refs {
            valid.insert(r.as_str());
        }
        for r in entry
            .digest
            .selected_direct_refs
            .iter()
            .take(FALLBACK_REFS_PER_DIGEST)
        {
            fallback.push(r.clone());
        }
    }
    let mut chosen: Vec<String> = cited_refs
        .iter()
        .filter(|r| valid.contains(r.as_str()))
        .cloned()
        .collect();
    chosen.sort();
    chosen.dedup();
    chosen.truncate(MAX_PROPOSAL_SOURCE_REFS);
    if !chosen.is_empty() {
        return chosen;
    }
    fallback.sort();
    fallback.dedup();
    fallback.truncate(MAX_PROPOSAL_SOURCE_REFS);
    fallback
}

fn collect_op_candidate_refs(
    op: &ProcedureDistillationOp,
    existing_map: &BTreeMap<String, ExistingProcedureEntry>,
    digest_map: &BTreeMap<String, &RepoDigestEntry>,
    new_digest_ids: &[String],
) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    let mut cited: Vec<String> = op
        .supporting_digests
        .iter()
        .filter(|id| digest_map.contains_key(id.as_str()))
        .cloned()
        .collect();
    cited.sort();
    cited.dedup();
    if cited.is_empty() && !matches!(op.action, ProcedureDistillationAction::Add) {
        cited = new_digest_ids.to_vec();
    }
    if !matches!(op.action, ProcedureDistillationAction::Skip) {
        refs.extend(select_op_source_refs(
            &cited,
            &op.supporting_refs,
            digest_map,
        ));
    }
    if let Some(tid) = op.target_id.as_deref()
        && let Some(existing) = existing_map.get(tid)
        && let ExistingProcedureTarget::Pending(proposal) = &existing.target
    {
        refs.extend(proposal.source_cohort_refs.iter().cloned());
    }
    refs
}

#[allow(clippy::type_complexity)]
fn apply_distillation_ops(
    ctx: &EmitCtx<'_>,
    repo_id: RepositoryId,
    ops: Vec<ProcedureDistillationOp>,
    existing_map: &BTreeMap<String, ExistingProcedureEntry>,
    digest_map: &BTreeMap<String, &RepoDigestEntry>,
    new_digest_ids: &[String],
    latest_episode_time_us: i64,
) -> (
    Vec<JournalEventDraft>,
    usize,
    Vec<(RevisionProposalId, RevisionId)>,
) {
    let mut used_targets = BTreeSet::new();
    let mut corroborated = Vec::new();
    let (events, applied) = apply_distillation_ops_with_targets(
        ctx,
        repo_id,
        ops,
        existing_map,
        digest_map,
        new_digest_ids,
        latest_episode_time_us,
        &mut used_targets,
        &mut corroborated,
    );
    (events, applied, corroborated)
}

#[allow(clippy::too_many_arguments)]
fn apply_distillation_ops_with_targets(
    ctx: &EmitCtx<'_>,
    repo_id: RepositoryId,
    ops: Vec<ProcedureDistillationOp>,
    existing_map: &BTreeMap<String, ExistingProcedureEntry>,
    digest_map: &BTreeMap<String, &RepoDigestEntry>,
    new_digest_ids: &[String],
    latest_episode_time_us: i64,
    used_targets: &mut BTreeSet<String>,
    corroborated_proposals: &mut Vec<(RevisionProposalId, RevisionId)>,
) -> (Vec<JournalEventDraft>, usize) {
    let mut events = Vec::new();
    let mut applied = 0_usize;

    for op in ops {
        let mut cited_digests: Vec<String> = op
            .supporting_digests
            .into_iter()
            .filter(|id| digest_map.contains_key(id))
            .collect();
        cited_digests.sort();
        cited_digests.dedup();

        match op.action {
            ProcedureDistillationAction::Skip => {
                let Some(tid) = op.target_id.as_deref() else {
                    continue;
                };
                if used_targets.contains(tid) {
                    continue;
                }
                let digests = if cited_digests.is_empty() {
                    new_digest_ids.to_vec()
                } else {
                    cited_digests
                };
                if digests.is_empty() {
                    continue;
                }
                if let Some(existing) = existing_map.get(tid)
                    && let ExistingProcedureTarget::Pending(proposal) = &existing.target
                    && digests.iter().any(|d| !proposal.evidence_refs.contains(d))
                    && let Some(next_rev) = ctx.emit_pending_successor(
                        &mut events,
                        proposal.proposal_id,
                        None,
                        &digests,
                        &[],
                    )
                {
                    corroborated_proposals.push((proposal.proposal_id, next_rev));
                    used_targets.insert(tid.to_owned());
                    applied += 1;
                }
            }
            ProcedureDistillationAction::Add => {
                if cited_digests.len() < MIN_CORROBORATING_DIGESTS_FOR_ADD {
                    tracing::info!(
                        target: "evertrace_lifecycle",
                        repo = %repo_id,
                        cited = cited_digests.len(),
                        "blocked procedure distillation add without multi-digest corroboration"
                    );
                    continue;
                }
                let has_success = cited_digests.iter().any(|id| {
                    digest_map
                        .get(id)
                        .is_some_and(|entry| !entry.is_failure_only)
                });
                if !has_success {
                    tracing::info!(
                        target: "evertrace_lifecycle",
                        repo = %repo_id,
                        "blocked procedure distillation add backed only by failed episodes"
                    );
                    continue;
                }
                let Some(content) = op.procedure else {
                    continue;
                };
                let source_refs =
                    select_op_source_refs(&cited_digests, &op.supporting_refs, digest_map);
                if source_refs.is_empty() {
                    continue;
                }
                let Some(draft) = build_validated_procedure_draft(
                    ProcedureScope::Repository {
                        repository_id: repo_id,
                    },
                    *content,
                    source_refs.clone(),
                ) else {
                    continue;
                };
                let payload = ProcedureProposalPayload::Create { draft };
                if ctx.submit_proposal(
                    &mut events,
                    &cited_digests,
                    &source_refs,
                    ProposalTargetKind::Procedure,
                    None,
                    None,
                    payload.operation(),
                    ProposalPayload::Procedure(Box::new(payload)),
                ) {
                    applied += 1;
                }
            }
            ProcedureDistillationAction::Update => {
                let Some(tid) = op.target_id.as_deref() else {
                    continue;
                };
                if used_targets.contains(tid) {
                    continue;
                }
                let Some(existing) = existing_map.get(tid) else {
                    continue;
                };
                if latest_episode_time_us < existing.created_at_us {
                    tracing::warn!(
                        target: "evertrace_lifecycle",
                        repo = %repo_id,
                        target = %tid,
                        latest_episode_time_us,
                        target_created_at_us = existing.created_at_us,
                        "blocked procedure distillation update from older episode batch"
                    );
                    continue;
                }
                let digests = if cited_digests.is_empty() {
                    new_digest_ids.to_vec()
                } else {
                    cited_digests
                };
                let source_refs = select_op_source_refs(&digests, &op.supporting_refs, digest_map);
                let merged_refs = merge_bounded_refs(
                    &existing.draft.evidence_refs,
                    &source_refs,
                    MAX_DOMAIN_REFS,
                );
                let draft = if !op.patch_ops.is_empty() {
                    apply_procedure_patch_ops(&existing.draft, &op.patch_ops, merged_refs)
                } else if let Some(content) = op.procedure {
                    build_validated_procedure_draft(existing.draft.scope, *content, merged_refs)
                        .filter(|rewritten| {
                            !super::text_guard::procedure_rewrite_collapses_content(
                                &existing.draft,
                                rewritten,
                            )
                        })
                } else {
                    None
                };
                let Some(draft) = draft else {
                    continue;
                };
                let ok = match &existing.target {
                    ExistingProcedureTarget::Pending(proposal) => {
                        let next_pl = match &proposal.payload {
                            ProposalPayload::Procedure(pl) => match pl.as_ref() {
                                ProcedureProposalPayload::Create { .. } => {
                                    ProcedureProposalPayload::Create { draft }
                                }
                                ProcedureProposalPayload::Replace { .. } => {
                                    ProcedureProposalPayload::Replace { draft }
                                }
                                ProcedureProposalPayload::Merge { .. }
                                | ProcedureProposalPayload::Deprecate { .. } => continue,
                            },
                            _ => continue,
                        };
                        if let Some(next_rev) = ctx.emit_pending_successor(
                            &mut events,
                            proposal.proposal_id,
                            Some(ProposalPayload::Procedure(Box::new(next_pl))),
                            &digests,
                            &source_refs,
                        ) {
                            corroborated_proposals.push((proposal.proposal_id, next_rev));
                            true
                        } else {
                            false
                        }
                    }
                    ExistingProcedureTarget::Active(proc_rev) => {
                        let payload = ProcedureProposalPayload::Replace { draft };
                        ctx.submit_proposal(
                            &mut events,
                            &digests,
                            &source_refs,
                            ProposalTargetKind::Procedure,
                            Some(ProposalTargetId::Procedure(proc_rev.procedure_id)),
                            Some(proc_rev.revision_id),
                            ProposalOperation::Replace,
                            ProposalPayload::Procedure(Box::new(payload)),
                        )
                    }
                };
                if ok {
                    used_targets.insert(tid.to_owned());
                    applied += 1;
                }
            }
        }
    }

    (events, applied)
}

fn pair_topic_similarity(
    left_features: &BTreeSet<String>,
    right_features: &BTreeSet<String>,
    left_vec: Option<&[f32]>,
    right_vec: Option<&[f32]>,
) -> (f64, f64) {
    let lex = lexical_similarity(left_features, right_features);
    if let (Some(lv), Some(rv)) = (left_vec, right_vec) {
        let cos = cosine_similarity(lv, rv).max(0.0);
        (0.65 * cos + 0.35 * lex, TOPIC_HYBRID_THRESHOLD)
    } else {
        (lex, TOPIC_LEXICAL_THRESHOLD)
    }
}

struct FocusedDistillationCluster {
    new_digests: Vec<RepoDigestEntry>,
    supporting_digests: Vec<RepoDigestEntry>,
    existing_procedures: Vec<ExistingProcedureEntry>,
}

fn select_focused_cluster(
    new_batch: &[RepoDigestEntry],
    history: &[RepoDigestEntry],
    existing: &[ExistingProcedureEntry],
    mode: evertrace_domain::config::ProcedureDistillationMode,
    digest_vecs: &BTreeMap<String, Vec<f32>>,
    existing_vecs: &BTreeMap<String, Vec<f32>>,
) -> Option<FocusedDistillationCluster> {
    use evertrace_domain::config::ProcedureDistillationMode;
    if new_batch.is_empty() || mode == ProcedureDistillationMode::Off {
        return None;
    }
    // 1. Prefer routing new digests that match an existing (or seeded) procedure.
    let mut matched_new = BTreeSet::new();
    let mut matched_existing = BTreeSet::new();
    for (ni, entry) in new_batch.iter().enumerate() {
        let nvec = digest_vecs
            .get(&entry.digest_id.to_string())
            .map(Vec::as_slice);
        for (ei, proc_entry) in existing.iter().enumerate() {
            let evec = existing_vecs
                .get(&proc_entry.candidate_id)
                .map(Vec::as_slice);
            let (sim, thresh) =
                pair_topic_similarity(&entry.features, &proc_entry.features, nvec, evec);
            if sim >= thresh {
                matched_new.insert(ni);
                matched_existing.insert(ei);
            }
        }
    }
    if !matched_new.is_empty() {
        let focused_new: Vec<RepoDigestEntry> = matched_new
            .into_iter()
            .map(|i| new_batch[i].clone())
            .collect();
        let focused_existing: Vec<ExistingProcedureEntry> = matched_existing
            .into_iter()
            .map(|i| existing[i].clone())
            .collect();
        let mut features = BTreeSet::new();
        for e in &focused_new {
            features.extend(e.features.iter().cloned());
        }
        let supporting = select_supporting_digests(history.to_vec(), &focused_existing, &features);
        return Some(FocusedDistillationCluster {
            new_digests: focused_new,
            supporting_digests: supporting,
            existing_procedures: select_existing_for_prompt(focused_existing, &features),
        });
    }
    if mode == ProcedureDistillationMode::SeededOnly {
        return None;
    }

    // 2. Build connected topic clusters over new_batch + recent history; require >=2 cohesive
    // digests with at least one from new_batch and at least one non-failure digest.
    let mut pool: Vec<(bool, &RepoDigestEntry)> = new_batch.iter().map(|e| (true, e)).collect();
    let hist_start = history.len().saturating_sub(MAX_CLUSTER_HISTORY_DIGESTS);
    for e in &history[hist_start..] {
        pool.push((false, e));
    }
    let n = pool.len();
    let mut visited = vec![false; n];
    let mut best: Option<(usize, usize, Vec<usize>)> = None;
    for start in 0..new_batch.len() {
        if visited[start] {
            continue;
        }
        let mut queue = vec![start];
        visited[start] = true;
        let mut comp = Vec::new();
        while let Some(u) = queue.pop() {
            comp.push(u);
            let u_vec = digest_vecs
                .get(&pool[u].1.digest_id.to_string())
                .map(Vec::as_slice);
            for v in 0..n {
                if visited[v] {
                    continue;
                }
                let v_vec = digest_vecs
                    .get(&pool[v].1.digest_id.to_string())
                    .map(Vec::as_slice);
                let (sim, thresh) =
                    pair_topic_similarity(&pool[u].1.features, &pool[v].1.features, u_vec, v_vec);
                if sim >= thresh {
                    visited[v] = true;
                    queue.push(v);
                }
            }
        }
        let has_success = comp.iter().any(|&i| !pool[i].1.is_failure_only);
        if comp.len() >= MIN_CORROBORATING_DIGESTS_FOR_ADD && has_success {
            let new_count = comp.iter().filter(|&&i| pool[i].0).count();
            let key = (comp.len(), new_count);
            if best.as_ref().is_none_or(|b| key > (b.0, b.1)) {
                best = Some((key.0, key.1, comp));
            }
        }
    }
    let (_, _, mut comp) = best?;
    comp.sort_by_key(|&i| pool[i].1.seq);
    let focused_new: Vec<RepoDigestEntry> = comp
        .iter()
        .filter(|&&i| pool[i].0)
        .map(|&i| pool[i].1.clone())
        .take(MAX_BATCH_DIGESTS)
        .collect();
    let focused_support: Vec<RepoDigestEntry> = comp
        .iter()
        .filter(|&&i| !pool[i].0)
        .map(|&i| pool[i].1.clone())
        .take(MAX_SUPPORTING_DIGESTS)
        .collect();
    if focused_new.is_empty() {
        return None;
    }
    let mut features = BTreeSet::new();
    for e in focused_new.iter().chain(&focused_support) {
        features.extend(e.features.iter().cloned());
    }
    Some(FocusedDistillationCluster {
        new_digests: focused_new,
        supporting_digests: focused_support,
        existing_procedures: select_existing_for_prompt(existing.to_vec(), &features),
    })
}

async fn embed_distillation_texts(
    embedding: &evertrace_domain::config::EmbeddingConfig,
    new_batch: &[RepoDigestEntry],
    history: &[RepoDigestEntry],
    existing: &[ExistingProcedureEntry],
) -> (BTreeMap<String, Vec<f32>>, BTreeMap<String, Vec<f32>>) {
    if !embedding.enabled {
        return (BTreeMap::new(), BTreeMap::new());
    }
    let Ok(provider) = crate::provider::EmbeddingProvider::new(embedding) else {
        return (BTreeMap::new(), BTreeMap::new());
    };
    let batch_cap = usize::from(provider.batch_size()).max(1);
    let hist_start = history.len().saturating_sub(MAX_CLUSTER_HISTORY_DIGESTS);
    let mut items: Vec<(bool, String, String)> = Vec::new();
    for e in new_batch.iter().chain(&history[hist_start..]) {
        items.push((
            true,
            e.digest_id.to_string(),
            digest_search_text(&e.episode, &e.digest),
        ));
    }
    for p in existing.iter().take(MAX_EXISTING_PROCEDURES) {
        items.push((
            false,
            p.candidate_id.clone(),
            format!("{} {}", p.draft.title, p.draft.summary),
        ));
    }
    let mut digest_vecs = BTreeMap::new();
    let mut existing_vecs = BTreeMap::new();
    let budget = provider.timeout().min(Duration::from_secs(6));
    for chunk in items.chunks(batch_cap) {
        let texts: Vec<String> = chunk.iter().map(|(_, _, t)| t.clone()).collect();
        let Ok(Ok(vecs)) = tokio::time::timeout(budget, provider.embed(&texts)).await else {
            break;
        };
        for ((is_digest, id, _), vec) in chunk.iter().zip(vecs) {
            if *is_digest {
                digest_vecs.insert(id.clone(), vec);
            } else {
                existing_vecs.insert(id.clone(), vec);
            }
        }
    }
    (digest_vecs, existing_vecs)
}

pub(crate) async fn execute<F, Fut>(
    writer: &crate::WriterHandle,
    planner: &SynthesisPlanner,
    mode: evertrace_domain::config::ProcedureDistillationMode,
    embedding: &evertrace_domain::config::EmbeddingConfig,
    current: CurrentFacts,
    job: &DurableJob,
    occurred_at_us: i64,
    admission: F,
) -> Result<super::asset_extraction::AssetExtractionOutcome, crate::semantic::SemanticServiceError>
where
    F: Fn(Vec<String>) -> Fut + Sync,
    Fut: std::future::Future<Output = Result<(), ProviderError>> + Send,
{
    let (repo_id, raw_new_batch, history) = select_batch_and_history(&current, job)
        .ok_or(crate::semantic::SemanticServiceError::BaseConflict)?;

    let pre_view = SemanticCurrentView::from_rows(current.frontier(), current.other_rows())?;
    let pre_usage =
        ProcedureUsageCurrentView::from_promotion_rows(current.frontier(), current.other_rows())?;
    let all_existing = collect_existing_procedures(&current, &pre_view, Some(&pre_usage), repo_id);
    let (digest_vecs, existing_vecs) =
        embed_distillation_texts(embedding, &raw_new_batch, &history, &all_existing).await;
    let scope = EventScope::default();

    let Some(cluster) = select_focused_cluster(
        &raw_new_batch,
        &history,
        &all_existing,
        mode,
        &digest_vecs,
        &existing_vecs,
    ) else {
        // Isolated unrelated digests: advance watermark with zero LLM cost.
        let mut terminal = job.clone();
        terminal.state = JobStatus::Succeeded;
        terminal.lease_until_us = None;
        terminal.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Succeeded,
            reason: JobTerminalReason::Completed,
            result_ref: Some(format!("{repo_id}:0")),
        }));
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![system_event(
                occurred_at_us,
                &scope,
                job.config_hash,
                KIND,
                JournalPayload::JobState(terminal),
            )],
        )
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
        return Ok(super::asset_extraction::AssetExtractionOutcome {
            command,
            input_tokens: 0,
            output_tokens: 0,
            calls: 0,
            wall_time_us: 0,
            corroborated_atoms: Vec::new(),
            corroborated_proposals: Vec::new(),
        });
    };

    let new_batch = cluster.new_digests;
    let supporting = cluster.supporting_digests;
    let existing_for_prompt = cluster.existing_procedures;

    let latest_episode_time_us = new_batch
        .iter()
        .map(|entry| episode_event_time_us(&current, &entry.digest, occurred_at_us))
        .max()
        .unwrap_or(occurred_at_us);

    let all_source_refs = collect_source_refs(new_batch.iter().chain(supporting.iter()));

    let repository_name = repository_display_name(&current, repo_id);
    let input = ProcedureDistillationInput {
        repository_name,
        latest_episode_time_us,
        existing_procedures: existing_for_prompt
            .iter()
            .map(|entry| entry.to_prompt_existing(latest_episode_time_us))
            .collect(),
        new_digests: new_batch
            .iter()
            .map(RepoDigestEntry::to_prompt_digest)
            .collect(),
        supporting_digests: supporting
            .iter()
            .map(RepoDigestEntry::to_prompt_digest)
            .collect(),
    };
    drop(current);

    let Some(provider) = planner.provider.as_ref() else {
        return Err(crate::semantic::SemanticServiceError::InvalidInput);
    };
    let check_all = || check_refs_chunked(&all_source_refs, &admission);
    let max_out = job
        .budget
        .max_output_tokens
        .unwrap_or(DISTILLATION_MAX_OUTPUT_TOKENS);
    let outcome = provider
        .distill_procedures(&input, max_out, &check_all)
        .await
        .map_err(|err| {
            tracing::warn!(
                target: "evertrace_lifecycle",
                repo = %repo_id,
                error = ?err,
                "procedure distillation provider call failed"
            );
            match err {
                ProviderError::Schema => crate::semantic::SemanticServiceError::InvalidInput,
                _ => crate::semantic::SemanticServiceError::BaseConflict,
            }
        })?;

    check_refs_chunked(&all_source_refs, &admission)
        .await
        .map_err(|_| crate::semantic::SemanticServiceError::BaseConflict)?;

    let (mut events, applied, corroborated_proposals) = if outcome.output.ops.is_empty()
        || mode == evertrace_domain::config::ProcedureDistillationMode::Off
    {
        (Vec::new(), 0, Vec::new())
    } else {
        let filtered_ops: Vec<_> =
            if mode == evertrace_domain::config::ProcedureDistillationMode::SeededOnly {
                outcome
                    .output
                    .ops
                    .into_iter()
                    .filter(|op| op.action != ProcedureDistillationAction::Add)
                    .collect()
            } else {
                outcome.output.ops
            };
        let fresh = writer
            .project_current(true)
            .await
            .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;
        let view = SemanticCurrentView::from_rows(fresh.frontier(), fresh.other_rows())?;
        let existing_map: BTreeMap<String, ExistingProcedureEntry> =
            collect_existing_procedures(&fresh, &view, None, repo_id)
                .into_iter()
                .map(|entry| (entry.candidate_id.clone(), entry))
                .collect();
        let digest_map: BTreeMap<String, &RepoDigestEntry> = new_batch
            .iter()
            .chain(supporting.iter())
            .map(|entry| (entry.digest_id.to_string(), entry))
            .collect();
        let new_digest_ids: Vec<String> = new_batch
            .iter()
            .map(|entry| entry.digest_id.to_string())
            .collect();
        let candidate_refs: Vec<String> = filtered_ops
            .iter()
            .flat_map(|op| {
                collect_op_candidate_refs(op, &existing_map, &digest_map, &new_digest_ids)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if candidate_refs.is_empty() {
            (Vec::new(), 0, Vec::new())
        } else if candidate_refs.len() <= 256 {
            let deletion_admission =
                ObjectDeletionCandidateAdmissionView::for_candidate_refs_current(
                    &fresh,
                    &candidate_refs,
                )?;
            let ctx = EmitCtx {
                view: &view,
                deletion_admission: &deletion_admission,
                scope: &scope,
                config_hash: job.config_hash,
                occurred_at_us,
                algorithm_revision: KIND,
                evidence_digests: Vec::new(),
            };
            apply_distillation_ops(
                &ctx,
                repo_id,
                filtered_ops,
                &existing_map,
                &digest_map,
                &new_digest_ids,
                latest_episode_time_us,
            )
        } else {
            let mut events = Vec::new();
            let mut applied = 0_usize;
            let mut used_targets = BTreeSet::new();
            let mut corroborated = Vec::new();
            for op in filtered_ops {
                let op_refs: Vec<String> =
                    collect_op_candidate_refs(&op, &existing_map, &digest_map, &new_digest_ids)
                        .into_iter()
                        .collect();
                if op_refs.is_empty() || op_refs.len() > 256 {
                    continue;
                }
                let deletion_admission =
                    ObjectDeletionCandidateAdmissionView::for_candidate_refs_current(
                        &fresh, &op_refs,
                    )?;
                let ctx = EmitCtx {
                    view: &view,
                    deletion_admission: &deletion_admission,
                    scope: &scope,
                    config_hash: job.config_hash,
                    occurred_at_us,
                    algorithm_revision: KIND,
                    evidence_digests: Vec::new(),
                };
                let (mut op_events, op_applied) = apply_distillation_ops_with_targets(
                    &ctx,
                    repo_id,
                    vec![op],
                    &existing_map,
                    &digest_map,
                    &new_digest_ids,
                    latest_episode_time_us,
                    &mut used_targets,
                    &mut corroborated,
                );
                events.append(&mut op_events);
                applied += op_applied;
            }
            (events, applied, corroborated)
        }
    };

    let mut terminal = job.clone();
    terminal.state = JobStatus::Succeeded;
    terminal.lease_until_us = None;
    terminal.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Succeeded,
        reason: JobTerminalReason::Completed,
        result_ref: Some(format!("{repo_id}:{applied}")),
    }));
    events.push(system_event(
        occurred_at_us,
        &scope,
        job.config_hash,
        KIND,
        JournalPayload::JobState(terminal),
    ));

    let command = JournalCommand::new(CommandId::new_v7(), events)
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
    Ok(super::asset_extraction::AssetExtractionOutcome {
        command,
        input_tokens: outcome.input_tokens,
        output_tokens: outcome.output_tokens,
        calls: 1,
        wall_time_us: outcome.wall_time_us,
        corroborated_atoms: Vec::new(),
        corroborated_proposals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::ProviderProcedureContent;
    use evertrace_domain::{
        ids::{RevisionProposalId, TaskId, WorkEpisodeId, WorkstreamId},
        procedure::{ProcedureActions, ProcedureDone, ProcedureKind, ProcedureWhen},
        revision::RevisionId,
        semantic::{
            ConstraintExpr, ConstraintField, ConstraintValue, SemanticCompleteness,
            SemanticDigestApplication, SemanticDigestStatus, SemanticDigestTrigger,
        },
        work::{
            BoundaryStatus, CaptureSummary, EpisodeLifecycle, PendingDeltaStats, PhaseContract,
            PhaseKind,
        },
    };

    fn sample_entry(
        repo: RepositoryId,
        seq: u64,
        score: u8,
        obs: &str,
        label: &str,
    ) -> RepoDigestEntry {
        let ep = WorkEpisode {
            episode_id: WorkEpisodeId::new_v7(),
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id: TaskId::new_v7(),
            workstream_id: WorkstreamId::new_v7(),
            repository_instance_id: Some(repo),
            worktree_instance_id: None,
            phase_contract: PhaseContract {
                local_goal: label.into(),
                phase_kind: PhaseKind::Verify,
                phase_label: label.into(),
                primary_targets: Vec::new(),
                entry_conditions: Vec::new(),
                acceptance_boundary: "verified".into(),
                expected_state_transition: "done".into(),
            },
            lifecycle_status: EpisodeLifecycle::Closed,
            boundary_status: BoundaryStatus::Confirmed,
            source_watermark: seq,
            semantic_watermark: seq,
            confirmation_watermark: seq,
            capture_watermark: seq,
            entry_worktree_snapshot_id: None,
            exit_worktree_snapshot_id: None,
            session_ids: vec!["s1".into()],
            execution_lane_ids: Vec::new(),
            attempt_ids: Vec::new(),
            competing_attempt_group_ids: Vec::new(),
            operation_burst_refs: Vec::new(),
            worktree_transition_refs: Vec::new(),
            failed_attempt_ids: Vec::new(),
            interrupted_attempt_ids: Vec::new(),
            returned_but_unselected_attempt_ids: Vec::new(),
            selected_attempt_ids: Vec::new(),
            failure_refs: Vec::new(),
            interruption_refs: Vec::new(),
            completed_outcome_refs: Vec::new(),
            selected_outcome_refs: Vec::new(),
            verification_refs: Vec::new(),
            open_loops: Vec::new(),
            checkpoint_refs: Vec::new(),
            capture_receipt_revision_ids: Vec::new(),
            capture_gap_refs: Vec::new(),
            capture_outage_refs: Vec::new(),
            pending_delta_stats: PendingDeltaStats::default(),
            pending_semantic_delta: None,
            boundary_candidate: None,
            capture_summary: CaptureSummary::default(),
            segmentation_correction_refs: Vec::new(),
            work_artifact_refs: Vec::new(),
            semantic_digest_refs: Vec::new(),
            source_observation_refs: Vec::new(),
        };
        let digest_id = SemanticDigestId::new_v7();
        let digest = SemanticDigest {
            semantic_digest_id: digest_id,
            episode_id: Some(ep.episode_id),
            episode_revision_id: Some(ep.revision_id),
            task_id: Some(ep.task_id),
            repository_id: Some(repo),
            worktree_id: None,
            from_watermark: 0,
            to_watermark: seq,
            episode_source_watermark: Some(seq),
            episode_confirmation_watermark: Some(seq),
            trigger: SemanticDigestTrigger::EpisodeFinalization,
            status: SemanticDigestStatus::LlmEnriched,
            selected_direct_refs: vec![obs.into()],
            application: SemanticDigestApplication {
                decision_delta: Vec::new(),
                failed_routes: Vec::new(),
                outcome_delta: Vec::new(),
                open_loops: Vec::new(),
                resolved_items: Vec::new(),
                progress_delta: Vec::new(),
                omissions: Vec::new(),
                candidates: Vec::new(),
                completeness: SemanticCompleteness::Complete,
                approach: Some(format!("1. Executed {label}")),
                key_insight: Some(format!("Insight for {label}")),
                outcome_score: Some(score),
                has_exploration: Some(true),
                has_user_correction: Some(false),
            },
            model_id: "test-model".into(),
            prompt_hash: [1; 32],
            schema_version: 1,
            algorithm_revision: evertrace_store::SEMANTIC_SYNTHESIS_JOB_KIND.into(),
            effective_config_hash: [2; 32],
            job_fingerprint: [3; 32],
            created_at_us: 10_000,
            source_target: None,
        };
        let features = feature_set(&digest_search_text(&ep, &digest));
        let is_failure_only = is_failure_only_digest(&digest);
        RepoDigestEntry {
            digest_id,
            seq,
            episode: ep,
            digest,
            is_failure_only,
            features,
        }
    }

    fn sample_procedure_content(title: &str) -> ProviderProcedureContent {
        let eq = |field, val: &str| ConstraintExpr::Eq {
            field,
            value: ConstraintValue::Text(val.into()),
        };
        ProviderProcedureContent {
            title: title.into(),
            summary: "Rebuild signed artifacts in a staging dir and verify before swap.".into(),
            procedure_kind: ProcedureKind::Guardrail,
            when: ProcedureWhen {
                goals: vec!["update signed release outputs".into()],
                targets: vec!["artifact directory".into()],
                signals: vec!["existing signed output needs edit".into()],
                stage: "deliver".into(),
                requires: vec!["verification assertions".into()],
                excludes: vec!["in-place edits".into()],
            },
            applicability_expr: eq(ConstraintField::PhaseKind, "deliver"),
            avoid_expr: eq(ConstraintField::VerifierState, "failed"),
            completion_expr: eq(ConstraintField::VerifierState, "passed"),
            stage_alignment: None,
            actions: ProcedureActions {
                stages: vec![
                    "Rebuild artifacts in a staging directory".into(),
                    "Run invariant assertions".into(),
                    "Swap verified files atomically".into(),
                ],
                branches: Vec::new(),
                avoid: vec!["Overwrite signed files in place".into()],
            },
            done: ProcedureDone {
                success: vec!["All assertions pass and hashes updated".into()],
                abort: vec!["Any assertion fails".into()],
                verify: vec!["Recompute file sha256".into()],
            },
            pitfalls: vec!["Editing final outputs in place leaves partial corruption".into()],
        }
    }

    #[test]
    fn distillation_ops_enforce_multi_digest_gate_and_pending_update_time_guard() {
        let repo = RepositoryId::new_v7();
        let e1 = sample_entry(repo, 10, 85, "obs:0001", "Staging swap A");
        let e2 = sample_entry(repo, 11, 88, "obs:0002", "Staging swap B");
        let e_fail = sample_entry(repo, 12, 30, "obs:0003", "Failed attempt C");
        let e_fail2 = sample_entry(repo, 13, 25, "obs:0004", "Failed attempt D");

        let digest_map: BTreeMap<String, &RepoDigestEntry> = [
            (e1.digest_id.to_string(), &e1),
            (e2.digest_id.to_string(), &e2),
            (e_fail.digest_id.to_string(), &e_fail),
            (e_fail2.digest_id.to_string(), &e_fail2),
        ]
        .into_iter()
        .collect();
        let new_ids = vec![e1.digest_id.to_string(), e2.digest_id.to_string()];

        let view = SemanticCurrentView::default();
        let admission = ObjectDeletionCandidateAdmissionView::from_rows(&[]).unwrap();
        let scope = EventScope::default();
        let ctx = EmitCtx {
            view: &view,
            deletion_admission: &admission,
            scope: &scope,
            config_hash: [9; 32],
            occurred_at_us: 20_000,
            algorithm_revision: KIND,
            evidence_digests: Vec::new(),
        };

        // Single digest add must be rejected by code hard gate.
        let single_op = ProcedureDistillationOp {
            action: ProcedureDistillationAction::Add,
            target_id: None,
            supporting_digests: vec![e1.digest_id.to_string()],
            supporting_refs: vec!["obs:0001".into()],
            procedure: Some(Box::new(sample_procedure_content("One-off SOP"))),
            patch_ops: Vec::new(),
            reason: None,
        };
        let (ev, count, _) = apply_distillation_ops(
            &ctx,
            repo,
            vec![single_op],
            &BTreeMap::new(),
            &digest_map,
            &new_ids,
            20_000,
        );
        assert_eq!(count, 0);
        assert!(ev.is_empty());

        // Failure-only digests (even >= 2) must not create a new procedure.
        let fail_only_op = ProcedureDistillationOp {
            action: ProcedureDistillationAction::Add,
            target_id: None,
            supporting_digests: vec![e_fail.digest_id.to_string(), e_fail2.digest_id.to_string()],
            supporting_refs: vec!["obs:0003".into(), "obs:0004".into()],
            procedure: Some(Box::new(sample_procedure_content("Unverified SOP"))),
            patch_ops: Vec::new(),
            reason: None,
        };
        let (ev, count, _) = apply_distillation_ops(
            &ctx,
            repo,
            vec![fail_only_op],
            &BTreeMap::new(),
            &digest_map,
            &new_ids,
            20_000,
        );
        assert_eq!(count, 0);
        assert!(ev.is_empty());

        // Two corroborating digests with >= 1 success create a Repository-scoped procedure.
        let good_add = ProcedureDistillationOp {
            action: ProcedureDistillationAction::Add,
            target_id: None,
            supporting_digests: vec![e1.digest_id.to_string(), e2.digest_id.to_string()],
            supporting_refs: vec!["obs:0001".into(), "obs:0002".into()],
            procedure: Some(Box::new(sample_procedure_content(
                "Safe Staging Artifact Replacement",
            ))),
            patch_ops: Vec::new(),
            reason: Some("Recurring pattern".into()),
        };
        let (ev, count, _) = apply_distillation_ops(
            &ctx,
            repo,
            vec![good_add],
            &BTreeMap::new(),
            &digest_map,
            &new_ids,
            20_000,
        );
        assert_eq!(count, 1);
        assert_eq!(ev.len(), 1);
        let JournalPayload::RevisionProposalRecorded(created) = &ev[0].payload else {
            panic!("expected RevisionProposalRecorded");
        };
        assert_eq!(created.evidence_refs.len(), 2);
        let ProposalPayload::Procedure(pl) = &created.payload else {
            panic!("expected Procedure payload");
        };
        assert_eq!(
            pl.draft().unwrap().scope,
            ProcedureScope::Repository {
                repository_id: repo,
            }
        );

        // Update on pending proposal respects time-order guard and merges new digest evidence.
        let mut existing = (**created).clone();
        existing.proposal_id = RevisionProposalId::new_v7();
        existing.created_at_us = 15_000;
        let mut view2 = SemanticCurrentView::default();
        view2
            .proposals
            .insert(existing.proposal_id, existing.clone());
        let existing_entry = ExistingProcedureEntry {
            candidate_id: existing.proposal_id.to_string(),
            source: "pending_proposal",
            draft: pl.draft().unwrap().clone(),
            evidence_refs: existing.evidence_refs.clone(),
            created_at_us: existing.created_at_us,
            features: procedure_features(pl.draft().unwrap()),
            usage: None,
            target: ExistingProcedureTarget::Pending(Box::new(existing.clone())),
        };
        let existing_map: BTreeMap<String, ExistingProcedureEntry> =
            [(existing_entry.candidate_id.clone(), existing_entry)]
                .into_iter()
                .collect();
        let ctx2 = EmitCtx {
            view: &view2,
            deletion_admission: &admission,
            scope: &scope,
            config_hash: [9; 32],
            occurred_at_us: 25_000,
            algorithm_revision: KIND,
            evidence_digests: Vec::new(),
        };

        let update_op = ProcedureDistillationOp {
            action: ProcedureDistillationAction::Update,
            target_id: Some(existing.proposal_id.to_string()),
            supporting_digests: vec![e_fail.digest_id.to_string()],
            supporting_refs: vec!["obs:0003".into()],
            procedure: Some(Box::new(sample_procedure_content(
                "Safe Staging Artifact Replacement (with Pitfall)",
            ))),
            patch_ops: Vec::new(),
            reason: Some("Added pitfall".into()),
        };
        // Older batch time (< 15_000) must be blocked.
        let (blocked_ev, blocked_cnt, _) = apply_distillation_ops(
            &ctx2,
            repo,
            vec![update_op.clone()],
            &existing_map,
            &digest_map,
            &new_ids,
            10_000,
        );
        assert_eq!(blocked_cnt, 0);
        assert!(blocked_ev.is_empty());

        // Newer batch time (>= 15_000) updates in place and accumulates evidence.
        let (upd_ev, upd_cnt, corroborated) = apply_distillation_ops(
            &ctx2,
            repo,
            vec![update_op],
            &existing_map,
            &digest_map,
            &new_ids,
            25_000,
        );
        assert_eq!(upd_cnt, 1);
        assert_eq!(corroborated.len(), 1);
        let JournalPayload::RevisionProposalRecorded(updated) = &upd_ev[0].payload else {
            panic!("expected updated RevisionProposalRecorded");
        };
        assert_eq!(updated.proposal_id, existing.proposal_id);
        assert_eq!(
            updated.review_reason.as_deref(),
            Some("procedure_distillation_v1")
        );
        assert!(
            updated
                .evidence_refs
                .contains(&e_fail.digest_id.to_string())
        );
        assert_eq!(updated.evidence_refs.len(), 3);
    }

    #[test]
    fn plan_jobs_enforces_initial_and_incremental_thresholds_with_watermark_cursor() {
        use evertrace_domain::config::LlmConfig;
        use evertrace_store::{ObjectFamily, ObjectRow, ObjectRowClass, ProjectionSnapshot};

        let repo = RepositoryId::new_v7();
        let cfg_hash = [5; 32];
        let llm = LlmConfig {
            enabled: true,
            model: "test-model".into(),
            api_key_env: "PATH".into(),
            ..LlmConfig::default()
        };
        let planner = SynthesisPlanner::new(llm);

        let make_rows = |entries: &[RepoDigestEntry], extra: Vec<ObjectRow>| {
            let mut rows = Vec::new();
            for entry in entries {
                let mut ep = entry.episode.clone();
                ep.semantic_digest_refs = vec![entry.digest_id.to_string()];
                rows.push(ObjectRow {
                    row_id: format!("object:work_episode:{}", ep.revision_id),
                    row_class: Some(ObjectRowClass::Object),
                    object_family: Some(ObjectFamily::Work),
                    object_kind: Some("work_episode".into()),
                    object_id: Some(ep.episode_id.to_string()),
                    current_revision_id: Some(ep.revision_id.to_string()),
                    repository_id: Some(repo.to_string()),
                    task_id: Some(ep.task_id.to_string()),
                    workstream_id: Some(ep.workstream_id.to_string()),
                    source_event_seq: entry.seq,
                    projection_generation: 1,
                    payload_json: Some(
                        serde_json::to_string(&JournalPayload::WorkEpisodeRecorded(Box::new(ep)))
                            .unwrap()
                            .into(),
                    ),
                    ..ObjectRow::default()
                });
                rows.push(ObjectRow {
                    row_id: format!("object:semantic_digest:{}", entry.digest_id),
                    row_class: Some(ObjectRowClass::Object),
                    object_family: Some(ObjectFamily::Work),
                    object_kind: Some("semantic_digest".into()),
                    object_id: Some(entry.digest_id.to_string()),
                    current_revision_id: Some(entry.digest_id.to_string()),
                    repository_id: Some(repo.to_string()),
                    task_id: Some(entry.episode.task_id.to_string()),
                    workstream_id: Some(entry.episode.workstream_id.to_string()),
                    source_event_seq: entry.seq,
                    projection_generation: 1,
                    payload_json: Some(
                        serde_json::to_string(&JournalPayload::SemanticDigestRecorded(Box::new(
                            entry.digest.clone(),
                        )))
                        .unwrap()
                        .into(),
                    ),
                    ..ObjectRow::default()
                });
            }
            rows.extend(extra);
            let frontier = rows.iter().map(|r| r.source_event_seq).max().unwrap_or(1);
            CurrentFacts::try_from(ProjectionSnapshot { frontier, rows }).unwrap()
        };

        let e1 = sample_entry(repo, 10, 80, "obs:1", "Run A");
        let e2 = sample_entry(repo, 11, 82, "obs:2", "Run B");
        let e3 = sample_entry(repo, 12, 35, "obs:3", "Run C fail");
        let e4 = sample_entry(repo, 13, 85, "obs:4", "Run D");
        let e5 = sample_entry(repo, 14, 90, "obs:5", "Run E");

        // Only 2 digests (< MIN_NEW_DIGESTS_INITIAL=3): should not plan.
        let snap2 = make_rows(&[e1.clone(), e2.clone()], Vec::new());
        let view_empty =
            RuntimeSchedulerView::from_rows(snap2.frontier(), snap2.other_rows()).unwrap();
        let jobs = plan_jobs(
            &snap2,
            &view_empty,
            &planner,
            evertrace_domain::config::ProcedureDistillationMode::ClusteredAuto,
            cfg_hash,
            Duration::from_secs(60),
            4,
        )
        .unwrap();
        assert!(jobs.is_empty());

        // 3 digests with >=2 successes: plans 1 job with watermark=12.
        let snap3 = make_rows(&[e1.clone(), e2.clone(), e3.clone()], Vec::new());
        let view3 = RuntimeSchedulerView::from_rows(snap3.frontier(), snap3.other_rows()).unwrap();
        let jobs3 = plan_jobs(
            &snap3,
            &view3,
            &planner,
            evertrace_domain::config::ProcedureDistillationMode::ClusteredAuto,
            cfg_hash,
            Duration::from_secs(60),
            4,
        )
        .unwrap();
        assert_eq!(jobs3.len(), 1);
        assert_eq!(jobs3[0].target_revision, repo.to_string());
        assert_eq!(jobs3[0].target_watermark, 12);

        // Once that job succeeds and a pending procedure exists, 2 new digests (seq 13, 14)
        // satisfy the incremental threshold (>=2) and advance watermark to 14.
        let mut done_job = jobs3[0].clone();
        done_job.state = JobStatus::Succeeded;
        done_job.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Succeeded,
            reason: JobTerminalReason::Completed,
            result_ref: Some(format!("{repo}:1")),
        }));
        let existing_proc = {
            let mut draft = ProcedureDraft {
                scope: ProcedureScope::Repository {
                    repository_id: repo,
                },
                title: "Existing".into(),
                summary: "Existing summary".into(),
                kind: ProcedureKind::Guardrail,
                when: sample_procedure_content("Existing").when,
                condition_ir_version: 1,
                applicability_expr: sample_procedure_content("Existing").applicability_expr,
                avoid_expr: sample_procedure_content("Existing").avoid_expr,
                completion_expr: sample_procedure_content("Existing").completion_expr,
                stage_alignment: None,
                actions: sample_procedure_content("Existing").actions,
                done: sample_procedure_content("Existing").done,
                pitfalls: Vec::new(),
                evidence_refs: vec!["obs:1".into()],
                support_revision_refs: Vec::new(),
            };
            normalize_procedure_draft(&mut draft);
            let mut proposal = RevisionProposal {
                proposal_id: RevisionProposalId::new_v7(),
                proposal_revision_id: RevisionId::new_v7(),
                parent_proposal_revision_id: None,
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft,
                })),
                evidence_refs: vec![e1.digest_id.to_string(), e2.digest_id.to_string()],
                source_cohort_refs: vec!["obs:1".into()],
                source_cohort_hash: [0; 32],
                fingerprint: [0; 32],
                eligibility: evertrace_domain::semantic::ProposalEligibility::ManualRequired,
                status: ProposalStatus::Pending,
                waiting_on: Vec::new(),
                review_reason: Some(KIND.into()),
                created_by: evertrace_domain::semantic::ProposalCreatedBy::Agent,
                acceptance: None,
                created_at_us: 15_000,
                reviewed_at_us: None,
            };
            proposal.source_cohort_hash = proposal.recompute_source_cohort_hash().unwrap();
            proposal.fingerprint = proposal.recompute_fingerprint().unwrap();
            proposal
        };
        let extra_rows = vec![
            ObjectRow {
                row_id: format!("runtime:job:{}", done_job.job_id),
                row_class: Some(ObjectRowClass::Runtime),
                source_event_seq: 15,
                projection_generation: 1,
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::JobState(done_job))
                        .unwrap()
                        .into(),
                ),
                ..ObjectRow::default()
            },
            ObjectRow {
                row_id: format!(
                    "object:revision_proposal:{}",
                    existing_proc.proposal_revision_id
                ),
                row_class: Some(ObjectRowClass::Object),
                object_family: Some(ObjectFamily::RevisionProposal),
                object_kind: Some("revision_proposal_revision".into()),
                object_id: Some(existing_proc.proposal_id.to_string()),
                current_revision_id: Some(existing_proc.proposal_revision_id.to_string()),
                repository_id: Some(repo.to_string()),
                source_event_seq: 16,
                projection_generation: 1,
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::RevisionProposalRecorded(Box::new(
                        existing_proc,
                    )))
                    .unwrap()
                    .into(),
                ),
                ..ObjectRow::default()
            },
        ];
        let snap5 = make_rows(&[e1, e2, e3, e4, e5], extra_rows);
        let view5 = RuntimeSchedulerView::from_rows(snap5.frontier(), snap5.other_rows()).unwrap();
        let jobs5 = plan_jobs(
            &snap5,
            &view5,
            &planner,
            evertrace_domain::config::ProcedureDistillationMode::ClusteredAuto,
            cfg_hash,
            Duration::from_secs(60),
            4,
        )
        .unwrap();
        assert_eq!(jobs5.len(), 1);
        assert_eq!(jobs5[0].target_watermark, 14);

        // Off mode plans nothing even when digests are eligible; SeededOnly skips repos with no
        // existing procedure (snap3) but still plans incremental updates when one exists (snap5).
        assert!(
            plan_jobs(
                &snap5,
                &view5,
                &planner,
                evertrace_domain::config::ProcedureDistillationMode::Off,
                cfg_hash,
                Duration::from_secs(60),
                4,
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            plan_jobs(
                &snap3,
                &view3,
                &planner,
                evertrace_domain::config::ProcedureDistillationMode::SeededOnly,
                cfg_hash,
                Duration::from_secs(60),
                4,
            )
            .unwrap()
            .is_empty()
        );
        assert_eq!(
            plan_jobs(
                &snap5,
                &view5,
                &planner,
                evertrace_domain::config::ProcedureDistillationMode::SeededOnly,
                cfg_hash,
                Duration::from_secs(60),
                4,
            )
            .unwrap()
            .len(),
            1
        );
    }

    #[test]
    fn collect_op_candidate_refs_stays_bounded_when_digests_exceed_256_refs() {
        let repo = RepositoryId::new_v7();
        let mut e1 = sample_entry(repo, 10, 80, "obs:0", "Large batch A");
        let mut e2 = sample_entry(repo, 11, 85, "obs:200", "Large batch B");
        e1.digest.selected_direct_refs = (0..180).map(|i| format!("obs:{i}")).collect();
        e2.digest.selected_direct_refs = (180..360).map(|i| format!("obs:{i}")).collect();
        let all_refs = collect_source_refs([&e1, &e2]);
        assert_eq!(all_refs.len(), 360);

        let digest_map = BTreeMap::from([
            (e1.digest_id.to_string(), &e1),
            (e2.digest_id.to_string(), &e2),
        ]);
        let op = ProcedureDistillationOp {
            action: ProcedureDistillationAction::Add,
            target_id: None,
            supporting_digests: vec![e1.digest_id.to_string(), e2.digest_id.to_string()],
            supporting_refs: vec!["obs:5".into(), "obs:250".into()],
            procedure: Some(Box::new(sample_procedure_content("Bounded refs"))),
            patch_ops: Vec::new(),
            reason: None,
        };
        let refs = collect_op_candidate_refs(&op, &BTreeMap::new(), &digest_map, &[]);
        assert_eq!(refs.len(), 2);
        assert!(refs.contains("obs:5") && refs.contains("obs:250"));

        let fallback_op = ProcedureDistillationOp {
            supporting_refs: Vec::new(),
            ..op
        };
        let fallback_refs =
            collect_op_candidate_refs(&fallback_op, &BTreeMap::new(), &digest_map, &[]);
        assert!(!fallback_refs.is_empty() && fallback_refs.len() <= MAX_PROPOSAL_SOURCE_REFS);
    }

    #[test]
    fn topic_clustering_skips_unrelated_digests_and_isolates_cohesive_topic() {
        let repo = RepositoryId::new_v7();
        let mut a = sample_entry(
            repo,
            10,
            80,
            "obs:1",
            "Fix SQLite WAL checkpoint contention",
        );
        a.digest.application.key_insight =
            Some("SQLite busy_timeout and WAL checkpoint tuning in evertrace-store".into());
        a.features = feature_set(&digest_search_text(&a.episode, &a.digest));

        let mut b = sample_entry(repo, 11, 80, "obs:2", "Update CSS dark theme header colors");
        b.digest.application.key_insight =
            Some("WebUI stylesheet button contrast and sidebar font spacing".into());
        b.features = feature_set(&digest_search_text(&b.episode, &b.digest));

        let empty_vecs = BTreeMap::new();
        assert!(
            select_focused_cluster(
                &[a.clone(), b.clone()],
                &[],
                &[],
                evertrace_domain::config::ProcedureDistillationMode::ClusteredAuto,
                &empty_vecs,
                &empty_vecs,
            )
            .is_none(),
            "unrelated digests must not be stitched into a procedure"
        );

        let mut c = sample_entry(repo, 12, 85, "obs:3", "Debug SQLite WAL checkpoint stall");
        c.digest.application.key_insight = Some(
            "SQLite WAL checkpoint and busy_timeout lock contention in evertrace-store".into(),
        );
        c.features = feature_set(&digest_search_text(&c.episode, &c.digest));

        let cluster = select_focused_cluster(
            &[a.clone(), b.clone(), c.clone()],
            &[],
            &[],
            evertrace_domain::config::ProcedureDistillationMode::ClusteredAuto,
            &empty_vecs,
            &empty_vecs,
        )
        .expect("two SQLite WAL digests should form a cohesive cluster");
        let ids: BTreeSet<SemanticDigestId> =
            cluster.new_digests.iter().map(|e| e.digest_id).collect();
        assert!(ids.contains(&a.digest_id));
        assert!(ids.contains(&c.digest_id));
        assert!(!ids.contains(&b.digest_id));
    }

    #[test]
    fn procedure_patch_ops_preserve_untouched_blocks_and_skip_invalid_indices() {
        let repo = RepositoryId::new_v7();
        let content = sample_procedure_content("Atomic Deploy");
        let base = build_validated_procedure_draft(
            ProcedureScope::Repository {
                repository_id: repo,
            },
            content,
            vec!["obs:1".into()],
        )
        .unwrap();
        let orig_stage0 = base.actions.stages[0].clone();
        let ops = vec![
            ProcedurePatchOp::SetDescription {
                summary: "Use when deploying evertraced; skip for read-only tests.".into(),
            },
            ProcedurePatchOp::AddWhenSignal {
                value: "evertraced binary updated".into(),
            },
            ProcedurePatchOp::ReplaceStage {
                index: 99,
                stage: "invalid out-of-range stage".into(),
            },
            ProcedurePatchOp::AppendPitfall {
                pitfall: "Forgetting systemctl restart keeps old binary active".into(),
            },
            ProcedurePatchOp::UpsertBranch {
                label: "Doctor check fails".into(),
                stages: vec!["Inspect journalctl logs before rollback".into()],
            },
        ];
        let patched = apply_procedure_patch_ops(&base, &ops, vec!["obs:1".into(), "obs:2".into()])
            .expect("valid local patch");
        assert_eq!(patched.actions.stages[0], orig_stage0);
        assert_eq!(
            patched.summary,
            "Use when deploying evertraced; skip for read-only tests."
        );
        assert!(
            patched
                .when
                .signals
                .contains(&"evertraced binary updated".to_owned())
        );
        assert!(
            patched
                .pitfalls
                .contains(&"Forgetting systemctl restart keeps old binary active".to_owned())
        );
        assert_eq!(patched.actions.branches.len(), 1);
        assert_eq!(patched.actions.branches[0].label, "Doctor check fails");

        // No-op invalid patch alone returns None (zero rewrite drift).
        assert!(
            apply_procedure_patch_ops(
                &base,
                &[ProcedurePatchOp::ReplaceStage {
                    index: 99,
                    stage: "nope".into(),
                }],
                base.evidence_refs.clone(),
            )
            .is_none()
        );
    }
}
