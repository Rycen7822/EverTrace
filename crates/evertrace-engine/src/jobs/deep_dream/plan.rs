use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use evertrace_domain::{
    config::DreamingConfig,
    ids::{JobId, ProcedureId, RepositoryId, RequestId},
    procedure::{ProcedurePublicationState, ProcedureRevision},
    revision::RevisionId,
    semantic::{AtomLifecycleStatus, ProposalCreatedBy, SemanticDigestStatus},
};
use evertrace_protocol::response::DeepDreamTriggerStatus;
use evertrace_store::{
    DurableJob, JobBudget, JobStatus, RuntimeSchedulerView, SemanticCurrentView,
    projections::CurrentFacts,
};

use super::super::SynthesisPlanner;
use super::super::asset_extraction::{
    capped_wall_time_ms, current_digests_with_seq,
    reconcile::{atom_scope_repo, procedure_scope_repo, proposal_scope_repo},
};
use super::{
    DEEP_DREAM_MAX_INPUT_TOKENS, DEEP_DREAM_MAX_OUTPUT_TOKENS, KIND, MANUAL_KEY_PREFIX,
    collect_all_procedure_revisions, is_manual_job,
};
use crate::{procedure::ProcedureUsageCurrentView, semantic::SemanticServiceError};

#[derive(Default)]
pub(super) struct RepoActivity {
    pub max_seq: u64,
    pub item_seqs: Vec<u64>,
}

impl RepoActivity {
    fn record(&mut self, seq: u64) {
        self.max_seq = self.max_seq.max(seq);
        self.item_seqs.push(seq);
    }

    fn delta_since(&self, last_run_seq: u64) -> u32 {
        let count = self
            .item_seqs
            .iter()
            .filter(|seq| **seq > last_run_seq)
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }
}

pub(crate) fn job_budget(
    planner: &SynthesisPlanner,
    dreaming: &DreamingConfig,
    max_wall_time: Duration,
) -> Result<JobBudget, SemanticServiceError> {
    let max_wall_time_ms = capped_wall_time_ms(planner, max_wall_time)?;
    Ok(JobBudget {
        max_items: u32::from(dreaming.deep_max_clusters_per_run).max(1),
        max_bytes: Some(256 * 1024),
        max_input_tokens: Some(
            planner
                .llm
                .daily_input_token_budget
                .clamp(1, DEEP_DREAM_MAX_INPUT_TOKENS),
        ),
        max_output_tokens: Some(
            planner
                .llm
                .daily_output_token_budget
                .clamp(1, DEEP_DREAM_MAX_OUTPUT_TOKENS),
        ),
        max_calls: Some(1),
        max_wall_time_ms,
    })
}

fn parse_succeeded_at_us(job: &DurableJob) -> Option<i64> {
    if let Some(result_ref) = job
        .terminal
        .as_deref()
        .and_then(|t| t.result_ref.as_deref())
        && let Some(rest) = result_ref.strip_prefix(&format!("{}:", job.target_revision))
        && let Some((ts_str, _)) = rest.split_once(':')
        && let Ok(ts) = ts_str.parse::<i64>()
    {
        return Some(ts);
    }
    let ts = job.job_id.as_uuid().get_timestamp()?;
    let (secs, subsec_nanos) = ts.to_unix();
    let micros = secs
        .saturating_mul(1_000_000)
        .saturating_add(u64::from(subsec_nanos / 1_000));
    i64::try_from(micros).ok()
}

pub(super) fn repo_last_succeeded_run(
    snapshot: &CurrentFacts,
    view: &RuntimeSchedulerView,
    repo_key: &str,
) -> (u64, Option<i64>) {
    let mut last_seq = 0_u64;
    let mut last_at: Option<i64> = None;
    for job in view.jobs.iter().filter(|j| {
        j.kind == KIND && j.target_revision == repo_key && j.state == JobStatus::Succeeded
    }) {
        let row_seq = snapshot
            .other_row(&format!("runtime:job:{}", job.job_id))
            .map_or(0, |row| row.source_event_seq);
        last_seq = last_seq.max(job.target_watermark).max(row_seq);
        if let Some(at) = parse_succeeded_at_us(job) {
            last_at = Some(last_at.map_or(at, |prev| prev.max(at)));
        }
    }
    (last_seq, last_at)
}

fn repo_has_active_job(view: &RuntimeSchedulerView, repo_key: &str) -> bool {
    view.jobs.iter().any(|job| {
        job.kind == KIND
            && job.target_revision == repo_key
            && matches!(job.state, JobStatus::Queued | JobStatus::Leased)
    })
}

fn collect_repo_activity(
    snapshot: &CurrentFacts,
    semantic: &SemanticCurrentView,
    usage: &ProcedureUsageCurrentView,
) -> BTreeMap<RepositoryId, RepoActivity> {
    let mut seq_by_rev: BTreeMap<RevisionId, u64> = BTreeMap::new();
    for row in snapshot.other_data_rows() {
        if matches!(
            row.object_kind.as_deref(),
            Some("revision_proposal_revision" | "atom_revision" | "procedure_revision")
        ) && let Some(rev) = row
            .current_revision_id
            .as_deref()
            .and_then(|s| RevisionId::from_str(s).ok())
        {
            seq_by_rev.insert(rev, row.source_event_seq);
        }
    }
    let all_proc_revs = collect_all_procedure_revisions(snapshot);
    let mut by_repo: BTreeMap<RepositoryId, RepoActivity> = BTreeMap::new();

    for proposal in semantic.proposals.values() {
        if !proposal.status.is_open() || proposal.created_by != ProposalCreatedBy::Agent {
            continue;
        }
        let Some(repo_id) = proposal_scope_repo(proposal, semantic, &all_proc_revs) else {
            continue;
        };
        let seq = seq_by_rev
            .get(&proposal.proposal_revision_id)
            .copied()
            .unwrap_or(1);
        by_repo.entry(repo_id).or_default().record(seq);
    }

    for (digest, seq) in current_digests_with_seq(snapshot).into_values() {
        if digest.status == SemanticDigestStatus::RejectedInvalid {
            continue;
        }
        if let Some(repo_id) = digest.repository_id {
            by_repo.entry(repo_id).or_default().record(seq);
        }
    }

    for atom in semantic.atoms.values() {
        if atom.lifecycle_status != AtomLifecycleStatus::Active {
            continue;
        }
        if let Some(repo_id) = atom_scope_repo(&atom.scope) {
            let seq = seq_by_rev.get(&atom.revision_id).copied().unwrap_or(1);
            by_repo.entry(repo_id).or_default().record(seq);
        }
    }

    let mut latest_procs: BTreeMap<ProcedureId, &ProcedureRevision> = BTreeMap::new();
    for rev in all_proc_revs.values() {
        if procedure_scope_repo(&rev.draft.scope).is_none() {
            continue;
        }
        if latest_procs
            .get(&rev.procedure_id)
            .is_none_or(|cur| rev.revision_generation > cur.revision_generation)
        {
            latest_procs.insert(rev.procedure_id, rev);
        }
    }
    for rev in latest_procs.into_values() {
        let Some(repo_id) = procedure_scope_repo(&rev.draft.scope) else {
            continue;
        };
        if matches!(
            usage.publication_state(rev.revision_id),
            Some(
                ProcedurePublicationState::ActiveProbationary
                    | ProcedurePublicationState::ActiveStable
            )
        ) {
            let seq = seq_by_rev.get(&rev.revision_id).copied().unwrap_or(1);
            let activity = by_repo.entry(repo_id).or_default();
            activity.record(seq);
            if let Some(summary) = usage.usage_feedback_for_revision(rev.revision_id)
                && summary.has_active_negative_signal()
                && summary.latest_negative_seq > seq
            {
                activity.record(summary.latest_negative_seq);
            }
        }
    }
    by_repo
}

fn queued_deep_dream_job(
    idempotency_key: String,
    target_revision: String,
    target_watermark: u64,
    priority: i16,
    model_id: &str,
    config_hash: [u8; 32],
    budget: JobBudget,
) -> DurableJob {
    DurableJob {
        job_id: JobId::new_v7(),
        idempotency_key,
        target_revision,
        target_watermark,
        target_generation: 1,
        kind: KIND.into(),
        algorithm_revision: KIND.into(),
        model_id: Some(model_id.to_owned()),
        priority,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash,
        budget,
        terminal: None,
        lease_until_us: None,
    }
}

fn known_repository_ids(snapshot: &CurrentFacts) -> BTreeSet<RepositoryId> {
    let mut ids = BTreeSet::new();
    for row in snapshot.other_data_rows() {
        if row.object_kind.as_deref() == Some("repository")
            && let Some(id) = row
                .object_id
                .as_deref()
                .and_then(|s| RepositoryId::from_str(s).ok())
        {
            ids.insert(id);
        } else if let Some(id) = row
            .repository_id
            .as_deref()
            .and_then(|s| RepositoryId::from_str(s).ok())
        {
            ids.insert(id);
        }
    }
    ids.extend(snapshot.distinct_receipt_repository_ids());
    ids
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_jobs(
    snapshot: &CurrentFacts,
    view: &RuntimeSchedulerView,
    planner: &SynthesisPlanner,
    dreaming: &DreamingConfig,
    effective_config_hash: [u8; 32],
    max_wall_time: Duration,
    now_us: i64,
    limit: usize,
) -> Result<Vec<DurableJob>, SemanticServiceError> {
    if limit == 0 || !dreaming.deep_enabled || !planner.llm.enabled || planner.provider.is_none() {
        return Ok(Vec::new());
    }
    let Ok(budget) = job_budget(planner, dreaming, max_wall_time) else {
        return Ok(Vec::new());
    };
    let semantic = SemanticCurrentView::from_rows(snapshot.frontier(), snapshot.other_rows())?;
    let usage =
        ProcedureUsageCurrentView::from_promotion_rows(snapshot.frontier(), snapshot.other_rows())?;
    let activity = collect_repo_activity(snapshot, &semantic, &usage);
    if activity.is_empty() {
        return Ok(Vec::new());
    }
    let interval_us = i64::try_from(dreaming.deep_interval.seconds())
        .unwrap_or(i64::MAX / 1_000_000)
        .saturating_mul(1_000_000);
    let covered: BTreeSet<(String, [u8; 32])> = view
        .jobs
        .iter()
        .filter(|job| job.kind == KIND && job.config_hash == effective_config_hash)
        .map(|job| (job.idempotency_key.clone(), job.config_hash))
        .collect();

    let mut planned = Vec::new();
    for (repo_id, repo_activity) in activity {
        let repo_key = repo_id.to_string();
        if repo_has_active_job(view, &repo_key) {
            continue;
        }
        let (last_run_seq, last_succeeded_at) = repo_last_succeeded_run(snapshot, view, &repo_key);
        if let Some(last_at) = last_succeeded_at
            && now_us.saturating_sub(last_at) < interval_us
        {
            continue;
        }
        if repo_activity.delta_since(last_run_seq) < dreaming.deep_min_delta {
            continue;
        }
        let target_watermark = repo_activity.max_seq.max(1);
        if target_watermark <= last_run_seq {
            continue;
        }
        let key = format!("{KIND}:{repo_id}:{target_watermark}");
        if covered.contains(&(key.clone(), effective_config_hash)) {
            continue;
        }
        planned.push(queued_deep_dream_job(
            key,
            repo_key,
            target_watermark,
            4,
            &planner.llm.model,
            effective_config_hash,
            budget.clone(),
        ));
        if planned.len() >= limit {
            break;
        }
    }
    Ok(planned)
}

#[allow(clippy::too_many_arguments)]
pub async fn plan_manual_jobs(
    writer: &crate::WriterHandle,
    snapshot: &CurrentFacts,
    report: Option<&evertrace_codex::CodexCapabilities>,
    effective_config_hash: [u8; 32],
    planner: &SynthesisPlanner,
    dreaming: &DreamingConfig,
    repository_id: Option<RepositoryId>,
    request_id: RequestId,
) -> Result<(Vec<DurableJob>, DeepDreamTriggerStatus, u32), SemanticServiceError> {
    if !planner.llm.enabled || planner.provider.is_none() {
        return Ok((Vec::new(), DeepDreamTriggerStatus::LlmUnavailable, 0));
    }
    let max_wall = Duration::from_secs(dreaming.max_wall_time.seconds());
    let Ok(budget) = job_budget(planner, dreaming, max_wall) else {
        return Ok((Vec::new(), DeepDreamTriggerStatus::LlmUnavailable, 0));
    };
    let runtime = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())?;
    let semantic = SemanticCurrentView::from_rows(snapshot.frontier(), snapshot.other_rows())?;
    let usage =
        ProcedureUsageCurrentView::from_promotion_rows(snapshot.frontier(), snapshot.other_rows())?;
    let activity = collect_repo_activity(snapshot, &semantic, &usage);
    let known = known_repository_ids(snapshot);

    let candidates: Vec<(RepositoryId, u64)> = if let Some(target_repo) = repository_id {
        if known.contains(&target_repo) || activity.contains_key(&target_repo) {
            let wm = activity
                .get(&target_repo)
                .map_or(snapshot.frontier().max(1), |a| a.max_seq.max(1));
            vec![(target_repo, wm)]
        } else {
            return Ok((
                Vec::new(),
                DeepDreamTriggerStatus::NoEligibleRepositories,
                0,
            ));
        }
    } else {
        activity
            .iter()
            .map(|(id, act)| (*id, act.max_seq.max(1)))
            .collect()
    };
    if candidates.is_empty() {
        return Ok((
            Vec::new(),
            DeepDreamTriggerStatus::NoEligibleRepositories,
            0,
        ));
    }

    let candidate_ids: BTreeSet<RepositoryId> = candidates.iter().map(|(id, _)| *id).collect();
    let blocked = crate::repository::blocked_repositories(
        writer,
        candidate_ids,
        report,
        effective_config_hash,
    )
    .await
    .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;

    let mut jobs = Vec::new();
    let mut skipped = 0_u32;
    let mut already_active = 0_u32;
    for (repo_id, target_watermark) in candidates {
        if blocked.contains(&repo_id) {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let repo_key = repo_id.to_string();
        if repo_has_active_job(&runtime, &repo_key) {
            already_active = already_active.saturating_add(1);
            skipped = skipped.saturating_add(1);
            continue;
        }
        jobs.push(queued_deep_dream_job(
            format!("{MANUAL_KEY_PREFIX}{repo_id}:{request_id}"),
            repo_key,
            target_watermark,
            2,
            &planner.llm.model,
            effective_config_hash,
            budget.clone(),
        ));
    }
    let status = if !jobs.is_empty() {
        DeepDreamTriggerStatus::Queued
    } else if already_active > 0 {
        DeepDreamTriggerStatus::AlreadyActive
    } else {
        DeepDreamTriggerStatus::NoEligibleRepositories
    };
    Ok((jobs, status, skipped))
}

pub(crate) fn is_current(snapshot: &CurrentFacts, job: &DurableJob) -> bool {
    if job.kind != KIND || job.algorithm_revision != KIND {
        return false;
    }
    let Ok(repo_id) = RepositoryId::from_str(&job.target_revision) else {
        return false;
    };
    if !repo_known_or_active(snapshot, repo_id) {
        return false;
    }
    if is_manual_job(job) {
        return true;
    }
    let Ok(runtime) = RuntimeSchedulerView::from_rows(snapshot.frontier(), snapshot.other_rows())
    else {
        return false;
    };
    let (last_run_seq, _) = repo_last_succeeded_run(snapshot, &runtime, &job.target_revision);
    job.target_watermark > last_run_seq
}

fn repo_known_or_active(snapshot: &CurrentFacts, repo_id: RepositoryId) -> bool {
    if known_repository_ids(snapshot).contains(&repo_id) {
        return true;
    }
    let Ok(semantic) = SemanticCurrentView::from_rows(snapshot.frontier(), snapshot.other_rows())
    else {
        return false;
    };
    let Ok(usage) =
        ProcedureUsageCurrentView::from_promotion_rows(snapshot.frontier(), snapshot.other_rows())
    else {
        return false;
    };
    collect_repo_activity(snapshot, &semantic, &usage).contains_key(&repo_id)
}

pub(crate) fn target_repository_and_refs(
    snapshot: &CurrentFacts,
    job: &DurableJob,
) -> Option<(RepositoryId, Vec<String>)> {
    let repo_id = RepositoryId::from_str(&job.target_revision).ok()?;
    if !repo_known_or_active(snapshot, repo_id) {
        return None;
    }
    let mut obs_refs = BTreeSet::new();
    for (digest, _) in current_digests_with_seq(snapshot).into_values() {
        if digest.status != SemanticDigestStatus::RejectedInvalid
            && digest.repository_id == Some(repo_id)
        {
            for r in digest.selected_direct_refs {
                if r.starts_with("obs:") {
                    obs_refs.insert(r);
                }
            }
        }
    }
    if let Ok(semantic) = SemanticCurrentView::from_rows(snapshot.frontier(), snapshot.other_rows())
    {
        let all_procs = collect_all_procedure_revisions(snapshot);
        for proposal in semantic.proposals.values() {
            if proposal.status.is_open()
                && proposal.created_by == ProposalCreatedBy::Agent
                && proposal_scope_repo(proposal, &semantic, &all_procs) == Some(repo_id)
            {
                for r in proposal
                    .evidence_refs
                    .iter()
                    .chain(&proposal.source_cohort_refs)
                {
                    if r.starts_with("obs:") {
                        obs_refs.insert(r.clone());
                    }
                }
            }
        }
    }
    Some((repo_id, obs_refs.into_iter().collect()))
}
