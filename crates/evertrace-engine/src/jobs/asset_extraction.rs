use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use evertrace_domain::{
    ids::{CommandId, JobId, SemanticDigestId},
    procedure::{ProcedureDraft, ProcedureScope},
    revision::RevisionId,
    semantic::{
        AtomDraft, AtomProposalPayload, AtomProvenance, AtomScope, EpistemicStatus,
        ProposalCreatedBy, ProposalEligibility, ProposalPayload, ProposalTargetKind,
        SemanticDigest, SemanticDigestStatus, ValidityInterval,
    },
    work::{EpisodeLifecycle, WorkEpisode},
};
use evertrace_store::{
    DurableJob, EventScope, JobBudget, JobStatus, JobTerminalAudit, JobTerminalOutcome,
    JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    ObjectDeletionCandidateAdmissionView, RuntimeSchedulerView, SemanticCurrentView, SourceKind,
    projections::CurrentFacts,
};

use super::SynthesisPlanner;
use crate::{
    provider::{AssetExtractionInput, ProviderError},
    semantic::{
        DeletionAwareProposalResolution, ProposalCommandContext, ProposalResolution,
        RevisionProposalService, SubmitProposalRequest,
    },
};

pub(crate) const KIND: &str = evertrace_store::ASSET_EXTRACTION_JOB_KIND;
const ASSET_EXTRACTION_MAX_INPUT_TOKENS: u64 = 16_384;
const ASSET_EXTRACTION_MAX_OUTPUT_TOKENS: u64 = 4_096;
const MIN_PROCEDURE_OUTCOME_SCORE: u8 = 40;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AssetExtractionEligibility {
    pub(crate) allow_atoms: bool,
    pub(crate) allow_procedure: bool,
}

/// Layered value filter for Stage B downstream asset extraction:
/// - Requires an `LlmEnriched` digest on a closed WorkEpisode with repository scope.
/// - Requires at least one exploration or user-correction signal (with fallback for
///   legacy digests lacking explicit signal flags when they record failed routes or decisions).
/// - Low `outcome_score` (< 40) episodes still qualify for failure/constraint Atoms,
///   but only episodes with `outcome_score >= 40` (or unset on legacy digests) qualify
///   for reusable `Procedure` candidates.
pub(crate) fn digest_eligibility(
    digest: &SemanticDigest,
    episode: &WorkEpisode,
) -> Option<AssetExtractionEligibility> {
    if digest.status != SemanticDigestStatus::LlmEnriched
        || digest.source_target.is_some()
        || episode.lifecycle_status != EpisodeLifecycle::Closed
        || episode.repository_instance_id.is_none()
        || digest.selected_direct_refs.is_empty()
    {
        return None;
    }
    let app = &digest.application;
    let has_signal = match (app.has_exploration, app.has_user_correction) {
        (Some(exp), Some(corr)) => exp || corr,
        (Some(exp), None) => exp,
        (None, Some(corr)) => corr,
        (None, None) => !app.failed_routes.is_empty() || !app.decision_delta.is_empty(),
    };
    if !has_signal {
        return None;
    }
    let has_content = app.approach.is_some()
        || app.key_insight.is_some()
        || !app.decision_delta.is_empty()
        || !app.failed_routes.is_empty()
        || !app.outcome_delta.is_empty()
        || !app.resolved_items.is_empty();
    if !has_content {
        return None;
    }
    let allow_procedure = app
        .outcome_score
        .is_none_or(|score| score >= MIN_PROCEDURE_OUTCOME_SCORE);
    Some(AssetExtractionEligibility {
        allow_atoms: true,
        allow_procedure,
    })
}

pub(crate) fn job_budget(
    planner: &SynthesisPlanner,
    max_wall_time: Duration,
) -> Result<JobBudget, crate::semantic::SemanticServiceError> {
    let max_wall_time_ms = planner
        .llm
        .timeout
        .seconds()
        .saturating_mul(1_000)
        .min(u64::try_from(max_wall_time.as_millis()).unwrap_or(u64::MAX))
        .min(
            planner
                .llm
                .daily_wall_time_budget
                .seconds()
                .saturating_mul(1_000),
        );
    if max_wall_time_ms == 0 {
        return Err(crate::semantic::SemanticServiceError::InvalidInput);
    }
    Ok(JobBudget {
        max_items: 1,
        max_bytes: Some(128 * 1024),
        max_input_tokens: Some(
            planner
                .llm
                .daily_input_token_budget
                .clamp(1, ASSET_EXTRACTION_MAX_INPUT_TOKENS),
        ),
        max_output_tokens: Some(
            planner
                .llm
                .daily_output_token_budget
                .clamp(1, ASSET_EXTRACTION_MAX_OUTPUT_TOKENS),
        ),
        max_calls: Some(1),
        max_wall_time_ms,
    })
}

fn idempotency_key(digest_id: SemanticDigestId) -> String {
    format!("{KIND}:{digest_id}")
}

fn parse_digest_id(job: &DurableJob) -> Option<SemanticDigestId> {
    let tail = job.idempotency_key.strip_prefix(&format!("{KIND}:"))?;
    SemanticDigestId::from_str(tail).ok()
}

fn current_digests(current: &CurrentFacts) -> BTreeMap<SemanticDigestId, SemanticDigest> {
    let mut out = BTreeMap::new();
    for row in current
        .other_rows()
        .iter()
        .filter(|row| row.object_kind.as_deref() == Some("semantic_digest"))
    {
        if let Some(json) = row.payload_json.as_deref()
            && let Ok(JournalPayload::SemanticDigestRecorded(digest)) =
                serde_json::from_str::<JournalPayload>(json)
        {
            out.insert(digest.semantic_digest_id, *digest);
        }
    }
    out
}

pub(crate) fn plan_jobs(
    snapshot: &CurrentFacts,
    view: &RuntimeSchedulerView,
    planner: &SynthesisPlanner,
    effective_config_hash: [u8; 32],
    max_wall_time: Duration,
    limit: usize,
) -> Result<Vec<DurableJob>, crate::semantic::SemanticServiceError> {
    if limit == 0 || !planner.llm.enabled || planner.provider.is_none() {
        return Ok(Vec::new());
    }
    let Ok(budget) = job_budget(planner, max_wall_time) else {
        return Ok(Vec::new());
    };
    let episodes = super::synthesis::current_synthesis_episodes(snapshot)?;
    let digests = current_digests(snapshot);
    let covered: BTreeSet<(String, [u8; 32])> = view
        .jobs
        .iter()
        .filter(|job| job.kind == KIND && job.config_hash == effective_config_hash)
        .map(|job| (job.idempotency_key.clone(), job.config_hash))
        .collect();

    let mut planned = Vec::new();
    for episode in episodes.values() {
        if episode.lifecycle_status != EpisodeLifecycle::Closed
            || episode.semantic_digest_refs.is_empty()
        {
            continue;
        }
        for digest_ref in &episode.semantic_digest_refs {
            let Ok(digest_id) = SemanticDigestId::from_str(digest_ref) else {
                continue;
            };
            let Some(digest) = digests.get(&digest_id) else {
                continue;
            };
            if digest_eligibility(digest, episode).is_none() {
                continue;
            }
            let key = idempotency_key(digest_id);
            if covered.contains(&(key.clone(), effective_config_hash)) {
                continue;
            }
            planned.push(DurableJob {
                job_id: JobId::new_v7(),
                idempotency_key: key,
                target_revision: episode.revision_id.to_string(),
                target_watermark: episode.source_watermark.max(1),
                target_generation: episode.revision_generation,
                kind: KIND.into(),
                algorithm_revision: KIND.into(),
                model_id: Some(planner.llm.model.clone()),
                priority: 12,
                state: JobStatus::Queued,
                attempt: 1,
                backoff_until_us: None,
                config_hash: effective_config_hash,
                budget: budget.clone(),
                terminal: None,
                lease_until_us: None,
            });
            if planned.len() >= limit {
                return Ok(planned);
            }
        }
    }
    Ok(planned)
}

fn system_event(
    occurred_at_us: i64,
    scope: &EventScope,
    config_hash: [u8; 32],
    payload: JournalPayload,
) -> JournalEventDraft {
    JournalEventDraft {
        occurred_at_us,
        source_kind: SourceKind::System,
        scope: scope.clone(),
        causation_id: None,
        correlation_id: None,
        effective_config_hash: config_hash,
        algorithm_revision: KIND.into(),
        payload,
    }
}

fn resolve_target(
    snapshot: &CurrentFacts,
    job: &DurableJob,
) -> Option<(
    SemanticDigestId,
    WorkEpisode,
    SemanticDigest,
    AssetExtractionEligibility,
)> {
    let digest_id = parse_digest_id(job)?;
    let rev_id = RevisionId::from_str(&job.target_revision).ok()?;
    let episodes = super::synthesis::current_synthesis_episodes(snapshot).ok()?;
    let episode = episodes
        .values()
        .find(|ep| ep.revision_id == rev_id)?
        .clone();
    if episode.revision_generation != job.target_generation {
        return None;
    }
    let digest = current_digests(snapshot).remove(&digest_id)?;
    let eligibility = digest_eligibility(&digest, &episode)?;
    Some((digest_id, episode, digest, eligibility))
}

pub(crate) fn is_current(snapshot: &CurrentFacts, job: &DurableJob) -> bool {
    job.kind == KIND && job.algorithm_revision == KIND && resolve_target(snapshot, job).is_some()
}

#[allow(clippy::too_many_arguments)]
fn push_proposal_events(
    events: &mut Vec<JournalEventDraft>,
    view: &SemanticCurrentView,
    deletion_admission: &ObjectDeletionCandidateAdmissionView,
    scope: &EventScope,
    config_hash: [u8; 32],
    occurred_at_us: i64,
    digest_id: SemanticDigestId,
    source_refs: &[String],
    target_kind: ProposalTargetKind,
    operation: evertrace_domain::semantic::ProposalOperation,
    payload: ProposalPayload,
) -> bool {
    let submit = SubmitProposalRequest {
        target_kind,
        target_id: None,
        base_revision_id: None,
        operation,
        payload,
        evidence_refs: vec![digest_id.to_string()],
        source_cohort_refs: source_refs.to_vec(),
        eligibility: ProposalEligibility::ManualRequired,
        created_by: ProposalCreatedBy::Agent,
    };
    let Ok(DeletionAwareProposalResolution::Proposal(ProposalResolution::Revision {
        command, ..
    })) = RevisionProposalService.submit_with_deletion_admission(
        view,
        deletion_admission,
        ProposalCommandContext {
            command_id: CommandId::new_v7(),
            occurred_at_us,
            effective_config_hash: config_hash,
            algorithm_revision: KIND.into(),
        },
        submit,
    )
    else {
        return false;
    };
    for event in command.events() {
        events.push(system_event(
            occurred_at_us,
            scope,
            config_hash,
            event.payload.clone(),
        ));
    }
    true
}

pub(crate) async fn execute<F, Fut>(
    writer: &crate::WriterHandle,
    planner: &SynthesisPlanner,
    current: CurrentFacts,
    job: &DurableJob,
    occurred_at_us: i64,
    admission: F,
) -> Result<(JournalCommand, u64, u64, u64), crate::semantic::SemanticServiceError>
where
    F: Fn(Vec<String>) -> Fut + Sync,
    Fut: std::future::Future<Output = Result<(), ProviderError>> + Send,
{
    let (digest_id, episode, digest, eligibility) =
        resolve_target(&current, job).ok_or(crate::semantic::SemanticServiceError::BaseConflict)?;

    let mut source_refs = digest.selected_direct_refs.clone();
    source_refs.sort();
    source_refs.dedup();

    let scope = EventScope {
        task_id: Some(episode.task_id.to_string()),
        workstream_id: Some(episode.workstream_id.to_string()),
        ..EventScope::default()
    };

    let input = AssetExtractionInput {
        episode_label: episode.phase_contract.phase_label.clone(),
        episode_goal: episode.phase_contract.local_goal.clone(),
        allow_procedure: eligibility.allow_procedure,
        outcome_score: digest.application.outcome_score,
        key_insight: digest.application.key_insight.clone(),
        approach: digest.application.approach.clone(),
        decision_delta: digest.application.decision_delta.clone(),
        failed_routes: digest.application.failed_routes.clone(),
        outcome_delta: digest.application.outcome_delta.clone(),
        resolved_items: digest.application.resolved_items.clone(),
        open_loops: digest.application.open_loops.clone(),
    };
    drop(current);

    let Some(provider) = planner.provider.as_ref() else {
        return Err(crate::semantic::SemanticServiceError::InvalidInput);
    };

    let check_all = || {
        let refs = source_refs.clone();
        let admission = &admission;
        async move {
            for chunk in refs.chunks(64) {
                admission(chunk.to_vec()).await?;
            }
            Ok(())
        }
    };
    let max_out = job
        .budget
        .max_output_tokens
        .unwrap_or(ASSET_EXTRACTION_MAX_OUTPUT_TOKENS);
    let outcome = provider
        .extract_assets(&input, max_out, &check_all)
        .await
        .map_err(|err| match err {
            ProviderError::Schema => crate::semantic::SemanticServiceError::InvalidInput,
            _ => crate::semantic::SemanticServiceError::BaseConflict,
        })?;

    for chunk in source_refs.chunks(64) {
        admission(chunk.to_vec())
            .await
            .map_err(|_| crate::semantic::SemanticServiceError::BaseConflict)?;
    }

    let fresh = writer
        .project_current(true)
        .await
        .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;
    let view = SemanticCurrentView::from_rows(fresh.frontier(), fresh.other_rows())?;
    let deletion_admission =
        ObjectDeletionCandidateAdmissionView::for_candidate_refs_current(&fresh, &source_refs)?;

    let mut events = Vec::new();
    let atom_scope = match (episode.repository_instance_id, episode.worktree_instance_id) {
        (Some(repository_instance_id), Some(worktree_instance_id)) => AtomScope::Worktree {
            repository_instance_id,
            worktree_instance_id,
        },
        (Some(repository_instance_id), None) => AtomScope::Repository {
            repository_instance_id,
        },
        _ => AtomScope::Task {
            task_id: episode.task_id,
        },
    };
    let proc_scope = match (episode.repository_instance_id, episode.worktree_instance_id) {
        (Some(repository_id), Some(worktree_id)) => ProcedureScope::Worktree {
            repository_id,
            worktree_id,
        },
        (Some(repository_id), None) => ProcedureScope::Repository { repository_id },
        _ => ProcedureScope::Global,
    };

    let mut created_proposals = 0_usize;
    if eligibility.allow_atoms {
        for atom in outcome.output.atoms.into_iter().take(4) {
            let draft = AtomDraft {
                kind: atom.atom_kind,
                epistemic_status: if atom.atom_kind.is_normative() {
                    EpistemicStatus::NotApplicable
                } else {
                    EpistemicStatus::Unverified
                },
                value: atom.value.into(),
                scope: atom_scope.clone(),
                applicability_expr: atom.applicability_expr,
                future_cue_lifecycle_exprs: None,
                validity_interval: ValidityInterval {
                    valid_from_us: occurred_at_us,
                    valid_until_us: None,
                },
                provenance: vec![AtomProvenance::LlmDerived],
                source_observation_refs: Vec::new(),
                evidence_refs: source_refs.clone(),
                supersedes_revision_refs: Vec::new(),
                supports_revision_refs: Vec::new(),
                contradicts_revision_refs: Vec::new(),
            };
            if draft.validate_unprivileged().is_err() {
                continue;
            }
            let payload = AtomProposalPayload::Create { draft };
            if payload.validate().is_err() {
                continue;
            }
            let operation = payload.operation();
            if push_proposal_events(
                &mut events,
                &view,
                &deletion_admission,
                &scope,
                job.config_hash,
                occurred_at_us,
                digest_id,
                &source_refs,
                ProposalTargetKind::Atom,
                operation,
                ProposalPayload::Atom(Box::new(payload)),
            ) {
                created_proposals += 1;
            }
        }
    }

    if eligibility.allow_procedure
        && !matches!(proc_scope, ProcedureScope::Global)
        && let Some(content) = outcome.output.procedure
        && content.stage_alignment.is_none()
    {
        let draft = ProcedureDraft {
            scope: proc_scope,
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
            evidence_refs: source_refs.clone(),
            support_revision_refs: Vec::new(),
        };
        if draft.validate().is_ok() {
            let payload = evertrace_domain::semantic::ProcedureProposalPayload::Create { draft };
            let operation = payload.operation();
            if push_proposal_events(
                &mut events,
                &view,
                &deletion_admission,
                &scope,
                job.config_hash,
                occurred_at_us,
                digest_id,
                &source_refs,
                ProposalTargetKind::Procedure,
                operation,
                ProposalPayload::Procedure(Box::new(payload)),
            ) {
                created_proposals += 1;
            }
        }
    }

    let mut terminal = job.clone();
    terminal.state = JobStatus::Succeeded;
    terminal.lease_until_us = None;
    terminal.terminal = Some(Box::new(JobTerminalAudit {
        outcome: JobTerminalOutcome::Succeeded,
        reason: JobTerminalReason::Completed,
        result_ref: Some(format!("{digest_id}:{created_proposals}")),
    }));
    events.push(system_event(
        occurred_at_us,
        &scope,
        job.config_hash,
        JournalPayload::JobState(terminal),
    ));

    let command = JournalCommand::new(CommandId::new_v7(), events)
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
    Ok((
        command,
        outcome.input_tokens,
        outcome.output_tokens,
        outcome.wall_time_us,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_domain::{
        ids::{RepositoryId, TaskId, WorkEpisodeId, WorkstreamId},
        semantic::{
            SemanticCompleteness, SemanticDigestApplication, SemanticDigestTrigger,
            SemanticStructuredDelta,
        },
        work::{BoundaryStatus, CaptureSummary, PendingDeltaStats, PhaseContract, PhaseKind},
    };

    fn sample_episode(with_repo: bool) -> WorkEpisode {
        WorkEpisode {
            episode_id: WorkEpisodeId::new_v7(),
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id: TaskId::new_v7(),
            workstream_id: WorkstreamId::new_v7(),
            repository_instance_id: with_repo.then(RepositoryId::new_v7),
            worktree_instance_id: None,
            phase_contract: PhaseContract {
                local_goal: "Resolve deadlock".into(),
                phase_kind: PhaseKind::Verify,
                phase_label: "Fix lock ordering".into(),
                primary_targets: Vec::new(),
                entry_conditions: Vec::new(),
                acceptance_boundary: "tests pass".into(),
                expected_state_transition: "deadlock fixed".into(),
            },
            lifecycle_status: EpisodeLifecycle::Closed,
            boundary_status: BoundaryStatus::Confirmed,
            source_watermark: 1,
            semantic_watermark: 1,
            confirmation_watermark: 1,
            capture_watermark: 1,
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
        }
    }

    fn sample_digest(
        ep: &WorkEpisode,
        outcome_score: Option<u8>,
        has_exploration: Option<bool>,
        has_user_correction: Option<bool>,
    ) -> SemanticDigest {
        SemanticDigest {
            semantic_digest_id: SemanticDigestId::new_v7(),
            episode_id: Some(ep.episode_id),
            episode_revision_id: Some(ep.revision_id),
            task_id: Some(ep.task_id),
            repository_id: ep.repository_instance_id,
            worktree_id: ep.worktree_instance_id,
            from_watermark: 0,
            to_watermark: 1,
            episode_source_watermark: Some(1),
            episode_confirmation_watermark: Some(1),
            trigger: SemanticDigestTrigger::EpisodeFinalization,
            status: SemanticDigestStatus::LlmEnriched,
            selected_direct_refs: vec!["obs:019d0000-0000-7000-8000-000000000001".into()],
            application: SemanticDigestApplication {
                decision_delta: vec![SemanticStructuredDelta {
                    label: "lock_order".into(),
                    value: "Acquire lock_a before lock_b".into(),
                    direct_refs: Vec::new(),
                }],
                failed_routes: Vec::new(),
                outcome_delta: Vec::new(),
                open_loops: Vec::new(),
                resolved_items: Vec::new(),
                progress_delta: Vec::new(),
                omissions: Vec::new(),
                candidates: Vec::new(),
                completeness: SemanticCompleteness::Complete,
                approach: Some("1. Enforced lock ordering.".into()),
                key_insight: Some("Lock ordering prevents AB-BA deadlock.".into()),
                outcome_score,
                has_exploration,
                has_user_correction,
            },
            model_id: "test-model".into(),
            prompt_hash: [1; 32],
            schema_version: 1,
            algorithm_revision: "semantic_synthesis_v2".into(),
            effective_config_hash: [2; 32],
            job_fingerprint: [3; 32],
            created_at_us: 1_796_469_600_000_000,
            source_target: None,
        }
    }

    #[test]
    fn digest_eligibility_enforces_layered_value_gate_and_outcome_score_routing() {
        let ep = sample_episode(true);
        let ep_no_repo = sample_episode(false);

        // No exploration and no user correction -> skipped.
        let routine = sample_digest(&ep, Some(90), Some(false), Some(false));
        assert_eq!(digest_eligibility(&routine, &ep), None);

        // Missing repo scope -> skipped.
        let high_no_repo = sample_digest(&ep_no_repo, Some(90), Some(true), Some(false));
        assert_eq!(digest_eligibility(&high_no_repo, &ep_no_repo), None);

        // Low outcome_score (< 40) with exploration -> atoms only, no procedure.
        let failed_lesson = sample_digest(&ep, Some(25), Some(true), Some(false));
        assert_eq!(
            digest_eligibility(&failed_lesson, &ep),
            Some(AssetExtractionEligibility {
                allow_atoms: true,
                allow_procedure: false,
            })
        );

        // High outcome_score (>= 40) with user correction -> both atoms and procedure.
        let verified_win = sample_digest(&ep, Some(85), Some(false), Some(true));
        assert_eq!(
            digest_eligibility(&verified_win, &ep),
            Some(AssetExtractionEligibility {
                allow_atoms: true,
                allow_procedure: true,
            })
        );
    }
}
