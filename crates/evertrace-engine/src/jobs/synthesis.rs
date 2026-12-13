use evertrace_domain::{
    config::LlmConfig,
    ids::{CommandId, JobId, SemanticDerivationRunId, SemanticDigestId},
    procedure::{ProcedureDraft, ProcedureScope},
    revision::RevisionId,
    semantic::{
        AtomDraft, AtomProposalPayload, AtomProvenance, AtomScope, DerivationQuotaUsage,
        DerivationRunStatus, EpistemicStatus, ProposalCreatedBy, ProposalEligibility,
        ProposalPayload, ProposalTargetId, ProposalTargetKind, SemanticCandidate,
        SemanticDerivationRun, SemanticDigest, SemanticDigestApplication, SemanticDigestStatus,
        SemanticDigestTrigger, ValidityInterval,
    },
    work::{AssignmentStatus, EpisodeLifecycle, PendingSemanticInterval, WorkEpisode},
};
use evertrace_store::projections::CurrentFacts;
use evertrace_store::{
    DurableJob, EventScope, JobBudget, JobStatus, JobTerminalAudit, JobTerminalOutcome,
    JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    ObjectDeletionCandidateAdmissionView, SegmentationCurrentView, SemanticCurrentView, SourceKind,
};

use crate::{
    provider::{
        ProtectedDeltaItem, ProtectedDeltaKind, ProtectedSemanticInput, ProviderAtomOperation,
        ProviderError, ProviderProcedureOperation, ProviderSemanticApplication,
        ProviderSemanticCandidate, SEMANTIC_SCHEMA_VERSION, SemanticProvider,
        canonical_prompt_hash,
    },
    semantic::{
        DeletionAwareProposalResolution, ProposalCommandContext, ProposalResolution,
        RevisionProposalService, SubmitProposalRequest,
    },
};

pub(crate) const KIND: &str = evertrace_store::SEMANTIC_SYNTHESIS_JOB_KIND;
const DAY_US: i64 = 86_400_000_000;

struct CurrentRefIndex {
    kinds: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
}

impl CurrentRefIndex {
    fn new(current: &CurrentFacts, selected_refs: &[String]) -> Self {
        let selected = selected_refs
            .iter()
            .collect::<std::collections::BTreeSet<_>>();
        let mut kinds =
            std::collections::BTreeMap::<String, std::collections::BTreeSet<String>>::new();
        for row in current.other_rows() {
            let Some(kind) = row.object_kind.as_ref() else {
                continue;
            };
            for reference in [row.object_id.as_ref(), row.current_revision_id.as_ref()]
                .into_iter()
                .flatten()
                .filter(|reference| selected.contains(reference))
            {
                kinds
                    .entry(reference.clone())
                    .or_default()
                    .insert(kind.clone());
            }
        }
        for reference in selected_refs {
            if let Ok(id) = reference.parse::<evertrace_domain::ids::SourceReceiptId>()
                && current.source_receipt(id).is_some()
                && id.to_string() == *reference
            {
                kinds
                    .entry(reference.clone())
                    .or_default()
                    .insert("source_receipt".into());
            }
            if let Ok(id) = reference.parse::<evertrace_domain::ids::SourceObservationId>()
                && id.to_string() == *reference
            {
                if current.source_observation(id).is_some() {
                    kinds
                        .entry(reference.clone())
                        .or_default()
                        .insert("source_observation".into());
                }
                if current.evidence_surface(id).is_some() {
                    kinds
                        .entry(reference.clone())
                        .or_default()
                        .insert("evidence_surface".into());
                }
            }
        }
        Self { kinds }
    }

    fn direct_source(&self, reference: &str) -> bool {
        self.kinds.get(reference).is_some_and(|kinds| {
            kinds.iter().any(|kind| {
                !matches!(
                    kind.as_str(),
                    "semantic_digest" | "semantic_derivation_run" | "scenario" | "wiki_projection"
                )
            })
        })
    }

    fn proposal_evidence(&self, reference: &str) -> bool {
        self.kinds.get(reference).is_some_and(|kinds| {
            kinds.iter().any(|kind| {
                matches!(
                    kind.as_str(),
                    "source_receipt"
                        | "source_observation"
                        | "evidence_surface"
                        | "result_evidence"
                        | "work_artifact"
                        | "atom_revision"
                )
            })
        })
    }
}

/// Fully resolved input for one claim. Source job anchors are resolved through
/// their immutable receipts; this is not a second durable target codec.
pub enum SynthesisTarget {
    Episode(RevisionId),
    Source {
        source: evertrace_domain::semantic::SemanticSourceTarget,
        after_sequence: u64,
        through_sequence: u64,
    },
}

pub(crate) mod session_summary;

pub struct SynthesisRequest<'a> {
    pub current: &'a CurrentFacts,
    pub target: SynthesisTarget,
    pub trigger: SemanticDigestTrigger,
    pub direct_delta: Vec<ProtectedDeltaItem>,
    pub selected_direct_refs: Vec<String>,
    pub command_id: CommandId,
    pub occurred_at_us: i64,
    pub algorithm_revision: String,
    pub effective_config_hash: [u8; 32],
}

pub(crate) struct PreparedSynthesis {
    input: ProtectedSemanticInput,
    physical_only: bool,
    fingerprint: [u8; 32],
    prompt_hash: [u8; 32],
    daily: DerivationQuotaUsage,
    evidence_refs: Vec<String>,
    input_omission: Option<evertrace_domain::semantic::SemanticOmission>,
    target: SynthesisTarget,
    trigger: SemanticDigestTrigger,
    command_id: CommandId,
    occurred_at_us: i64,
    algorithm_revision: String,
    effective_config_hash: [u8; 32],
}

type EpisodeJobPreparation =
    Result<(Result<PreparedSynthesis, SynthesisResolution>, EventScope), JournalCommand>;

impl SynthesisRequest<'_> {
    fn source_target(&self) -> Option<&evertrace_domain::semantic::SemanticSourceTarget> {
        match &self.target {
            SynthesisTarget::Source { source, .. } => Some(source),
            SynthesisTarget::Episode(_) => None,
        }
    }

    fn interval(
        &self,
        episode: Option<&WorkEpisode>,
    ) -> Result<(u64, u64), crate::semantic::SemanticServiceError> {
        target_interval(&self.target, episode)
    }
}

pub enum SynthesisResolution {
    NoDelta,
    Audit {
        run: SemanticDerivationRun,
        command: JournalCommand,
    },
    Success {
        digest: Box<SemanticDigest>,
        run: SemanticDerivationRun,
        episode: Option<Box<WorkEpisode>>,
        command: JournalCommand,
    },
}

#[derive(Clone)]
pub struct SynthesisPlanner {
    pub(crate) llm: LlmConfig,
    pub(crate) provider: Option<SemanticProvider>,
    prompt_hash: [u8; 32],
    concurrency: std::sync::Arc<crate::provider::ProviderConcurrency>,
    pub(crate) inventory: Option<super::InventoryWorker>,
}

impl SynthesisPlanner {
    pub fn new(llm: LlmConfig) -> Self {
        let concurrency = crate::provider::ProviderConcurrency::new(llm.max_concurrency);
        let provider =
            SemanticProvider::with_concurrency(&llm, std::sync::Arc::clone(&concurrency)).ok();
        Self {
            llm,
            provider,
            prompt_hash: canonical_prompt_hash(),
            concurrency,
            inventory: None,
        }
    }

    pub(crate) fn share_concurrency(
        &mut self,
        concurrency: std::sync::Arc<crate::provider::ProviderConcurrency>,
    ) {
        concurrency.set_limit(self.llm.max_concurrency);
        self.concurrency = concurrency;
        self.provider =
            SemanticProvider::with_concurrency(&self.llm, std::sync::Arc::clone(&self.concurrency))
                .ok();
    }

    pub fn with_inventory(mut self, inventory: Option<super::InventoryWorker>) -> Self {
        self.inventory = inventory;
        self
    }

    pub(crate) fn reconfigured(
        &self,
        llm: LlmConfig,
    ) -> Result<Self, crate::provider::ProviderError> {
        let provider = match SemanticProvider::with_concurrency(
            &llm,
            std::sync::Arc::clone(&self.concurrency),
        ) {
            Ok(provider) => Some(provider),
            Err(crate::provider::ProviderError::Disabled) => None,
            Err(error) => return Err(error),
        };
        Ok(Self {
            llm,
            provider,
            prompt_hash: self.prompt_hash,
            concurrency: std::sync::Arc::clone(&self.concurrency),
            inventory: self.inventory.clone(),
        })
    }

    pub(crate) fn activate_limit(&self) {
        self.concurrency.set_limit(self.llm.max_concurrency);
    }

    pub fn durable_jobs(
        &self,
        current: &CurrentFacts,
        effective_config_hash: [u8; 32],
        covered: &std::collections::BTreeSet<(String, u64, [u8; 32])>,
        limit: usize,
        max_wall_time: std::time::Duration,
    ) -> Result<Vec<DurableJob>, crate::semantic::SemanticServiceError> {
        self.durable_jobs_for_episodes(
            current_synthesis_episodes(current)?.into_values(),
            effective_config_hash,
            covered,
            limit,
            max_wall_time,
        )
    }

    pub(crate) fn durable_jobs_for_episodes(
        &self,
        episodes: impl Iterator<Item = WorkEpisode>,
        effective_config_hash: [u8; 32],
        covered: &std::collections::BTreeSet<(String, u64, [u8; 32])>,
        limit: usize,
        max_wall_time: std::time::Duration,
    ) -> Result<Vec<DurableJob>, crate::semantic::SemanticServiceError> {
        if limit == 0 || limit > 32 {
            return Err(crate::semantic::SemanticServiceError::InvalidInput);
        }
        let budget = self.durable_budget(max_wall_time)?;
        let mut episodes = episodes
            .filter(|episode| synthesis_trigger(episode).is_some())
            .filter(|episode| {
                !covered.contains(&(
                    format!(
                        "{KIND}:{}:{}:{}",
                        episode.revision_id, episode.semantic_watermark, episode.source_watermark
                    ),
                    episode.revision_generation,
                    effective_config_hash,
                ))
            })
            .collect::<Vec<_>>();
        episodes.sort_by_key(|episode| {
            let high_signal = !episode.phase_contract.primary_targets.is_empty()
                || !episode.open_loops.is_empty()
                || matches!(
                    episode.phase_contract.phase_kind,
                    evertrace_domain::work::PhaseKind::Implement
                        | evertrace_domain::work::PhaseKind::Diagnose
                        | evertrace_domain::work::PhaseKind::Verify
                        | evertrace_domain::work::PhaseKind::Design
                        | evertrace_domain::work::PhaseKind::Recover
                        | evertrace_domain::work::PhaseKind::Deliver
                );
            (
                episode.lifecycle_status != EpisodeLifecycle::Closed,
                !high_signal,
                std::cmp::Reverse(episode.source_watermark),
                episode.revision_id,
            )
        });
        episodes.truncate(limit);
        episodes
            .into_iter()
            .map(|episode| {
                Ok(DurableJob {
                    job_id: JobId::new_v7(),
                    idempotency_key: format!(
                        "{KIND}:{}:{}:{}",
                        episode.revision_id, episode.semantic_watermark, episode.source_watermark
                    ),
                    target_revision: episode.revision_id.to_string(),
                    target_watermark: episode.source_watermark,
                    target_generation: episode.revision_generation,
                    kind: KIND.into(),
                    algorithm_revision: KIND.into(),
                    model_id: Some(self.llm.model.clone()),
                    priority: if episode.lifecycle_status == EpisodeLifecycle::Closed {
                        0
                    } else {
                        10
                    },
                    state: JobStatus::Queued,
                    attempt: 1,
                    backoff_until_us: None,
                    config_hash: effective_config_hash,
                    budget: budget.clone(),
                    terminal: None,
                    lease_until_us: None,
                })
            })
            .collect()
    }

    pub async fn execute_durable_job(
        &self,
        current: &CurrentFacts,
        job: &DurableJob,
        effective_config_hash: [u8; 32],
        occurred_at_us: i64,
        max_wall_time: std::time::Duration,
    ) -> Result<JournalCommand, crate::semantic::SemanticServiceError> {
        let input = scheduled_input(current, job)?;
        let prepared = self.prepare_episode_job(
            current,
            job,
            effective_config_hash,
            occurred_at_us,
            max_wall_time,
            input,
        )?;
        let (prepared, scope) = match prepared {
            Ok(value) => value,
            Err(command) => return Ok(command),
        };
        let resolution = match prepared {
            Ok(prepared) => {
                let started = std::time::Instant::now();
                let derived = self.derive_prepared(&prepared, || async { Ok(()) }).await;
                self.finish_prepared(prepared, current, derived, started.elapsed())
                    .await?
            }
            Err(resolution) => resolution,
        };
        durable_resolution(job, resolution, occurred_at_us, scope, false)
    }

    fn prepare_episode_job(
        &self,
        current: &CurrentFacts,
        job: &DurableJob,
        effective_config_hash: [u8; 32],
        occurred_at_us: i64,
        max_wall_time: std::time::Duration,
        input: EpisodeJobInput,
    ) -> Result<EpisodeJobPreparation, crate::semantic::SemanticServiceError> {
        let expected_budget = self.durable_budget(max_wall_time)?;
        if job.state != JobStatus::Leased
            || !self.job_is_current(job, effective_config_hash, &expected_budget)
        {
            return Err(crate::semantic::SemanticServiceError::InvalidInput);
        }
        let EpisodeJobInput {
            episode,
            trigger,
            delta: direct_delta,
            refs: selected_direct_refs,
            input_omission,
            physical_only,
        } = input;
        if direct_delta.is_empty() {
            let mut terminal = job.clone();
            terminal.state = JobStatus::Failed;
            terminal.lease_until_us = None;
            terminal.terminal = Some(Box::new(JobTerminalAudit {
                outcome: JobTerminalOutcome::Failed,
                reason: JobTerminalReason::Unsupported,
                result_ref: Some(job.target_revision.clone()),
            }));
            return JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft {
                    occurred_at_us,
                    source_kind: SourceKind::System,
                    scope: EventScope {
                        task_id: Some(episode.task_id.to_string()),
                        workstream_id: Some(episode.workstream_id.to_string()),
                        ..EventScope::default()
                    },
                    causation_id: None,
                    correlation_id: None,
                    effective_config_hash: job.config_hash,
                    algorithm_revision: job.algorithm_revision.clone(),
                    payload: JournalPayload::JobState(terminal),
                }],
            )
            .map(Err)
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput);
        }
        let mut resolution = self.prepare(
            SynthesisRequest {
                current,
                target: SynthesisTarget::Episode(episode.revision_id),
                trigger,
                direct_delta,
                selected_direct_refs,
                command_id: CommandId::new_v7(),
                occurred_at_us,
                algorithm_revision: job.algorithm_revision.clone(),
                effective_config_hash: job.config_hash,
            },
            input_omission,
        )?;
        if let Ok(prepared) = &mut resolution {
            prepared.physical_only = physical_only;
        }
        Ok(Ok((
            resolution,
            EventScope {
                task_id: Some(episode.task_id.to_string()),
                workstream_id: Some(episode.workstream_id.to_string()),
                ..EventScope::default()
            },
        )))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_owned_episode_job<F, Fut>(
        &self,
        current: CurrentFacts,
        job: &DurableJob,
        occurred_at_us: i64,
        max_wall_time: std::time::Duration,
        writer: &crate::WriterHandle,
        access: (
            &evertrace_capture::RuntimeSnapshot,
            Option<&evertrace_codex::CodexCapabilities>,
        ),
        admission: F,
    ) -> Result<JournalCommand, crate::semantic::SemanticServiceError>
    where
        F: Fn(Vec<String>) -> Fut + Sync,
        Fut: std::future::Future<Output = Result<(), ProviderError>> + Send,
    {
        let cas = evertrace_capture::CasStore::open_existing(access.0.cas_dir.clone()).ok();
        if let Ok(evertrace_domain::semantic::SemanticJobTarget::Episode(revision_id)) =
            evertrace_domain::semantic::SemanticJobTarget::parse(&job.target_revision)
            && let Ok(episode) = current_episode(&current, revision_id)
            && !episode.source_observation_refs.is_empty()
        {
            return Box::pin(session_summary::execute_session_episode_job(
                self,
                current,
                job,
                episode,
                occurred_at_us,
                max_wall_time,
                writer,
                cas.as_ref(),
                admission,
            ))
            .await;
        }
        let input = scheduled_input_with_cas(&current, job, cas.as_ref())?;
        let mut all_episode_refs = input
            .episode
            .source_observation_refs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        all_episode_refs.sort();
        let episode_for_audit = input.episode.clone();
        let preparation = self.prepare_episode_job(
            &current,
            job,
            job.config_hash,
            occurred_at_us,
            max_wall_time,
            input,
        )?;
        drop(current);
        let (prepared, scope) = match preparation {
            Ok(value) => value,
            Err(command) => return Ok(command),
        };
        let resolution = match prepared {
            Ok(prepared) => {
                let started = std::time::Instant::now();
                let check_all = || {
                    let selected = prepared.input.source_refs.clone();
                    let extra = all_episode_refs.clone();
                    let admission = &admission;
                    async move {
                        admission(selected).await?;
                        if extra.len() > 64 {
                            for chunk in extra.chunks(64) {
                                admission(chunk.to_vec()).await?;
                            }
                        }
                        Ok(())
                    }
                };
                let derived = self.derive_prepared(&prepared, check_all).await;
                let elapsed = started.elapsed();
                admission(prepared.input.source_refs.clone())
                    .await
                    .map_err(|_| crate::semantic::SemanticServiceError::BaseConflict)?;
                if all_episode_refs.len() > 64 {
                    for chunk in all_episode_refs.chunks(64) {
                        admission(chunk.to_vec())
                            .await
                            .map_err(|_| crate::semantic::SemanticServiceError::BaseConflict)?;
                    }
                }
                match derived {
                    Ok(value) => {
                        let current = writer
                            .project_current(true)
                            .await
                            .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;
                        self.finish_prepared(prepared, &current, Ok(value), elapsed)
                            .await?
                    }
                    Err(error) => self.audit_provider_error(
                        prepared,
                        Some(&episode_for_audit),
                        error,
                        elapsed,
                    )?,
                }
            }
            Err(resolution) => resolution,
        };
        let retry_transient = !all_episode_refs.is_empty();
        durable_resolution(job, resolution, occurred_at_us, scope, retry_transient)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn retry_failed_session_episode_jobs<'a>(
        &self,
        jobs: &[DurableJob],
        ready_episodes: impl IntoIterator<Item = &'a WorkEpisode>,
        effective_config_hash: [u8; 32],
        budget: &JobBudget,
        now_us: i64,
        limit: usize,
    ) -> Vec<DurableJob> {
        if !self.llm.enabled || limit == 0 {
            return Vec::new();
        }
        let by_revision = ready_episodes
            .into_iter()
            .filter(|episode| {
                !episode.source_observation_refs.is_empty() && synthesis_trigger(episode).is_some()
            })
            .map(|episode| (episode.revision_id.to_string(), episode))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut retries = Vec::new();
        for job in jobs {
            let reason = job.terminal.as_deref().map(|audit| audit.reason);
            let transient_retryable = matches!(
                reason,
                Some(JobTerminalReason::SourceUnavailable | JobTerminalReason::BudgetExhausted)
            ) && job.attempt < 6
                && job
                    .backoff_until_us
                    .is_some_and(|deadline| deadline <= now_us);
            let schema_retry_once = reason == Some(JobTerminalReason::Unsupported)
                && job.algorithm_revision == KIND
                && job.attempt <= 2
                && job
                    .backoff_until_us
                    .is_none_or(|deadline| deadline <= now_us);
            if job.kind != KIND
                || !job.idempotency_key.starts_with("semantic_synthesis_v1:")
                || job.state != JobStatus::Failed
                || job.config_hash != effective_config_hash
                || (!transient_retryable && !schema_retry_once)
            {
                continue;
            }
            let Some(episode) = by_revision.get(&job.target_revision) else {
                continue;
            };
            if job.target_watermark != episode.source_watermark
                || job.target_generation != episode.revision_generation
            {
                continue;
            }
            let Some(next_attempt) = job.attempt.checked_add(1) else {
                continue;
            };
            let mut retry = job.clone();
            retry.state = JobStatus::Queued;
            retry.attempt = next_attempt;
            retry.backoff_until_us = None;
            retry.lease_until_us = None;
            retry.terminal = None;
            if self.job_is_current(&retry, effective_config_hash, budget) {
                retries.push(retry);
            }
        }
        retries.sort_by_key(|job| (std::cmp::Reverse(job.target_watermark), job.job_id));
        retries.truncate(limit);
        retries
    }

    pub(crate) fn job_identity_is_current(
        &self,
        job: &DurableJob,
        effective_config_hash: [u8; 32],
    ) -> bool {
        synthesis_identity_is_current(&self.llm, job, effective_config_hash)
    }

    pub(crate) fn job_is_current(
        &self,
        job: &DurableJob,
        effective_config_hash: [u8; 32],
        budget: &JobBudget,
    ) -> bool {
        self.job_identity_is_current(job, effective_config_hash) && job.budget == *budget
    }

    pub(crate) fn durable_budget(
        &self,
        max_wall_time: std::time::Duration,
    ) -> Result<JobBudget, crate::semantic::SemanticServiceError> {
        synthesis_budget(&self.llm, max_wall_time)
    }

    pub(crate) fn remaining_daily_wall_time(
        &self,
        current: &CurrentFacts,
        occurred_at_us: i64,
    ) -> Result<std::time::Duration, crate::semantic::SemanticServiceError> {
        if occurred_at_us < 0 {
            return Err(crate::semantic::SemanticServiceError::InvalidInput);
        }
        let used_wall_time_us = recorded_daily_usage_current(current, occurred_at_us)?.wall_time_us;
        Ok(std::time::Duration::from_micros(
            self.llm
                .daily_wall_time_budget
                .seconds()
                .saturating_mul(1_000_000)
                .saturating_sub(used_wall_time_us),
        ))
    }

    pub async fn execute(
        &self,
        request: SynthesisRequest<'_>,
    ) -> Result<SynthesisResolution, crate::semantic::SemanticServiceError> {
        self.execute_admitted(request, || async { Ok(()) }, None)
            .await
    }

    async fn execute_admitted<F, Fut>(
        &self,
        request: SynthesisRequest<'_>,
        admission: F,
        input_omission: Option<evertrace_domain::semantic::SemanticOmission>,
    ) -> Result<SynthesisResolution, crate::semantic::SemanticServiceError>
    where
        F: Fn() -> Fut + Sync,
        Fut: std::future::Future<Output = Result<(), ProviderError>> + Send,
    {
        let current = request.current;
        let prepared = match self.prepare(request, input_omission)? {
            Ok(prepared) => prepared,
            Err(resolution) => return Ok(resolution),
        };
        let started = std::time::Instant::now();
        let derived = self.derive_prepared(&prepared, admission).await;
        self.finish_prepared(prepared, current, derived, started.elapsed())
            .await
    }

    fn prepare(
        &self,
        mut request: SynthesisRequest<'_>,
        input_omission: Option<evertrace_domain::semantic::SemanticOmission>,
    ) -> Result<Result<PreparedSynthesis, SynthesisResolution>, crate::semantic::SemanticServiceError>
    {
        let original_ref_count = request.selected_direct_refs.len();
        request.selected_direct_refs.sort();
        request.selected_direct_refs.dedup();
        if request.selected_direct_refs.is_empty()
            || request.selected_direct_refs.len() > 256
            || request.selected_direct_refs.len() != original_ref_count
            || request.direct_delta.is_empty()
            || request.direct_delta.len() > 64
            || request.occurred_at_us < 0
            || request.direct_delta.iter().any(|item| {
                item.value.trim().is_empty()
                    || item.value.len() > 4096
                    || item.value.chars().any(char::is_control)
                    || item.direct_refs.len() > 256
                    || item.direct_refs.is_empty()
                    || !item.direct_refs.windows(2).all(|pair| pair[0] < pair[1])
                    || item.direct_refs.iter().any(|reference| {
                        request
                            .selected_direct_refs
                            .binary_search(reference)
                            .is_err()
                    })
            })
        {
            return Err(crate::semantic::SemanticServiceError::InvalidInput);
        }
        let ref_index = CurrentRefIndex::new(request.current, &request.selected_direct_refs);
        let flattened = request
            .direct_delta
            .iter()
            .flat_map(|item| item.direct_refs.iter().cloned())
            .collect::<Vec<_>>();
        let unique = flattened.iter().collect::<std::collections::BTreeSet<_>>();
        if unique.into_iter().cloned().collect::<Vec<_>>() != request.selected_direct_refs {
            return Err(crate::semantic::SemanticServiceError::InvalidInput);
        }
        if request
            .selected_direct_refs
            .iter()
            .any(|reference| !ref_index.direct_source(reference))
        {
            return Err(crate::semantic::SemanticServiceError::InvalidInput);
        }
        let episode = match &request.target {
            SynthesisTarget::Episode(revision) => {
                Some(current_episode(request.current, *revision)?)
            }
            SynthesisTarget::Source {
                source,
                after_sequence,
                through_sequence,
            } => {
                if request.trigger != SemanticDigestTrigger::SourceMessages {
                    return Err(crate::semantic::SemanticServiceError::InvalidInput);
                }
                crate::session_import::source_summary_receipts(
                    request.current,
                    source,
                    *after_sequence,
                    *through_sequence,
                    &request.selected_direct_refs,
                )
                .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
                None
            }
        };
        if episode.as_ref().is_some_and(|episode| {
            episode.semantic_watermark >= episode.source_watermark
                || episode.pending_semantic_delta
                    != Some(PendingSemanticInterval {
                        after_watermark: episode.semantic_watermark,
                        through_watermark: episode.source_watermark,
                    })
                || request.trigger == SemanticDigestTrigger::EpisodeFinalization
                    && episode.lifecycle_status != EpisodeLifecycle::Closed
                || request.trigger != SemanticDigestTrigger::EpisodeFinalization
                    && episode.lifecycle_status != EpisodeLifecycle::Open
        }) {
            return Err(crate::semantic::SemanticServiceError::InvalidInput);
        }
        let (from_watermark, to_watermark) = request.interval(episode.as_ref())?;
        let prompt_hash = if request.source_target().is_some() {
            crate::provider::source_prompt_hash()
        } else {
            self.prompt_hash
        };
        let fingerprint = if let Some(episode) = &episode {
            evertrace_domain::semantic::job_fingerprint(
                episode.episode_id,
                episode.revision_id,
                episode.semantic_watermark,
                episode.source_watermark,
                &request.selected_direct_refs,
                &self.llm.model,
                &prompt_hash,
                SEMANTIC_SCHEMA_VERSION,
                &request.algorithm_revision,
                &request.effective_config_hash,
            )
        } else {
            evertrace_domain::semantic::source_job_fingerprint(
                request
                    .source_target()
                    .ok_or(crate::semantic::SemanticServiceError::InvalidInput)?,
                from_watermark,
                to_watermark,
                &request.selected_direct_refs,
                &self.llm.model,
                &prompt_hash,
                SEMANTIC_SCHEMA_VERSION,
                &request.algorithm_revision,
                &request.effective_config_hash,
            )
        }
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
        let prior = prior_runs(request.current)?;
        if prior.iter().any(|run| {
            run.status == DerivationRunStatus::Succeeded
                && (run.job_fingerprint == fingerprint
                    || request.source_target().is_some_and(|source| {
                        run.source_target.as_ref() == Some(source)
                            && run.from_watermark < to_watermark
                            && from_watermark < run.to_watermark
                    }))
        }) {
            return Ok(Err(SynthesisResolution::NoDelta));
        }
        let daily = daily_usage(&prior, request.occurred_at_us);
        let episode_successes = prior
            .iter()
            .filter(|run| {
                episode
                    .as_ref()
                    .is_some_and(|episode| run.episode_id == Some(episode.episode_id))
                    && run.status == DerivationRunStatus::Succeeded
            })
            .count();
        let input = ProtectedSemanticInput {
            episode_id: episode.as_ref().map(|episode| episode.episode_id),
            episode_revision_id: episode.as_ref().map(|episode| episode.revision_id),
            task_id: episode.as_ref().map(|episode| episode.task_id),
            from_watermark,
            to_watermark,
            trigger: trigger_name(request.trigger),
            direct_delta: request.direct_delta.clone(),
            source_refs: request.selected_direct_refs.clone(),
            stage_trace: episode
                .as_ref()
                .map(|episode| {
                    crate::procedure::StageTrace::compile_rows(
                        request.current.other_rows(),
                        episode,
                    )
                })
                .transpose()?,
            source_target: request.source_target().cloned(),
        };
        let estimated_input = u64::try_from(
            serde_json::to_vec(&input)
                .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?
                .len()
                .div_ceil(4),
        )
        .unwrap_or(u64::MAX);
        let quota_blocked = episode.as_ref().is_some_and(|episode| {
            self.llm.episode_enrichment == evertrace_domain::config::EpisodeEnrichment::Off
                || episode.lifecycle_status == EpisodeLifecycle::Open
                    && episode_successes
                        >= usize::from(self.llm.max_episode_enrichments.saturating_sub(1))
                || episode.lifecycle_status != EpisodeLifecycle::Open
                    && episode_successes >= usize::from(self.llm.max_episode_enrichments)
        }) || !super::llm_budget::quota_has_pre_call_capacity(
            &self.llm,
            daily,
            estimated_input,
        );
        if quota_blocked {
            return audit_resolution(
                self,
                &request,
                episode.as_ref(),
                fingerprint,
                DerivationRunStatus::BudgetExhausted,
                DerivationQuotaUsage::default(),
            )
            .map(Err);
        }
        match &self.provider {
            Some(_) => {}
            None => {
                return audit_resolution(
                    self,
                    &request,
                    episode.as_ref(),
                    fingerprint,
                    DerivationRunStatus::ProviderUnavailable,
                    DerivationQuotaUsage::default(),
                )
                .map(Err);
            }
        };
        let evidence_refs = request
            .selected_direct_refs
            .iter()
            .filter(|reference| ref_index.proposal_evidence(reference))
            .cloned()
            .collect();
        Ok(Ok(PreparedSynthesis {
            input,
            physical_only: false,
            fingerprint,
            prompt_hash,
            daily,
            evidence_refs,
            input_omission,
            target: request.target,
            trigger: request.trigger,
            command_id: request.command_id,
            occurred_at_us: request.occurred_at_us,
            algorithm_revision: request.algorithm_revision,
            effective_config_hash: request.effective_config_hash,
        }))
    }

    async fn derive_prepared<F, Fut>(
        &self,
        prepared: &PreparedSynthesis,
        admission: F,
    ) -> Result<crate::provider::ProviderDerivation, ProviderError>
    where
        F: Fn() -> Fut + Sync,
        Fut: std::future::Future<Output = Result<(), ProviderError>> + Send,
    {
        self.provider
            .as_ref()
            .ok_or(ProviderError::Disabled)?
            .derive_admitted(&prepared.input, &admission)
            .await
    }

    fn audit_provider_error(
        &self,
        prepared: PreparedSynthesis,
        episode: Option<&WorkEpisode>,
        error: ProviderError,
        elapsed: std::time::Duration,
    ) -> Result<SynthesisResolution, crate::semantic::SemanticServiceError> {
        let (status, calls) = provider_error_audit_parts(error);
        let (from_watermark, to_watermark) = target_interval(&prepared.target, episode)?;
        let source_target = match &prepared.target {
            SynthesisTarget::Source { source, .. } => Some(source.clone()),
            SynthesisTarget::Episode(_) => None,
        };
        let run = build_derivation_run(
            self,
            episode,
            (from_watermark, to_watermark),
            prepared.input.source_refs,
            prepared.fingerprint,
            status,
            DerivationQuotaUsage {
                calls,
                wall_time_us: u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
                ..DerivationQuotaUsage::default()
            },
            prepared.algorithm_revision.clone(),
            prepared.effective_config_hash,
            prepared.occurred_at_us,
            source_target,
        );
        run.validate()
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
        let command = JournalCommand::new(
            prepared.command_id,
            vec![JournalEventDraft::runtime(
                prepared.occurred_at_us,
                prepared.effective_config_hash,
                &prepared.algorithm_revision,
                JournalPayload::SemanticDerivationRunRecorded(Box::new(run.clone())),
            )],
        )
        .map_err(crate::semantic::SemanticServiceError::Store)?;
        Ok(SynthesisResolution::Audit { run, command })
    }

    async fn finish_prepared(
        &self,
        prepared: PreparedSynthesis,
        current: &CurrentFacts,
        derived: Result<crate::provider::ProviderDerivation, ProviderError>,
        elapsed: std::time::Duration,
    ) -> Result<SynthesisResolution, crate::semantic::SemanticServiceError> {
        let PreparedSynthesis {
            input,
            physical_only,
            fingerprint,
            prompt_hash,
            daily,
            evidence_refs,
            input_omission,
            target,
            trigger,
            command_id,
            occurred_at_us,
            algorithm_revision,
            effective_config_hash,
        } = prepared;
        let request = SynthesisRequest {
            current,
            target,
            trigger,
            direct_delta: Vec::new(),
            selected_direct_refs: input.source_refs.clone(),
            command_id,
            occurred_at_us,
            algorithm_revision,
            effective_config_hash,
        };
        let episode = match &request.target {
            SynthesisTarget::Episode(revision) => Some(current_episode(current, *revision)?),
            SynthesisTarget::Source { .. } => None,
        };
        let from_watermark = input.from_watermark;
        let to_watermark = input.to_watermark;
        let derived = match derived {
            Ok(value) => value,
            Err(error) => {
                let prepared = PreparedSynthesis {
                    input,
                    physical_only,
                    fingerprint,
                    prompt_hash,
                    daily,
                    evidence_refs,
                    input_omission,
                    target: request.target,
                    trigger: request.trigger,
                    command_id: request.command_id,
                    occurred_at_us: request.occurred_at_us,
                    algorithm_revision: request.algorithm_revision,
                    effective_config_hash: request.effective_config_hash,
                };
                return self.audit_provider_error(prepared, episode.as_ref(), error, elapsed);
            }
        };
        let post_usage = DerivationQuotaUsage {
            input_tokens: derived.input_tokens,
            output_tokens: derived.output_tokens,
            calls: 1,
            wall_time_us: derived.wall_time_us,
        };
        if !super::llm_budget::quota_allows_additional(&self.llm, daily, post_usage) {
            return audit_resolution(
                self,
                &request,
                episode.as_ref(),
                fingerprint,
                DerivationRunStatus::BudgetExhausted,
                post_usage,
            );
        }
        let application = if physical_only {
            physical_progress_only(derived.application, &input.direct_delta)
        } else {
            Ok(derived.application)
        };
        let mut application = match application.and_then(|application| {
            materialize_application(
                application,
                episode.as_ref(),
                &evidence_refs,
                request.occurred_at_us,
                input.stage_trace.as_ref(),
            )
        }) {
            Ok(value) => value,
            Err(_) => {
                return audit_resolution(
                    self,
                    &request,
                    episode.as_ref(),
                    fingerprint,
                    DerivationRunStatus::SchemaRejected,
                    DerivationQuotaUsage {
                        input_tokens: derived.input_tokens,
                        output_tokens: derived.output_tokens,
                        calls: 1,
                        wall_time_us: derived.wall_time_us,
                    },
                );
            }
        };
        if let Some(omission) = input_omission {
            if application.omissions.len() == 64 {
                application.omissions.pop();
            }
            application.omissions.push(omission);
            if application.completeness
                == evertrace_domain::semantic::SemanticCompleteness::Complete
            {
                application.completeness =
                    evertrace_domain::semantic::SemanticCompleteness::Partial;
            }
        }
        if !physical_only {
            append_unreferenced_input_omission(&mut application, &request.selected_direct_refs);
        }
        if let Some(episode) = &episode {
            isolate_invalid_candidates(&mut application, episode, request.current)?;
        }
        let coverage = match (application.candidates.first(), &self.inventory) {
            (Some(SemanticCandidate::ProcedureProposal { payload, .. }), Some(inventory)) => {
                if let Some(draft) = payload.draft() {
                    match inventory
                        .procedure_coverage(request.current, draft, &evidence_refs)
                        .await
                    {
                        Ok(coverage) => Some(coverage),
                        Err(
                            crate::semantic::SemanticServiceError::InvalidInput
                            | crate::semantic::SemanticServiceError::BaseConflict,
                        ) => {
                            application.candidates.clear();
                            None
                        }
                        Err(error) => return Err(error),
                    }
                } else {
                    application.candidates.clear();
                    None
                }
            }
            _ => None,
        };
        if let (Some(coverage), Some(candidate)) = (&coverage, application.candidates.first_mut()) {
            coverage.apply_incremental_boundary(candidate);
        }
        if let Some(episode) = &episode {
            isolate_invalid_candidates(&mut application, episode, request.current)?;
        }
        let digest_id = SemanticDigestId::new_v7();
        let mut digest = SemanticDigest {
            semantic_digest_id: digest_id,
            episode_id: input.episode_id,
            episode_revision_id: input.episode_revision_id,
            task_id: input.task_id,
            repository_id: episode
                .as_ref()
                .and_then(|episode| episode.repository_instance_id)
                .or_else(|| request.source_target().map(|source| source.repository_id)),
            worktree_id: episode
                .as_ref()
                .and_then(|episode| episode.worktree_instance_id)
                .or_else(|| request.source_target().map(|source| source.worktree_id)),
            from_watermark,
            to_watermark,
            episode_source_watermark: episode.as_ref().map(|episode| episode.source_watermark),
            episode_confirmation_watermark: episode
                .as_ref()
                .map(|episode| episode.confirmation_watermark),
            trigger: request.trigger,
            selected_direct_refs: request.selected_direct_refs.clone(),
            application,
            model_id: self.llm.model.clone(),
            prompt_hash,
            schema_version: SEMANTIC_SCHEMA_VERSION,
            algorithm_revision: request.algorithm_revision.clone(),
            effective_config_hash: request.effective_config_hash,
            job_fingerprint: fingerprint,
            status: SemanticDigestStatus::LlmEnriched,
            created_at_us: request.occurred_at_us,
            source_target: request.source_target().cloned(),
        };
        if digest.validate().is_err() {
            return audit_resolution(
                self,
                &request,
                episode.as_ref(),
                fingerprint,
                DerivationRunStatus::SchemaRejected,
                DerivationQuotaUsage {
                    input_tokens: derived.input_tokens,
                    output_tokens: derived.output_tokens,
                    calls: 1,
                    wall_time_us: derived.wall_time_us,
                },
            );
        }
        let run = run(
            self,
            &request,
            episode.as_ref(),
            fingerprint,
            DerivationRunStatus::Succeeded,
            DerivationQuotaUsage {
                input_tokens: derived.input_tokens,
                output_tokens: derived.output_tokens,
                calls: 1,
                wall_time_us: derived.wall_time_us.max(1),
            },
        )?;
        let mut payloads = if episode.is_some() {
            proposal_payloads(
                &mut digest,
                request.current,
                &request,
                &evidence_refs,
                coverage.as_ref(),
            )?
        } else {
            Vec::new()
        };
        let successor = episode
            .as_ref()
            .map(|episode| build_episode_successor(episode, digest_id, &digest.application))
            .transpose()?;
        payloads.extend([
            JournalPayload::SemanticDigestRecorded(Box::new(digest.clone())),
            JournalPayload::SemanticDerivationRunRecorded(Box::new(run.clone())),
        ]);
        if let Some(successor) = &successor {
            payloads.push(JournalPayload::WorkEpisodeRecorded(successor.clone()));
        }
        let command = command(&request, payloads)?;
        Ok(SynthesisResolution::Success {
            digest: Box::new(digest),
            run,
            episode: successor,
            command,
        })
    }
}

fn retry_not_before(run: &SemanticDerivationRun, attempt: u32) -> Option<i64> {
    match run.status {
        DerivationRunStatus::BudgetExhausted => {
            Some((run.created_at_us / DAY_US + 1).saturating_mul(DAY_US))
        }
        DerivationRunStatus::ProviderUnavailable | DerivationRunStatus::ProviderFailed => Some(
            run.created_at_us
                .saturating_add(i64::try_from(run.quota_usage.wall_time_us).unwrap_or(i64::MAX))
                .saturating_add(
                    5_000_000_i64.saturating_mul(1_i64 << (attempt / 2).saturating_sub(1).min(4)),
                ),
        ),
        _ => None,
    }
}

fn durable_resolution(
    job: &DurableJob,
    resolution: SynthesisResolution,
    occurred_at_us: i64,
    scope: EventScope,
    retry_transient: bool,
) -> Result<JournalCommand, crate::semantic::SemanticServiceError> {
    let backoff = match &resolution {
        SynthesisResolution::Audit { run, .. }
            if retry_transient || run.source_target.is_some() =>
        {
            retry_not_before(run, job.attempt)
        }
        _ => None,
    };
    let (mut events, outcome, reason, result_ref) = match resolution {
        SynthesisResolution::NoDelta => (
            Vec::new(),
            JobTerminalOutcome::Succeeded,
            JobTerminalReason::Completed,
            Some(job.target_revision.clone()),
        ),
        SynthesisResolution::Audit { run, command } => {
            let reason =
                match run.status {
                    DerivationRunStatus::BudgetExhausted => JobTerminalReason::BudgetExhausted,
                    DerivationRunStatus::ProviderUnavailable
                    | DerivationRunStatus::ProviderFailed => JobTerminalReason::SourceUnavailable,
                    DerivationRunStatus::PlannerNotAdmitted
                    | DerivationRunStatus::SchemaRejected => JobTerminalReason::Unsupported,
                    DerivationRunStatus::Succeeded => JobTerminalReason::IntegrityFailure,
                };
            (
                command.events().to_vec(),
                JobTerminalOutcome::Failed,
                reason,
                Some(run.derivation_run_id.to_string()),
            )
        }
        SynthesisResolution::Success {
            digest, command, ..
        } => (
            command.events().to_vec(),
            JobTerminalOutcome::Succeeded,
            JobTerminalReason::Completed,
            Some(digest.semantic_digest_id.to_string()),
        ),
    };
    let mut terminal = job.clone();
    terminal.state = match outcome {
        JobTerminalOutcome::Succeeded => JobStatus::Succeeded,
        JobTerminalOutcome::Failed => JobStatus::Failed,
    };
    terminal.lease_until_us = None;
    terminal.backoff_until_us = backoff;
    terminal.terminal = Some(Box::new(JobTerminalAudit {
        outcome,
        reason,
        result_ref,
    }));
    events.push(JournalEventDraft {
        occurred_at_us,
        source_kind: SourceKind::System,
        scope,
        causation_id: None,
        correlation_id: None,
        effective_config_hash: job.config_hash,
        algorithm_revision: job.algorithm_revision.clone(),
        payload: JournalPayload::JobState(terminal),
    });
    JournalCommand::new(CommandId::new_v7(), events)
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)
}

pub(crate) fn current_synthesis_episodes(
    current: &CurrentFacts,
) -> Result<
    std::collections::BTreeMap<evertrace_domain::ids::WorkEpisodeId, WorkEpisode>,
    crate::semantic::SemanticServiceError,
> {
    let mut episodes_by_id =
        std::collections::BTreeMap::<evertrace_domain::ids::WorkEpisodeId, WorkEpisode>::new();
    for row in current
        .other_rows()
        .iter()
        .filter(|row| row.object_kind.as_deref() == Some("work_episode"))
    {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(crate::semantic::SemanticServiceError::InvalidInput)?,
        )
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
        let JournalPayload::WorkEpisodeRecorded(episode) = payload else {
            return Err(crate::semantic::SemanticServiceError::InvalidInput);
        };
        match episodes_by_id.get(&episode.episode_id) {
            Some(existing) if existing.revision_generation == episode.revision_generation => {
                return Err(crate::semantic::SemanticServiceError::ImmutableConflict);
            }
            Some(existing) if existing.revision_generation > episode.revision_generation => {}
            _ => {
                episodes_by_id.insert(episode.episode_id, *episode);
            }
        }
    }
    Ok(episodes_by_id)
}

pub(crate) fn synthesis_trigger(episode: &WorkEpisode) -> Option<SemanticDigestTrigger> {
    episode.pending_semantic_delta?;
    if episode.lifecycle_status == EpisodeLifecycle::Closed {
        let valuable = episode.pending_delta_stats.high_value_signal_count != 0
            || !episode.failure_refs.is_empty()
            || !episode.completed_outcome_refs.is_empty()
            || !episode.selected_outcome_refs.is_empty()
            || !episode.verification_refs.is_empty()
            || !episode.open_loops.is_empty()
            || !episode.source_observation_refs.is_empty();
        return valuable.then_some(SemanticDigestTrigger::EpisodeFinalization);
    }
    (episode.lifecycle_status == EpisodeLifecycle::Open
        && (episode.pending_delta_stats.selected_token_count >= 1024
            || episode.pending_delta_stats.meaningful_burst_count >= 4))
        .then_some(SemanticDigestTrigger::BudgetBackstop)
}

pub(crate) fn synthesis_identity_is_current(
    llm: &LlmConfig,
    job: &DurableJob,
    effective_config_hash: [u8; 32],
) -> bool {
    job.kind == KIND
        && job.algorithm_revision == KIND
        && !job.idempotency_key.starts_with("semantic_synthesis_v2:")
        && job.model_id.as_deref() == Some(llm.model.as_str())
        && job.config_hash == effective_config_hash
}

pub(crate) const SYNTHESIS_JOB_MAX_INPUT_TOKENS: u64 = 100_000;
pub(crate) const SYNTHESIS_JOB_MAX_OUTPUT_TOKENS: u64 = 8_192;

pub(crate) fn synthesis_budget(
    llm: &LlmConfig,
    max_wall_time: std::time::Duration,
) -> Result<JobBudget, crate::semantic::SemanticServiceError> {
    let max_wall_time_ms = llm
        .timeout
        .seconds()
        .saturating_mul(1_000)
        .min(u64::try_from(max_wall_time.as_millis()).unwrap_or(u64::MAX))
        .min(llm.daily_wall_time_budget.seconds().saturating_mul(1_000));
    if max_wall_time_ms == 0 {
        return Err(crate::semantic::SemanticServiceError::InvalidInput);
    }
    Ok(JobBudget {
        max_items: 256,
        max_bytes: Some(512 * 1024),
        max_input_tokens: Some(
            llm.daily_input_token_budget
                .clamp(1, SYNTHESIS_JOB_MAX_INPUT_TOKENS),
        ),
        max_output_tokens: Some(
            llm.daily_output_token_budget
                .clamp(1, SYNTHESIS_JOB_MAX_OUTPUT_TOKENS),
        ),
        max_calls: Some(1),
        max_wall_time_ms,
    })
}

pub(crate) fn synthesis_target_is_current(current: &CurrentFacts, job: &DurableJob) -> bool {
    match evertrace_domain::semantic::SemanticJobTarget::parse(&job.target_revision) {
        Ok(evertrace_domain::semantic::SemanticJobTarget::Episode(revision_id)) => {
            let Ok(episode) = current_episode(current, revision_id) else {
                return false;
            };
            if synthesis_trigger(&episode).is_none()
                || job.target_watermark != episode.source_watermark
                || job.target_generation != episode.revision_generation
            {
                return false;
            }
            if !episode.source_observation_refs.is_empty() {
                return session_episode_has_live_receipts(current, &episode);
            }
            scheduled_input(current, job).is_ok()
        }
        Ok(evertrace_domain::semantic::SemanticJobTarget::Source { .. }) | Err(_) => false,
    }
}

pub(super) fn suppressed_source_refs(
    current: &CurrentFacts,
    obs_refs: &[evertrace_domain::ids::SourceObservationId],
) -> Result<std::collections::BTreeSet<String>, crate::semantic::SemanticServiceError> {
    let mut ref_strings = obs_refs.iter().map(ToString::to_string).collect::<Vec<_>>();
    ref_strings.sort();
    ref_strings.dedup();
    let mut suppressed = std::collections::BTreeSet::new();
    for chunk in ref_strings.chunks(64) {
        let view = evertrace_store::ObjectDeletionCandidateAdmissionView::for_source_refs_current(
            current, chunk,
        )?;
        for reference in chunk {
            if view.source_refs_suppressed(std::slice::from_ref(reference))? {
                suppressed.insert(reference.clone());
            }
        }
    }
    Ok(suppressed)
}

fn session_episode_has_live_receipts(current: &CurrentFacts, episode: &WorkEpisode) -> bool {
    let target = episode
        .source_observation_refs
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let Ok(suppressed) = suppressed_source_refs(current, &episode.source_observation_refs) else {
        return false;
    };
    target.iter().any(|obs_id| {
        if suppressed.contains(&obs_id.to_string()) {
            return false;
        }
        let Some((obs, _)) = current.source_observation(*obs_id) else {
            return false;
        };
        let Some((receipt, _)) = current.source_receipt(obs.source_receipt_ref) else {
            return false;
        };
        receipt.source_observation_id == *obs_id
            && receipt.unsupported_record_classification.is_none()
    })
}

struct EpisodeJobInput {
    episode: WorkEpisode,
    trigger: SemanticDigestTrigger,
    delta: Vec<ProtectedDeltaItem>,
    refs: Vec<String>,
    input_omission: Option<evertrace_domain::semantic::SemanticOmission>,
    physical_only: bool,
}

fn scheduled_input(
    current: &CurrentFacts,
    job: &DurableJob,
) -> Result<EpisodeJobInput, crate::semantic::SemanticServiceError> {
    scheduled_input_with_cas(current, job, None)
}

fn scheduled_input_with_cas(
    current: &CurrentFacts,
    job: &DurableJob,
    cas: Option<&evertrace_capture::CasStore>,
) -> Result<EpisodeJobInput, crate::semantic::SemanticServiceError> {
    let evertrace_domain::semantic::SemanticJobTarget::Episode(revision_id) =
        evertrace_domain::semantic::SemanticJobTarget::parse(&job.target_revision)
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?
    else {
        return Err(crate::semantic::SemanticServiceError::InvalidInput);
    };
    let episode = current_episode(current, revision_id)?;
    let trigger =
        synthesis_trigger(&episode).ok_or(crate::semantic::SemanticServiceError::InvalidInput)?;
    if job.target_watermark != episode.source_watermark
        || job.target_generation != episode.revision_generation
    {
        return Err(crate::semantic::SemanticServiceError::BaseConflict);
    }
    if !episode.source_observation_refs.is_empty() {
        return direct_session_episode_input(current, episode, trigger, cas);
    }
    let task_id = episode.task_id.to_string();
    let authority = SegmentationCurrentView::from_rows(current.frontier(), current.other_rows())
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
    let mut ordered = Vec::new();
    for (surface, seq) in current
        .evidence_surfaces()
        .filter(|(_, seq)| *seq > episode.semantic_watermark && *seq <= episode.source_watermark)
    {
        surface
            .validate()
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
        if surface
            .task_id
            .map(|task_id| task_id.to_string())
            .as_deref()
            != Some(task_id.as_str())
        {
            continue;
        }
        let reference = surface.source_observation_revision_ref.to_string();
        let Some(operation) = authority
            .operation_for_observation(surface.source_observation_revision_ref)
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?
        else {
            continue;
        };
        let Some(binding) = authority.binding(operation.operation_id) else {
            continue;
        };
        if binding.assignment_status != AssignmentStatus::Resolved
            || binding.primary_binding.task_id != Some(episode.task_id)
            || binding.primary_binding.workstream_id != Some(episode.workstream_id)
            || binding.primary_binding.episode_id != Some(episode.episode_id)
        {
            continue;
        }
        ordered.push((seq, reference, surface));
    }
    ordered.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    let dropped_by_cap = ordered.len() > 64;
    if dropped_by_cap {
        ordered.truncate(64);
    }
    let mut refs = Vec::with_capacity(ordered.len());
    let mut delta = Vec::with_capacity(ordered.len());
    let mut truncated_refs = Vec::new();
    for (_seq, reference, surface) in ordered {
        let (value, was_truncated) = bounded_protected_text(&surface.protected_text);
        if was_truncated {
            truncated_refs.push(reference.clone());
        }
        refs.push(reference.clone());
        delta.push(ProtectedDeltaItem {
            kind: ProtectedDeltaKind::Progress,
            value,
            direct_refs: vec![reference],
        });
    }
    refs.sort();
    truncated_refs.sort();
    let input_omission = if !truncated_refs.is_empty() || dropped_by_cap {
        Some(evertrace_domain::semantic::SemanticOmission {
            category: "episode_input_budget".into(),
            reason: match (!truncated_refs.is_empty(), dropped_by_cap) {
                (true, true) => {
                    "Long protected inputs were head+tail clipped to 4096 bytes and excess inputs beyond 64 items were omitted.".into()
                }
                (true, false) => {
                    "Long protected inputs were head+tail clipped to 4096 bytes; omitted middle segments were not summarized.".into()
                }
                (false, true) => "Excess protected inputs beyond 64 items were omitted.".into(),
                (false, false) => unreachable!(),
            },
            direct_refs: truncated_refs,
        })
    } else {
        None
    };
    Ok(EpisodeJobInput {
        episode,
        trigger,
        delta,
        refs,
        input_omission,
        physical_only: false,
    })
}

pub(super) fn build_episode_successor(
    episode: &WorkEpisode,
    digest_id: SemanticDigestId,
    application: &SemanticDigestApplication,
) -> Result<Box<WorkEpisode>, crate::semantic::SemanticServiceError> {
    let mut successor = episode.clone();
    successor.revision_id = RevisionId::new_v7();
    successor.predecessor_revision_id = Some(episode.revision_id);
    successor.revision_generation = episode
        .revision_generation
        .checked_add(1)
        .ok_or(crate::semantic::SemanticServiceError::InvalidInput)?;
    successor.semantic_watermark = episode.source_watermark;
    successor.pending_semantic_delta = None;
    successor.semantic_digest_refs.push(digest_id.to_string());
    successor.semantic_digest_refs.sort();
    for item in &application.open_loops {
        let text = if item.label.trim().is_empty() {
            item.value.trim().to_owned()
        } else {
            format!("{}: {}", item.label.trim(), item.value.trim())
        };
        let (bounded, _) = bounded_protected_text_with_limit(&text, 4096);
        if !bounded.trim().is_empty() {
            successor.open_loops.push(bounded);
        }
    }
    successor.open_loops.sort();
    successor.open_loops.dedup();
    successor.open_loops.truncate(64);
    episode
        .validate_successor(&successor)
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
    Ok(Box::new(successor))
}

pub(super) fn for_each_episode_receipt<F>(
    current: &CurrentFacts,
    episode: &WorkEpisode,
    mut visit: F,
) -> Result<(), crate::semantic::SemanticServiceError>
where
    F: FnMut(String, &evertrace_domain::evidence::SourceReceipt, u64),
{
    let target = episode
        .source_observation_refs
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let suppressed = suppressed_source_refs(current, &episode.source_observation_refs)?;
    for obs_id in target {
        let reference = obs_id.to_string();
        if suppressed.contains(&reference) {
            continue;
        }
        let Some((obs, _)) = current.source_observation(obs_id) else {
            continue;
        };
        let Some((receipt, journal_seq)) = current.source_receipt(obs.source_receipt_ref) else {
            continue;
        };
        if receipt.source_observation_id != obs_id
            || receipt.unsupported_record_classification.is_some()
        {
            continue;
        }
        visit(reference, &receipt, journal_seq);
    }
    Ok(())
}

fn direct_session_episode_input(
    current: &CurrentFacts,
    episode: WorkEpisode,
    trigger: SemanticDigestTrigger,
    cas: Option<&evertrace_capture::CasStore>,
) -> Result<EpisodeJobInput, crate::semantic::SemanticServiceError> {
    struct DirectEntry {
        source_instance_id: evertrace_domain::evidence::SourceInstanceId,
        source_revision: evertrace_domain::evidence::SourceRevision,
        source_sequence: u64,
        event_time_us: i64,
        journal_seq: u64,
        obs_id: evertrace_domain::ids::SourceObservationId,
        reference: String,
        is_message: bool,
        is_other_role: bool,
        text: String,
    }
    let mut raw_entries = Vec::new();
    for_each_episode_receipt(current, &episode, |reference, receipt, journal_seq| {
        let Some((is_message, text)) =
            crate::segmentation::session_episode::extract_synthesis_text(current, cas, receipt)
        else {
            return;
        };
        raw_entries.push(DirectEntry {
            source_instance_id: receipt.source_instance_id.clone(),
            source_revision: receipt.source_revision.clone(),
            source_sequence: receipt.source_sequence,
            event_time_us: receipt.event_time_us,
            journal_seq,
            obs_id: receipt.source_observation_id,
            reference,
            is_message,
            is_other_role: receipt.observation_role
                == evertrace_domain::evidence::ObservationRole::Other,
            text,
        });
    })?;
    crate::segmentation::session_episode::sort_source_chronological(&mut raw_entries, |entry| {
        crate::segmentation::session_episode::SourceOrderKey {
            source_instance_id: &entry.source_instance_id,
            source_revision: &entry.source_revision,
            source_sequence: entry.source_sequence,
            event_time_us: entry.event_time_us,
            journal_seq: entry.journal_seq,
            obs_id: entry.obs_id,
        }
    });

    // Deduplicate adjacent response_item + event_msg mirror copies while preferring
    // the canonical ObservationRole::Message observation reference.
    let mut deduped: Vec<DirectEntry> = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        if let Some(prev) = deduped.last_mut()
            && prev.is_message
            && entry.is_message
            && prev.is_other_role != entry.is_other_role
            && prev.text == entry.text
        {
            if prev.is_other_role && !entry.is_other_role {
                *prev = entry;
            }
            continue;
        }
        deduped.push(entry);
    }

    let dropped_by_cap = deduped.len() > 64;
    let selected = if dropped_by_cap {
        let mut msg_indices = Vec::new();
        let mut tool_indices = Vec::new();
        for (idx, entry) in deduped.iter().enumerate() {
            if entry.is_message {
                msg_indices.push(idx);
            } else {
                tool_indices.push(idx);
            }
        }
        let mut chosen = std::collections::BTreeSet::new();
        if msg_indices.len() <= 64 {
            chosen.extend(msg_indices.iter().copied());
            let remaining = 64 - chosen.len();
            if remaining > 0 && !tool_indices.is_empty() {
                let head = remaining / 2;
                let tail = remaining - head;
                chosen.extend(tool_indices.iter().take(head).copied());
                chosen.extend(
                    tool_indices
                        .iter()
                        .skip(tool_indices.len().saturating_sub(tail))
                        .copied(),
                );
            }
        } else {
            chosen.extend(msg_indices.iter().take(32).copied());
            chosen.extend(
                msg_indices
                    .iter()
                    .skip(msg_indices.len().saturating_sub(32))
                    .copied(),
            );
        }
        deduped
            .into_iter()
            .enumerate()
            .filter_map(|(idx, entry)| chosen.contains(&idx).then_some(entry))
            .collect::<Vec<_>>()
    } else {
        deduped
    };

    const DIRECT_SESSION_INPUT_MAX_BYTES: usize = 72 * 1024;
    let per_item_limit = if selected.is_empty() {
        4096
    } else {
        let total_raw = selected
            .iter()
            .map(|entry| entry.text.len().min(4096).saturating_add(160))
            .sum::<usize>();
        if total_raw > DIRECT_SESSION_INPUT_MAX_BYTES {
            (DIRECT_SESSION_INPUT_MAX_BYTES / selected.len())
                .saturating_sub(160)
                .clamp(256, 4096)
        } else {
            4096
        }
    };

    let mut refs = Vec::with_capacity(selected.len());
    let mut delta = Vec::with_capacity(selected.len());
    let mut truncated_refs = Vec::new();
    let mut used_bytes = 0_usize;
    let mut dropped_by_bytes = false;
    for entry in selected {
        let (value, was_truncated) = bounded_protected_text_with_limit(&entry.text, per_item_limit);
        if value.trim().is_empty() {
            continue;
        }
        let item_bytes = serde_json::to_vec(&value)
            .map(|bytes| bytes.len())
            .unwrap_or(value.len())
            .saturating_add(entry.reference.len())
            .saturating_add(128);
        if !delta.is_empty()
            && used_bytes.saturating_add(item_bytes) > DIRECT_SESSION_INPUT_MAX_BYTES
        {
            dropped_by_bytes = true;
            continue;
        }
        used_bytes = used_bytes.saturating_add(item_bytes);
        if was_truncated {
            truncated_refs.push(entry.reference.clone());
        }
        refs.push(entry.reference.clone());
        delta.push(ProtectedDeltaItem {
            kind: ProtectedDeltaKind::Progress,
            value,
            direct_refs: vec![entry.reference],
        });
    }
    refs.sort();
    truncated_refs.sort();
    let dropped_any = dropped_by_cap || dropped_by_bytes;
    let input_omission = if !truncated_refs.is_empty() || dropped_any {
        Some(evertrace_domain::semantic::SemanticOmission {
            category: "episode_input_budget".into(),
            reason: match (!truncated_refs.is_empty(), dropped_any) {
                (true, true) => concat!(
                    "Long protected inputs were head+tail clipped and excess episode ",
                    "observations were omitted to stay within the provider request budget."
                )
                .into(),
                (true, false) => concat!(
                    "Long protected inputs were head+tail clipped within the provider ",
                    "request budget; omitted middle segments were not summarized."
                )
                .into(),
                (false, true) => concat!(
                    "Excess episode observations were omitted within the provider request ",
                    "budget after prioritizing conversation messages and head+tail tool rows."
                )
                .into(),
                (false, false) => unreachable!(),
            },
            direct_refs: truncated_refs,
        })
    } else {
        None
    };
    Ok(EpisodeJobInput {
        episode,
        trigger,
        delta,
        refs,
        input_omission,
        physical_only: false,
    })
}

fn sanitize_single_line(input: &str) -> std::borrow::Cow<'_, str> {
    if !input.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(input.trim());
    }
    let mut out = String::with_capacity(input.len());
    let mut in_control = false;
    for ch in input.chars() {
        if ch.is_control() {
            if !in_control {
                out.push(' ');
                in_control = true;
            }
        } else {
            out.push(ch);
            in_control = false;
        }
    }
    let trimmed = out.trim();
    if trimmed.len() == out.len() {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Owned(trimmed.to_owned())
    }
}

pub(crate) fn bounded_protected_text(protected_text: &str) -> (String, bool) {
    bounded_protected_text_with_limit(protected_text, 4096)
}

pub(crate) fn bounded_protected_text_with_limit(
    protected_text: &str,
    max_bytes: usize,
) -> (String, bool) {
    const OMITTED_MARKER: &str = " ... [omitted middle] ... ";

    let clean = sanitize_single_line(protected_text);
    if clean.len() <= max_bytes {
        return (clean.into_owned(), false);
    }
    if max_bytes <= OMITTED_MARKER.len() + 2 {
        let end = clean.floor_char_boundary(max_bytes);
        return (clean[..end].trim_end().to_owned(), true);
    }
    let content_budget = max_bytes - OMITTED_MARKER.len();
    let head_budget = content_budget / 2;
    let tail_budget = content_budget - head_budget;
    let head_end = clean.floor_char_boundary(head_budget);
    let tail_start = clean.ceil_char_boundary(clean.len() - tail_budget);
    let head = clean[..head_end].trim_end();
    let tail = clean[tail_start..].trim_start();
    let mut out = String::with_capacity(head.len() + OMITTED_MARKER.len() + tail.len());
    out.push_str(head);
    out.push_str(OMITTED_MARKER);
    out.push_str(tail);
    (out, true)
}

fn current_episode(
    current: &CurrentFacts,
    revision_id: RevisionId,
) -> Result<WorkEpisode, crate::semantic::SemanticServiceError> {
    let episodes = current
        .other_rows()
        .iter()
        .filter(|row| row.object_kind.as_deref() == Some("work_episode"))
        .map(|row| {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(crate::semantic::SemanticServiceError::InvalidInput)?,
            )
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
            match payload {
                JournalPayload::WorkEpisodeRecorded(value) => Ok(*value),
                _ => Err(crate::semantic::SemanticServiceError::InvalidInput),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let matching = episodes
        .iter()
        .filter(|episode| episode.revision_id == revision_id)
        .collect::<Vec<_>>();
    let [episode] = matching.as_slice() else {
        return Err(crate::semantic::SemanticServiceError::ImmutableConflict);
    };
    let newer = episodes.iter().any(|candidate| {
        candidate.episode_id == episode.episode_id
            && candidate.revision_generation > episode.revision_generation
    });
    if newer {
        return Err(crate::semantic::SemanticServiceError::BaseConflict);
    }
    Ok((*episode).clone())
}

pub(crate) fn recorded_daily_usage(
    snapshot: &evertrace_store::ProjectionSnapshot,
    occurred_at_us: i64,
) -> Result<DerivationQuotaUsage, crate::semantic::SemanticServiceError> {
    recorded_daily_usage_rows(&snapshot.rows, occurred_at_us)
}

pub(crate) fn recorded_daily_usage_current(
    current: &CurrentFacts,
    occurred_at_us: i64,
) -> Result<DerivationQuotaUsage, crate::semantic::SemanticServiceError> {
    recorded_daily_usage_rows(current.other_rows(), occurred_at_us)
}

fn recorded_daily_usage_rows(
    rows: &[evertrace_store::ObjectRow],
    occurred_at_us: i64,
) -> Result<DerivationQuotaUsage, crate::semantic::SemanticServiceError> {
    if occurred_at_us < 0 {
        return Err(crate::semantic::SemanticServiceError::InvalidInput);
    }
    Ok(daily_usage(&prior_runs_rows(rows)?, occurred_at_us))
}

pub(crate) struct DailyLlmUsage<'a> {
    jobs: std::collections::BTreeMap<JobId, &'a DurableJob>,
    claims: std::collections::BTreeMap<JobId, u32>,
    usage: DerivationQuotaUsage,
    run_command: Option<CommandId>,
    day_start_us: i64,
}

impl<'a> DailyLlmUsage<'a> {
    pub(crate) fn new(jobs: &'a [DurableJob], at: i64) -> Self {
        Self {
            jobs: jobs
                .iter()
                .filter(|job| {
                    job.model_id.is_some()
                        && matches!(
                            job.kind.as_str(),
                            "semantic_synthesis_v1"
                                | "procedure_review_v1"
                                | super::asset_extraction::KIND
                                | super::procedure_distillation::KIND
                                | super::deep_dream::KIND
                                | crate::segmentation::refinement::KIND
                                | evertrace_store::SESSION_SEGMENTATION_JOB_KIND
                        )
                })
                .map(|job| (job.job_id, job))
                .collect(),
            claims: Default::default(),
            usage: Default::default(),
            run_command: None,
            day_start_us: at / DAY_US * DAY_US,
        }
    }

    pub(crate) fn day_start_us(&self) -> i64 {
        self.day_start_us
    }

    pub(crate) fn extend(
        &mut self,
        rows: &[evertrace_store::JournalRow],
    ) -> Result<(), evertrace_store::StoreError> {
        for row in rows.iter().filter(|row| {
            row.occurred_at_us >= self.day_start_us
                && row.occurred_at_us < self.day_start_us.saturating_add(DAY_US)
        }) {
            match row.payload()? {
                JournalPayload::SemanticDerivationRunRecorded(run) => {
                    let actual = daily_usage(&[*run], self.day_start_us);
                    self.usage.input_tokens =
                        self.usage.input_tokens.saturating_add(actual.input_tokens);
                    self.usage.output_tokens = self
                        .usage
                        .output_tokens
                        .saturating_add(actual.output_tokens);
                    self.usage.calls = self.usage.calls.saturating_add(actual.calls);
                    self.usage.wall_time_us =
                        self.usage.wall_time_us.saturating_add(actual.wall_time_us);
                    self.run_command = Some(row.command_id);
                }
                JournalPayload::SemanticDigestRecorded(digest)
                    if digest.status == SemanticDigestStatus::DeterministicOnly =>
                {
                    self.run_command = Some(row.command_id);
                }
                JournalPayload::JobState(job)
                    if (job.kind == "semantic_synthesis_v1"
                        && self.run_command == Some(row.command_id))
                        || (self.jobs.contains_key(&job.job_id)
                            && ((job.kind != "semantic_synthesis_v1"
                                && job.state == JobStatus::Succeeded)
                                || (job.state == JobStatus::Failed
                                    && matches!(
                                        job.terminal.as_deref().map(|t| t.reason),
                                        Some(
                                            JobTerminalReason::StaleGeneration
                                                | JobTerminalReason::Unsupported
                                        )
                                    )))) =>
                {
                    if let Some(count) = self.claims.get_mut(&job.job_id) {
                        *count = count.saturating_sub(1);
                    }
                }
                JournalPayload::JobLease(lease) if self.jobs.contains_key(&lease.job_id) => {
                    let count = self.claims.entry(lease.job_id).or_default();
                    *count = count.saturating_add(1);
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> DerivationQuotaUsage {
        for (id, job) in self.jobs {
            let count = self
                .claims
                .get(&id)
                .copied()
                .unwrap_or(0)
                .max(u32::from(job.state == JobStatus::Leased));
            let reserved = claim_reservation(job);
            self.usage.input_tokens = self
                .usage
                .input_tokens
                .saturating_add(reserved.input_tokens.saturating_mul(u64::from(count)));
            self.usage.output_tokens = self
                .usage
                .output_tokens
                .saturating_add(reserved.output_tokens.saturating_mul(u64::from(count)));
            self.usage.calls = self
                .usage
                .calls
                .saturating_add(reserved.calls.saturating_mul(count));
            self.usage.wall_time_us = self
                .usage
                .wall_time_us
                .saturating_add(reserved.wall_time_us.saturating_mul(u64::from(count)));
        }
        self.usage
    }
}

pub(crate) fn claim_reservation(job: &DurableJob) -> DerivationQuotaUsage {
    DerivationQuotaUsage {
        input_tokens: job
            .budget
            .max_input_tokens
            .unwrap_or(0)
            .min(SYNTHESIS_JOB_MAX_INPUT_TOKENS),
        output_tokens: job
            .budget
            .max_output_tokens
            .unwrap_or(0)
            .min(SYNTHESIS_JOB_MAX_OUTPUT_TOKENS),
        calls: job.budget.max_calls.unwrap_or(0),
        wall_time_us: job.budget.max_wall_time_ms.saturating_mul(1000),
    }
}

#[derive(serde::Deserialize)]
pub(super) struct PriorRunSummary {
    pub(super) episode_id: Option<evertrace_domain::ids::WorkEpisodeId>,
    pub(super) from_watermark: u64,
    pub(super) to_watermark: u64,
    pub(super) job_fingerprint: [u8; 32],
    pub(super) status: DerivationRunStatus,
    pub(super) quota_usage: DerivationQuotaUsage,
    pub(super) created_at_us: i64,
    #[serde(default)]
    pub(super) source_target: Option<evertrace_domain::semantic::SemanticSourceTarget>,
}

#[derive(serde::Deserialize)]
struct PriorRunEnvelope {
    kind: String,
    value: PriorRunSummary,
}

pub(super) trait RunUsage {
    fn created_at_us(&self) -> i64;
    fn quota_usage(&self) -> &DerivationQuotaUsage;
}

impl RunUsage for PriorRunSummary {
    fn created_at_us(&self) -> i64 {
        self.created_at_us
    }
    fn quota_usage(&self) -> &DerivationQuotaUsage {
        &self.quota_usage
    }
}

impl RunUsage for SemanticDerivationRun {
    fn created_at_us(&self) -> i64 {
        self.created_at_us
    }
    fn quota_usage(&self) -> &DerivationQuotaUsage {
        &self.quota_usage
    }
}

fn daily_usage<R: RunUsage>(prior: &[R], occurred_at_us: i64) -> DerivationQuotaUsage {
    prior
        .iter()
        .filter(|run| run.created_at_us() / DAY_US == occurred_at_us / DAY_US)
        .fold(DerivationQuotaUsage::default(), |mut total, run| {
            let usage = run.quota_usage();
            total.input_tokens = total.input_tokens.saturating_add(usage.input_tokens);
            total.output_tokens = total.output_tokens.saturating_add(usage.output_tokens);
            total.calls = total.calls.saturating_add(usage.calls);
            total.wall_time_us = total.wall_time_us.saturating_add(usage.wall_time_us);
            total
        })
}

fn prior_runs(
    current: &CurrentFacts,
) -> Result<Vec<PriorRunSummary>, crate::semantic::SemanticServiceError> {
    prior_runs_rows(current.other_rows())
}

fn prior_runs_rows(
    rows: &[evertrace_store::ObjectRow],
) -> Result<Vec<PriorRunSummary>, crate::semantic::SemanticServiceError> {
    rows.iter()
        .filter(|row| row.object_kind.as_deref() == Some("semantic_derivation_run"))
        .map(|row| {
            let envelope: PriorRunEnvelope = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(crate::semantic::SemanticServiceError::InvalidInput)?,
            )
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
            if envelope.kind == "semantic_derivation_run_recorded" {
                Ok(envelope.value)
            } else {
                Err(crate::semantic::SemanticServiceError::InvalidInput)
            }
        })
        .collect()
}

fn isolate_invalid_candidates(
    application: &mut SemanticDigestApplication,
    episode: &WorkEpisode,
    current: &CurrentFacts,
) -> Result<(), crate::semantic::SemanticServiceError> {
    match validate_candidates(&application.candidates, episode, current) {
        Ok(()) => Ok(()),
        Err(
            crate::semantic::SemanticServiceError::InvalidInput
            | crate::semantic::SemanticServiceError::BaseConflict,
        ) => {
            application.candidates.clear();
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn validate_candidates(
    candidates: &[SemanticCandidate],
    episode: &WorkEpisode,
    current: &CurrentFacts,
) -> Result<(), crate::semantic::SemanticServiceError> {
    if candidates.len() > 1 {
        return Err(crate::semantic::SemanticServiceError::InvalidInput);
    }
    let semantic = SemanticCurrentView::from_rows(current.frontier(), current.other_rows())?;
    for candidate in candidates {
        candidate
            .validate()
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
        match candidate {
            SemanticCandidate::ScenarioPatch {
                scenario_revision_id,
                task_id,
                repository_id,
                worktree_id,
                ..
            } => {
                if task_id != &episode.task_id
                    || repository_id != &episode.repository_instance_id
                    || worktree_id != &episode.worktree_instance_id
                    || !current.other_rows().iter().any(|row| {
                        row.object_kind.as_deref() == Some("scenario")
                            && row.current_revision_id.as_deref()
                                == Some(&scenario_revision_id.to_string())
                    })
                {
                    return Err(crate::semantic::SemanticServiceError::InvalidInput);
                }
            }
            SemanticCandidate::AtomProposal {
                target_id,
                base_revision_id,
                payload,
            } => {
                let expected = evertrace_domain::semantic::AtomScope::Task {
                    task_id: episode.task_id,
                };
                let scopes = atom_payload_scopes(payload);
                if scopes.iter().any(|scope| scope != &&expected) {
                    return Err(crate::semantic::SemanticServiceError::InvalidInput);
                }
                if let Some(target_id) = target_id {
                    let current = semantic
                        .atoms
                        .get(target_id)
                        .ok_or(crate::semantic::SemanticServiceError::InvalidInput)?;
                    if Some(current.revision_id) != *base_revision_id || current.scope != expected {
                        return Err(crate::semantic::SemanticServiceError::InvalidInput);
                    }
                }
            }
            SemanticCandidate::ProcedureProposal {
                target_id,
                base_revision_id,
                payload,
            } => {
                let expected = match (episode.repository_instance_id, episode.worktree_instance_id)
                {
                    (Some(repository_id), Some(worktree_id)) => {
                        evertrace_domain::procedure::ProcedureScope::Worktree {
                            repository_id,
                            worktree_id,
                        }
                    }
                    (Some(repository_id), None) => {
                        evertrace_domain::procedure::ProcedureScope::Repository { repository_id }
                    }
                    _ => return Err(crate::semantic::SemanticServiceError::InvalidInput),
                };
                if payload.draft().is_none_or(|draft| draft.scope != expected) {
                    return Err(crate::semantic::SemanticServiceError::InvalidInput);
                }
                if let Some(target_id) = target_id {
                    let current = crate::procedure::ProcedureUsageCurrentView::from_promotion_rows(
                        current.frontier(),
                        current.other_rows(),
                    )?;
                    if base_revision_id
                        .and_then(|revision| current.current_procedure_by_revision(revision))
                        .is_none_or(|procedure| {
                            procedure.procedure_id != *target_id
                                || procedure.draft.scope != expected
                        })
                    {
                        return Err(crate::semantic::SemanticServiceError::BaseConflict);
                    }
                }
            }
        }
    }
    Ok(())
}

fn physical_progress_only(
    mut provider: ProviderSemanticApplication,
    measurements: &[ProtectedDeltaItem],
) -> Result<ProviderSemanticApplication, crate::semantic::SemanticServiceError> {
    use crate::semantic::SemanticServiceError::InvalidInput;
    if !provider.decision_delta.is_empty()
        || !provider.failed_routes.is_empty()
        || !provider.resolved_items.is_empty()
        || !provider.open_loops.is_empty()
        || !provider.outcome_delta.is_empty()
        || !provider.omissions.is_empty()
        || !provider.candidates.is_empty()
        || provider.progress_delta.is_empty()
    {
        return Err(InvalidInput);
    }
    let mut covered = std::collections::BTreeSet::new();
    for item in &mut provider.progress_delta {
        if item.direct_refs.is_empty()
            || !item.direct_refs.iter().all(|reference| {
                covered.insert(reference.clone())
                    && measurements.iter().any(|measurement| {
                        measurement.direct_refs.contains(reference)
                            && measurement.value == item.value
                    })
            })
        {
            return Err(InvalidInput);
        }
        item.label = "Physical process result".into();
    }
    if covered.len() != measurements.len() {
        return Err(InvalidInput);
    }
    provider.completeness = evertrace_domain::semantic::SemanticCompleteness::Partial;
    Ok(provider)
}

fn materialize_application(
    provider: ProviderSemanticApplication,
    episode: Option<&WorkEpisode>,
    evidence_refs: &[String],
    occurred_at_us: i64,
    stage_trace: Option<&crate::procedure::StageTrace>,
) -> Result<SemanticDigestApplication, crate::semantic::SemanticServiceError> {
    if provider.candidates.len() > 1 || !provider.candidates.is_empty() && episode.is_none() {
        return Err(crate::semantic::SemanticServiceError::InvalidInput);
    }
    let candidates = provider
        .candidates
        .into_iter()
        .map(|candidate| {
            let episode = episode.ok_or(crate::semantic::SemanticServiceError::InvalidInput)?;
            match candidate {
                ProviderSemanticCandidate::ScenarioPatch {
                    scenario_revision_id,
                    current_state_delta,
                    open_loop_delta,
                    outcome_delta,
                } => Ok(SemanticCandidate::ScenarioPatch {
                    scenario_revision_id,
                    task_id: episode.task_id,
                    repository_id: episode.repository_instance_id,
                    worktree_id: episode.worktree_instance_id,
                    current_state_delta,
                    open_loop_delta,
                    outcome_delta,
                }),
                ProviderSemanticCandidate::AtomCandidate {
                    operation,
                    target_id,
                    base_revision_id,
                    atom_kind,
                    value,
                    applicability_expr,
                } => {
                    let draft = AtomDraft {
                        kind: atom_kind,
                        epistemic_status: if atom_kind.is_normative() {
                            EpistemicStatus::NotApplicable
                        } else {
                            EpistemicStatus::Unverified
                        },
                        value: value.into(),
                        scope: AtomScope::Task {
                            task_id: episode.task_id,
                        },
                        applicability_expr,
                        future_cue_lifecycle_exprs: None,
                        validity_interval: ValidityInterval {
                            valid_from_us: occurred_at_us,
                            valid_until_us: None,
                        },
                        provenance: vec![AtomProvenance::LlmDerived],
                        source_observation_refs: Vec::new(),
                        evidence_refs: evidence_refs.to_vec(),
                        supersedes_revision_refs: Vec::new(),
                        supports_revision_refs: Vec::new(),
                        contradicts_revision_refs: Vec::new(),
                    };
                    let payload = match operation {
                        ProviderAtomOperation::Create => AtomProposalPayload::Create { draft },
                        ProviderAtomOperation::Replace => AtomProposalPayload::Replace { draft },
                        ProviderAtomOperation::Reclassify => {
                            AtomProposalPayload::Reclassify { draft }
                        }
                    };
                    Ok(SemanticCandidate::AtomProposal {
                        target_id,
                        base_revision_id,
                        payload: Box::new(payload),
                    })
                }
                ProviderSemanticCandidate::ProcedureCandidate {
                    operation,
                    target_id,
                    base_revision_id,
                    content,
                } => {
                    let scope = match (episode.repository_instance_id, episode.worktree_instance_id)
                    {
                        (Some(repository_id), Some(worktree_id)) => ProcedureScope::Worktree {
                            repository_id,
                            worktree_id,
                        },
                        (Some(repository_id), None) => ProcedureScope::Repository { repository_id },
                        _ => return Err(crate::semantic::SemanticServiceError::InvalidInput),
                    };
                    let content = *content;
                    let draft = ProcedureDraft {
                        scope,
                        title: content.title,
                        summary: content.summary,
                        kind: content.procedure_kind,
                        when: content.when,
                        condition_ir_version: 1,
                        applicability_expr: content.applicability_expr,
                        avoid_expr: content.avoid_expr,
                        completion_expr: content.completion_expr,
                        stage_alignment: content.stage_alignment,
                        actions: content.actions,
                        done: content.done,
                        pitfalls: content.pitfalls,
                        evidence_refs: evidence_refs.to_vec(),
                        support_revision_refs: Vec::new(),
                    };
                    if stage_trace.is_none_or(|trace| !trace.supports(&draft)) {
                        return Err(crate::semantic::SemanticServiceError::InvalidInput);
                    }
                    let payload = match operation {
                        ProviderProcedureOperation::Create => {
                            evertrace_domain::semantic::ProcedureProposalPayload::Create { draft }
                        }
                        ProviderProcedureOperation::Replace => {
                            evertrace_domain::semantic::ProcedureProposalPayload::Replace { draft }
                        }
                    };
                    Ok(SemanticCandidate::ProcedureProposal {
                        target_id,
                        base_revision_id,
                        payload: Box::new(payload),
                    })
                }
            }
        })
        .filter_map(Result::ok)
        .filter(|candidate| !evidence_refs.is_empty() && candidate.validate().is_ok())
        .collect();
    fn canonicalize_deltas(
        mut items: Vec<evertrace_domain::semantic::SemanticStructuredDelta>,
    ) -> Vec<evertrace_domain::semantic::SemanticStructuredDelta> {
        for item in &mut items {
            item.direct_refs.sort();
            item.direct_refs.dedup();
        }
        items
    }
    let mut omissions = provider.omissions;
    for omission in &mut omissions {
        omission.direct_refs.sort();
        omission.direct_refs.dedup();
    }
    Ok(SemanticDigestApplication {
        progress_delta: canonicalize_deltas(provider.progress_delta),
        decision_delta: canonicalize_deltas(provider.decision_delta),
        failed_routes: canonicalize_deltas(provider.failed_routes),
        resolved_items: canonicalize_deltas(provider.resolved_items),
        open_loops: canonicalize_deltas(provider.open_loops),
        outcome_delta: canonicalize_deltas(provider.outcome_delta),
        omissions,
        candidates,
        completeness: provider.completeness,
        approach: None,
        key_insight: None,
        outcome_score: None,
        has_exploration: None,
        has_user_correction: None,
    })
}

fn append_unreferenced_input_omission(
    application: &mut SemanticDigestApplication,
    selected_direct_refs: &[String],
) {
    let cited = [
        &application.progress_delta,
        &application.decision_delta,
        &application.failed_routes,
        &application.resolved_items,
        &application.open_loops,
        &application.outcome_delta,
    ]
    .into_iter()
    .flatten()
    .flat_map(|item| item.direct_refs.iter())
    .chain(
        application
            .omissions
            .iter()
            .flat_map(|item| item.direct_refs.iter()),
    )
    .collect::<std::collections::BTreeSet<_>>();
    if cited.is_empty()
        || cited
            .iter()
            .any(|reference| selected_direct_refs.binary_search(reference).is_err())
    {
        return;
    }
    let unreferenced = selected_direct_refs
        .iter()
        .filter(|reference| !cited.contains(reference))
        .cloned()
        .collect::<Vec<_>>();
    if unreferenced.is_empty() || application.omissions.len() >= 64 {
        return;
    }
    application
        .omissions
        .push(evertrace_domain::semantic::SemanticOmission {
            category: "unreferenced_input".into(),
            reason:
                "Supplied episode observations were not individually cited in model summary items."
                    .into(),
            direct_refs: unreferenced,
        });
    if application.completeness == evertrace_domain::semantic::SemanticCompleteness::Complete {
        application.completeness = evertrace_domain::semantic::SemanticCompleteness::Partial;
    }
}

fn atom_payload_scopes(
    payload: &evertrace_domain::semantic::AtomProposalPayload,
) -> Vec<&evertrace_domain::semantic::AtomScope> {
    use evertrace_domain::semantic::AtomProposalPayload as P;
    match payload {
        P::Create { draft }
        | P::Replace { draft }
        | P::Reclassify { draft }
        | P::Merge { draft, .. } => vec![&draft.scope],
        P::Split { drafts } => drafts.iter().map(|draft| &draft.scope).collect(),
        P::Deprecate { .. } => Vec::new(),
    }
}

fn proposal_payloads(
    digest: &mut SemanticDigest,
    current: &CurrentFacts,
    request: &SynthesisRequest<'_>,
    evidence_refs: &[String],
    coverage: Option<&crate::procedure::VerifiedProcedureCoverage>,
) -> Result<Vec<JournalPayload>, crate::semantic::SemanticServiceError> {
    let view = SemanticCurrentView::from_rows(current.frontier(), current.other_rows())?;
    let deletion_admission =
        ObjectDeletionCandidateAdmissionView::for_candidate_refs_current(current, evidence_refs)?;
    let service = RevisionProposalService;
    let mut payloads = Vec::new();
    let mut retained = Vec::new();
    for candidate in std::mem::take(&mut digest.application.candidates) {
        if matches!(&candidate, SemanticCandidate::ProcedureProposal { payload, .. }
            if payload.operation() == evertrace_domain::semantic::ProposalOperation::Create)
            && coverage.is_some_and(|coverage| coverage.suppresses_duplicate_create())
        {
            continue;
        }
        let submit = match &candidate {
            SemanticCandidate::ScenarioPatch { .. } => {
                retained.push(candidate);
                continue;
            }
            SemanticCandidate::AtomProposal {
                target_id,
                base_revision_id,
                payload,
            } => SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: target_id.map(ProposalTargetId::Atom),
                base_revision_id: *base_revision_id,
                operation: payload.operation(),
                payload: ProposalPayload::Atom(payload.clone()),
                evidence_refs: vec![digest.semantic_digest_id.to_string()],
                source_cohort_refs: evidence_refs.to_vec(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
            SemanticCandidate::ProcedureProposal {
                target_id,
                base_revision_id,
                payload,
            } => SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: target_id.map(ProposalTargetId::Procedure),
                base_revision_id: *base_revision_id,
                operation: payload.operation(),
                payload: ProposalPayload::Procedure(payload.clone()),
                evidence_refs: vec![digest.semantic_digest_id.to_string()],
                source_cohort_refs: evidence_refs.to_vec(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        };
        if has_unique_existing_exact_proposal(&view, &submit)? {
            retained.push(candidate);
            continue;
        }
        match service.submit_with_deletion_admission(
            &view,
            &deletion_admission,
            ProposalCommandContext {
                command_id: request.command_id,
                occurred_at_us: request.occurred_at_us,
                effective_config_hash: request.effective_config_hash,
                algorithm_revision: request.algorithm_revision.clone(),
            },
            submit,
        ) {
            Ok(DeletionAwareProposalResolution::Proposal(ProposalResolution::Revision {
                command,
                ..
            })) => {
                payloads.extend(command.events().iter().map(|event| event.payload.clone()));
                retained.push(candidate);
            }
            Ok(
                DeletionAwareProposalResolution::FixedSuppression
                | DeletionAwareProposalResolution::Proposal(ProposalResolution::NoDelta),
            )
            | Err(
                crate::semantic::SemanticServiceError::InvalidInput
                | crate::semantic::SemanticServiceError::BaseConflict,
            ) => {}
            Err(error) => return Err(error),
        }
    }
    digest.application.candidates = retained;
    Ok(payloads)
}

fn has_unique_existing_exact_proposal(
    view: &SemanticCurrentView,
    request: &SubmitProposalRequest,
) -> Result<bool, crate::semantic::SemanticServiceError> {
    let mut matching = view.proposals.values().filter(|proposal| {
        matches!(
            proposal.status,
            evertrace_domain::semantic::ProposalStatus::Pending
                | evertrace_domain::semantic::ProposalStatus::Validating
                | evertrace_domain::semantic::ProposalStatus::Deferred
        ) && proposal.eligibility == ProposalEligibility::ManualRequired
            && proposal.created_by == ProposalCreatedBy::Agent
            && proposal.target_kind == request.target_kind
            && proposal.target_id == request.target_id
            && proposal.base_revision_id == request.base_revision_id
            && proposal.operation == request.operation
            && proposal.payload == request.payload
            && proposal.source_cohort_refs == request.source_cohort_refs
    });
    let found = matching.next().is_some();
    if matching.next().is_some() {
        return Err(crate::semantic::SemanticServiceError::ImmutableConflict);
    }
    Ok(found)
}

pub(super) fn provider_error_audit_parts(error: ProviderError) -> (DerivationRunStatus, u32) {
    let status = if error == ProviderError::Schema {
        DerivationRunStatus::SchemaRejected
    } else if matches!(
        error,
        ProviderError::MissingSecret | ProviderError::Disabled
    ) {
        DerivationRunStatus::ProviderUnavailable
    } else {
        DerivationRunStatus::ProviderFailed
    };
    let calls = u32::from(!matches!(
        error,
        ProviderError::MissingSecret | ProviderError::Disabled | ProviderError::RequestOversize
    ));
    (status, calls)
}

fn target_interval(
    target: &SynthesisTarget,
    episode: Option<&WorkEpisode>,
) -> Result<(u64, u64), crate::semantic::SemanticServiceError> {
    match (target, episode) {
        (SynthesisTarget::Episode(_), Some(ep)) => Ok((ep.semantic_watermark, ep.source_watermark)),
        (
            SynthesisTarget::Source {
                after_sequence,
                through_sequence,
                ..
            },
            None,
        ) => Ok((*after_sequence, *through_sequence)),
        _ => Err(crate::semantic::SemanticServiceError::InvalidInput),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_derivation_run(
    planner: &SynthesisPlanner,
    episode: Option<&WorkEpisode>,
    (from_watermark, to_watermark): (u64, u64),
    selected_direct_refs: Vec<String>,
    fingerprint: [u8; 32],
    status: DerivationRunStatus,
    quota_usage: DerivationQuotaUsage,
    algorithm_revision: String,
    effective_config_hash: [u8; 32],
    created_at_us: i64,
    source_target: Option<evertrace_domain::semantic::SemanticSourceTarget>,
) -> SemanticDerivationRun {
    SemanticDerivationRun {
        derivation_run_id: SemanticDerivationRunId::new_v7(),
        episode_id: episode.map(|ep| ep.episode_id),
        episode_revision_id: episode.map(|ep| ep.revision_id),
        from_watermark,
        to_watermark,
        selected_direct_refs,
        job_fingerprint: fingerprint,
        status,
        quota_usage,
        model_id: planner.llm.model.clone(),
        prompt_hash: if source_target.is_some() {
            crate::provider::source_prompt_hash()
        } else {
            planner.prompt_hash
        },
        schema_version: SEMANTIC_SCHEMA_VERSION,
        algorithm_revision,
        effective_config_hash,
        created_at_us,
        source_target,
    }
}

fn run(
    planner: &SynthesisPlanner,
    request: &SynthesisRequest<'_>,
    episode: Option<&WorkEpisode>,
    fingerprint: [u8; 32],
    status: DerivationRunStatus,
    quota_usage: DerivationQuotaUsage,
) -> Result<SemanticDerivationRun, crate::semantic::SemanticServiceError> {
    let interval = request.interval(episode)?;
    Ok(build_derivation_run(
        planner,
        episode,
        interval,
        request.selected_direct_refs.clone(),
        fingerprint,
        status,
        quota_usage,
        request.algorithm_revision.clone(),
        request.effective_config_hash,
        request.occurred_at_us,
        request.source_target().cloned(),
    ))
}

fn audit_resolution(
    planner: &SynthesisPlanner,
    request: &SynthesisRequest<'_>,
    episode: Option<&WorkEpisode>,
    fingerprint: [u8; 32],
    status: DerivationRunStatus,
    quota: DerivationQuotaUsage,
) -> Result<SynthesisResolution, crate::semantic::SemanticServiceError> {
    let run = run(planner, request, episode, fingerprint, status, quota)?;
    run.validate()
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
    let command = command(
        request,
        vec![JournalPayload::SemanticDerivationRunRecorded(Box::new(
            run.clone(),
        ))],
    )?;
    Ok(SynthesisResolution::Audit { run, command })
}

fn command(
    request: &SynthesisRequest<'_>,
    payloads: Vec<JournalPayload>,
) -> Result<JournalCommand, crate::semantic::SemanticServiceError> {
    let events = payloads
        .into_iter()
        .map(|payload| {
            JournalEventDraft::runtime(
                request.occurred_at_us,
                request.effective_config_hash,
                &request.algorithm_revision,
                payload,
            )
        })
        .collect();
    JournalCommand::new(request.command_id, events)
        .map_err(crate::semantic::SemanticServiceError::Store)
}

fn trigger_name(trigger: SemanticDigestTrigger) -> &'static str {
    match trigger {
        SemanticDigestTrigger::PhaseTransition => "phase_transition",
        SemanticDigestTrigger::StrategyPivot => "strategy_pivot",
        SemanticDigestTrigger::VerifierTransition => "verifier_transition",
        SemanticDigestTrigger::AdoptedDecision => "adopted_decision",
        SemanticDigestTrigger::ExperimentTerminal => "experiment_terminal",
        SemanticDigestTrigger::BudgetBackstop => "budget_backstop",
        SemanticDigestTrigger::EpisodeFinalization => "episode_finalization",
        SemanticDigestTrigger::SourceMessages => "source_messages",
    }
}

#[cfg(test)]
mod daily_usage_tests {
    use super::*;

    #[test]
    fn review_claim_reservation_survives_replay_and_midnight_until_terminal() {
        let job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: "review-cohort".into(),
            target_revision: evertrace_domain::ids::RepositoryId::new_v7().to_string(),
            target_watermark: 1,
            target_generation: 1,
            kind: super::super::deep_dream::KIND.into(),
            algorithm_revision: super::super::deep_dream::KIND.into(),
            model_id: Some("test".into()),
            priority: 5,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1; 32],
            budget: JobBudget {
                max_items: 16,
                max_bytes: Some(16_384),
                max_input_tokens: Some(8192),
                max_output_tokens: Some(2048),
                max_calls: Some(1),
                max_wall_time_ms: 1000,
            },
            terminal: None,
            lease_until_us: None,
        };
        let row = |payload: JournalPayload, at| evertrace_store::JournalRow {
            event_id: "budget-reduction".into(),
            command_id: CommandId::new_v7(),
            command_hash: [0; 32],
            ordinal: 0,
            command_event_count: 1,
            seq: 1,
            event_type: payload.event_type().into(),
            record_class: evertrace_store::RecordClass::RuntimeEvent,
            scope: EventScope::default(),
            occurred_at_us: at,
            ingested_at_us: at,
            source_kind: SourceKind::System,
            payload_schema: 1,
            payload_json: serde_json::to_string(&payload).unwrap(),
            content_hash: [0; 32],
            causation_id: None,
            correlation_id: None,
            effective_config_hash: [1; 32],
            algorithm_revision: super::super::deep_dream::KIND.into(),
        };
        let mut rows = vec![
            row(JournalPayload::JobState(job.clone()), DAY_US - 2),
            row(
                JournalPayload::JobLease(evertrace_store::JobLease {
                    job_id: job.job_id,
                    target_generation: 1,
                    attempt: 2,
                    lease_until_us: DAY_US + 1000,
                }),
                DAY_US - 1,
            ),
        ];
        let reserved = claim_reservation(&job);
        let reduce = |rows: &[evertrace_store::JournalRow], current: &DurableJob, at| {
            let jobs = [current.clone()];
            let mut usage = DailyLlmUsage::new(&jobs, at);
            usage.extend(rows).unwrap();
            usage.finish()
        };
        let mut leased = job.clone();
        leased.state = JobStatus::Leased;
        assert_eq!(reduce(&rows, &leased, DAY_US - 1), reserved);
        assert_eq!(reduce(&[], &leased, DAY_US + 1), reserved);
        assert_eq!(reduce(&[], &leased, DAY_US + 1), reserved);
        let mut terminal = job;
        terminal.state = JobStatus::Failed;
        terminal.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Failed,
            reason: JobTerminalReason::SourceUnavailable,
            result_ref: None,
        }));
        rows.push(row(JournalPayload::JobState(terminal.clone()), DAY_US + 2));
        assert_eq!(reduce(&rows, &terminal, DAY_US - 1), reserved);
        assert_eq!(
            reduce(&rows, &terminal, DAY_US + 3),
            DerivationQuotaUsage::default()
        );

        let same_day_settled = |current: &DurableJob| {
            let events = vec![
                row(
                    JournalPayload::JobLease(evertrace_store::JobLease {
                        job_id: current.job_id,
                        target_generation: 1,
                        attempt: 2,
                        lease_until_us: DAY_US + 1000,
                    }),
                    DAY_US - 2,
                ),
                row(JournalPayload::JobState(current.clone()), DAY_US - 1),
            ];
            reduce(&events, current, DAY_US - 1)
        };

        // Pre-call failures (StaleGeneration / Unsupported) release same-day reservations.
        let mut stale = terminal;
        stale.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Failed,
            reason: JobTerminalReason::StaleGeneration,
            result_ref: None,
        }));
        assert_eq!(same_day_settled(&stale), DerivationQuotaUsage::default());

        // Succeeded non-synthesis LLM jobs release their worst-case reservation (actual usage
        // is tracked separately), whereas semantic_synthesis_v1 requires a paired derivation run.
        let mut succeeded = stale;
        succeeded.kind = evertrace_store::SESSION_SEGMENTATION_JOB_KIND.into();
        succeeded.algorithm_revision = evertrace_store::SESSION_SEGMENTATION_JOB_KIND.into();
        succeeded.state = JobStatus::Succeeded;
        succeeded.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Succeeded,
            reason: JobTerminalReason::Completed,
            result_ref: None,
        }));
        assert_eq!(
            same_day_settled(&succeeded),
            DerivationQuotaUsage::default()
        );

        let mut unpaired_synthesis = succeeded;
        unpaired_synthesis.kind = KIND.into();
        unpaired_synthesis.algorithm_revision = KIND.into();
        assert_eq!(same_day_settled(&unpaired_synthesis), reserved);
    }

    #[test]
    fn daily_reduction_preserves_day_boundary_and_saturating_usage() {
        let run = SemanticDerivationRun {
            derivation_run_id: evertrace_domain::ids::SemanticDerivationRunId::new_v7(),
            episode_id: Some(evertrace_domain::ids::WorkEpisodeId::new_v7()),
            episode_revision_id: Some(evertrace_domain::revision::RevisionId::new_v7()),
            from_watermark: 0,
            to_watermark: 1,
            selected_direct_refs: vec!["source:one".into()],
            job_fingerprint: [0; 32],
            status: DerivationRunStatus::ProviderFailed,
            quota_usage: DerivationQuotaUsage {
                calls: 1,
                input_tokens: u64::MAX,
                output_tokens: 2,
                wall_time_us: 3,
            },
            model_id: "test".into(),
            prompt_hash: [0; 32],
            schema_version: 1,
            algorithm_revision: "test".into(),
            effective_config_hash: [0; 32],
            created_at_us: DAY_US,
            source_target: None,
        };
        let mut previous_day = run.clone();
        previous_day.created_at_us = DAY_US - 1;
        let used = daily_usage(&[previous_day, run.clone(), run], DAY_US + 1);
        assert_eq!(used.calls, 2);
        assert_eq!(used.input_tokens, u64::MAX);
        assert_eq!(used.output_tokens, 4);
        assert_eq!(used.wall_time_us, 6);
    }

    #[test]
    fn synthesis_budget_caps_per_job_reservation_below_daily_budget() {
        let llm = LlmConfig::default();
        let b = synthesis_budget(&llm, std::time::Duration::from_secs(600)).unwrap();
        assert_eq!(b.max_input_tokens, Some(SYNTHESIS_JOB_MAX_INPUT_TOKENS));
        assert_eq!(b.max_output_tokens, Some(SYNTHESIS_JOB_MAX_OUTPUT_TOKENS));
        assert!(b.max_input_tokens.unwrap() < llm.daily_input_token_budget);
        assert!(b.max_output_tokens.unwrap() < llm.daily_output_token_budget);
    }

    #[test]
    fn materialize_application_sorts_and_dedups_direct_refs() {
        let provider = ProviderSemanticApplication {
            progress_delta: vec![evertrace_domain::semantic::SemanticStructuredDelta {
                label: "step".into(),
                value: "done".into(),
                direct_refs: vec!["obs:bbb".into(), "obs:aaa".into(), "obs:bbb".into()],
            }],
            decision_delta: Vec::new(),
            failed_routes: Vec::new(),
            resolved_items: Vec::new(),
            open_loops: Vec::new(),
            outcome_delta: Vec::new(),
            omissions: vec![evertrace_domain::semantic::SemanticOmission {
                category: "gap".into(),
                reason: "truncated".into(),
                direct_refs: vec!["obs:ccc".into(), "obs:aaa".into()],
            }],
            candidates: Vec::new(),
            completeness: evertrace_domain::semantic::SemanticCompleteness::Complete,
        };
        let app = materialize_application(provider, None, &[], 1, None).unwrap();
        assert_eq!(
            app.progress_delta[0].direct_refs,
            vec!["obs:aaa", "obs:bbb"]
        );
        assert_eq!(app.omissions[0].direct_refs, vec!["obs:aaa", "obs:ccc"]);
        assert!(app.validate().is_ok());
    }

    #[test]
    fn append_unreferenced_input_omission_covers_missing_refs_and_rejects_hallucinations() {
        let selected = vec!["obs:aaa".into(), "obs:bbb".into(), "obs:ccc".into()];
        let mut partial = SemanticDigestApplication {
            progress_delta: vec![evertrace_domain::semantic::SemanticStructuredDelta {
                label: "step".into(),
                value: "recorded".into(),
                direct_refs: vec!["obs:aaa".into()],
            }],
            decision_delta: Vec::new(),
            failed_routes: Vec::new(),
            resolved_items: Vec::new(),
            open_loops: Vec::new(),
            outcome_delta: Vec::new(),
            omissions: Vec::new(),
            candidates: Vec::new(),
            completeness: evertrace_domain::semantic::SemanticCompleteness::Complete,
            approach: None,
            key_insight: None,
            outcome_score: None,
            has_exploration: None,
            has_user_correction: None,
        };
        append_unreferenced_input_omission(&mut partial, &selected);
        assert_eq!(partial.omissions.len(), 1);
        assert_eq!(partial.omissions[0].category, "unreferenced_input");
        assert_eq!(partial.omissions[0].direct_refs, vec!["obs:bbb", "obs:ccc"]);
        assert_eq!(
            partial.completeness,
            evertrace_domain::semantic::SemanticCompleteness::Partial
        );

        let mut hallucinated = SemanticDigestApplication {
            progress_delta: vec![evertrace_domain::semantic::SemanticStructuredDelta {
                label: "step".into(),
                value: "bad".into(),
                direct_refs: vec!["obs:aaa".into(), "obs:unknown".into()],
            }],
            decision_delta: Vec::new(),
            failed_routes: Vec::new(),
            resolved_items: Vec::new(),
            open_loops: Vec::new(),
            outcome_delta: Vec::new(),
            omissions: Vec::new(),
            candidates: Vec::new(),
            completeness: evertrace_domain::semantic::SemanticCompleteness::Complete,
            approach: None,
            key_insight: None,
            outcome_score: None,
            has_exploration: None,
            has_user_correction: None,
        };
        append_unreferenced_input_omission(&mut hallucinated, &selected);
        assert!(hallucinated.omissions.is_empty());

        let mut empty = SemanticDigestApplication {
            progress_delta: Vec::new(),
            decision_delta: Vec::new(),
            failed_routes: Vec::new(),
            resolved_items: Vec::new(),
            open_loops: Vec::new(),
            outcome_delta: Vec::new(),
            omissions: Vec::new(),
            candidates: Vec::new(),
            completeness: evertrace_domain::semantic::SemanticCompleteness::Complete,
            approach: None,
            key_insight: None,
            outcome_score: None,
            has_exploration: None,
            has_user_correction: None,
        };
        append_unreferenced_input_omission(&mut empty, &selected);
        assert!(empty.omissions.is_empty());
    }

    #[test]
    fn bounded_protected_text_preserves_utf8_head_and_tail_single_line_without_control_chars() {
        let head = "HEAD_CMD: python train.py --lr=3e-4\r\n";
        let middle = format!(
            "{}\t\0\x1b{}",
            "中文边界测试🚀".repeat(250),
            "mid-log\n".repeat(300)
        );
        let tail = "\nTAIL_RESULT: CUDA OOM at step 42; val_bpb=1.184 结论完成";
        let raw = format!("{head}{middle}{tail}");
        assert!(raw.len() > 4096);

        let (bounded, truncated) = bounded_protected_text(&raw);
        assert!(truncated);
        assert!(bounded.len() <= 4096);
        assert!(!bounded.chars().any(char::is_control));
        assert!(bounded.contains("HEAD_CMD: python train.py --lr=3e-4"));
        assert!(bounded.contains("[omitted middle]"));
        assert!(bounded.contains("TAIL_RESULT: CUDA OOM at step 42; val_bpb=1.184 结论完成"));

        let (short, short_truncated) = bounded_protected_text("  line1\r\n\tline2\n  ");
        assert!(!short_truncated);
        assert_eq!(short, "line1 line2");
        assert!(!short.chars().any(char::is_control));

        let exact = "a".repeat(4096);
        let (same, exact_truncated) = bounded_protected_text(&exact);
        assert!(!exact_truncated);
        assert_eq!(same, exact);
    }

    #[test]
    fn scheduled_input_orders_direct_delta_by_seq_while_sorting_selected_refs_and_records_truncation()
     {
        use evertrace_domain::{
            evidence::{
                CaptureCompleteness, ContentTrust, EvidenceSurface, InstructionAuthority,
                Operation, OperationKind, PairingState, SourceRole, evidence_span_hash,
            },
            ids::{
                HostOccurrenceId, OperationId, SourceObservationId, TaskId, WorkBindingRevisionId,
                WorkEpisodeId, WorkstreamId,
            },
            work::{
                BoundaryStatus, CaptureSummary, PendingDeltaStats, PhaseContract, PhaseKind,
                PrimaryWorkBinding, WorkBindingRevision,
            },
        };
        use evertrace_store::{ObjectFamily, ObjectRow, ObjectRowClass, ProjectionSnapshot};

        let task_id = TaskId::new_v7();
        let workstream_id = WorkstreamId::new_v7();
        let episode_id = WorkEpisodeId::new_v7();
        let episode_revision_id = RevisionId::new_v7();
        let episode = WorkEpisode {
            episode_id,
            revision_id: episode_revision_id,
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id,
            workstream_id,
            repository_instance_id: None,
            worktree_instance_id: None,
            phase_contract: PhaseContract {
                local_goal: "verify optimizer change".into(),
                phase_kind: PhaseKind::Verify,
                phase_label: "verify".into(),
                primary_targets: vec!["train.py".into()],
                entry_conditions: vec!["baseline ready".into()],
                acceptance_boundary: "metric recorded".into(),
                expected_state_transition: "digest emitted".into(),
            },
            lifecycle_status: EpisodeLifecycle::Closed,
            boundary_status: BoundaryStatus::Confirmed,
            source_watermark: 10,
            semantic_watermark: 1,
            confirmation_watermark: 10,
            capture_watermark: 10,
            entry_worktree_snapshot_id: None,
            exit_worktree_snapshot_id: None,
            session_ids: Vec::new(),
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
            open_loops: vec!["check resume".into()],
            checkpoint_refs: Vec::new(),
            capture_receipt_revision_ids: Vec::new(),
            capture_gap_refs: Vec::new(),
            capture_outage_refs: Vec::new(),
            pending_delta_stats: PendingDeltaStats::default(),
            pending_semantic_delta: Some(PendingSemanticInterval {
                after_watermark: 1,
                through_watermark: 10,
            }),
            boundary_candidate: None,
            capture_summary: CaptureSummary::default(),
            segmentation_correction_refs: Vec::new(),
            work_artifact_refs: Vec::new(),
            semantic_digest_refs: Vec::new(),
            source_observation_refs: Vec::new(),
        };
        episode.validate().unwrap();

        let obs_first = SourceObservationId::from_digest([0xff; 32]);
        let obs_second = SourceObservationId::from_digest([0x88; 32]);
        let obs_third = SourceObservationId::from_digest([0x11; 32]);
        assert!(obs_third.to_string() < obs_second.to_string());
        assert!(obs_second.to_string() < obs_first.to_string());

        let long_second = format!(
            "STEP2_START\n{}\nSTEP2_END: val_bpb=1.184",
            "中文训练日志 ".repeat(400)
        );
        let mut rows = vec![ObjectRow {
            row_id: format!("object:work:work_episode:{episode_revision_id}"),
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::Work),
            object_kind: Some("work_episode".into()),
            object_id: Some(episode_id.to_string()),
            current_revision_id: Some(episode_revision_id.to_string()),
            lifecycle: Some("closed".into()),
            epistemic: None,
            authority: None,
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: None,
            worktree_id: None,
            task_id: Some(task_id.to_string()),
            workstream_id: Some(workstream_id.to_string()),
            session_id: None,
            payload_json: Some(
                JournalPayload::WorkEpisodeRecorded(Box::new(episode.clone()))
                    .canonical_json()
                    .unwrap()
                    .into(),
            ),
            source_event_seq: 10,
            projection_generation: 1,
        }];

        for (index, (obs_id, seq, text)) in [
            (obs_first, 2_u64, "STEP1_FIRST\nrun baseline".to_owned()),
            (obs_second, 5_u64, long_second),
            (obs_third, 8_u64, "STEP3_LAST\nreverted lr=1e-2".to_owned()),
        ]
        .into_iter()
        .enumerate()
        {
            let span_hash: String = evidence_span_hash(obs_id, 1, &text)
                .unwrap()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let surface = EvidenceSurface {
                source_observation_revision_ref: obs_id,
                source_role: SourceRole::Tool,
                content_trust: ContentTrust::Observed,
                instruction_authority: InstructionAuthority::None,
                task_id: Some(task_id),
                repository_instance_id: None,
                worktree_instance_id: None,
                event_time_us: seq as i64 * 10,
                recorded_at_us: seq as i64 * 10,
                source_sequence: seq,
                capture_completeness: CaptureCompleteness::Complete,
                canonicalization_version: 1,
                span_hash,
                projection_generation: 1,
                protected_text: text,
            };
            surface.validate().unwrap();
            let op_id = OperationId::new_v7();
            let operation = Operation {
                source_local_pairing: None,
                operation_id: op_id,
                host_occurrence_id: HostOccurrenceId::from_digest([index as u8 + 1; 32]),
                execution_lane_id: None,
                operation_kind: OperationKind::Observe,
                input_source_observation_refs: vec![obs_id],
                result_source_observation_refs: Vec::new(),
                pairing_state: PairingState::NotApplicable,
                scope_effect_ids: Vec::new(),
                artifact_refs: Vec::new(),
                operation_resolver_version: 1,
                operation_revision: 1,
                previous_operation_revision: None,
            };
            let binding_id = WorkBindingRevisionId::new_v7();
            let binding = WorkBindingRevision {
                work_binding_revision_id: binding_id,
                operation_id: op_id,
                revision_generation: 1,
                predecessor_revision_id: None,
                primary_binding: PrimaryWorkBinding {
                    task_id: Some(task_id),
                    workstream_id: Some(workstream_id),
                    episode_id: Some(episode_id),
                    ..Default::default()
                },
                secondary_bindings: Vec::new(),
                scope_effect_refs: Vec::new(),
                assignment_status: AssignmentStatus::Resolved,
                evidence_refs: vec![obs_id.to_string()],
                resolver_version: 1,
            };
            rows.push(ObjectRow {
                row_id: format!("projection:evidence_surface:{obs_id}"),
                row_class: Some(ObjectRowClass::Projection),
                object_family: None,
                object_kind: Some("evidence_surface".into()),
                object_id: None,
                current_revision_id: Some(obs_id.to_string()),
                lifecycle: None,
                epistemic: Some("evidence".into()),
                authority: Some("none".into()),
                publication_state: None,
                support_state: None,
                project_id: None,
                repository_id: None,
                worktree_id: None,
                task_id: Some(task_id.to_string()),
                workstream_id: None,
                session_id: None,
                payload_json: Some(
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(surface))
                        .canonical_json()
                        .unwrap()
                        .into(),
                ),
                source_event_seq: seq,
                projection_generation: 1,
            });
            rows.push(ObjectRow {
                row_id: format!("object:evidence:operation:{op_id}"),
                row_class: Some(ObjectRowClass::Object),
                object_family: Some(ObjectFamily::Evidence),
                object_kind: Some("operation".into()),
                object_id: Some(op_id.to_string()),
                current_revision_id: Some(op_id.to_string()),
                lifecycle: Some("immutable".into()),
                epistemic: Some("observed".into()),
                authority: Some("none".into()),
                publication_state: None,
                support_state: None,
                project_id: None,
                repository_id: None,
                worktree_id: None,
                task_id: Some(task_id.to_string()),
                workstream_id: None,
                session_id: None,
                payload_json: Some(
                    JournalPayload::OperationDerived(Box::new(operation))
                        .canonical_json()
                        .unwrap()
                        .into(),
                ),
                source_event_seq: seq,
                projection_generation: 1,
            });
            rows.push(ObjectRow {
                row_id: format!("object:work:work_binding:{binding_id}"),
                row_class: Some(ObjectRowClass::Object),
                object_family: Some(ObjectFamily::Work),
                object_kind: Some("work_binding".into()),
                object_id: Some(binding_id.to_string()),
                current_revision_id: Some(binding_id.to_string()),
                lifecycle: Some("active".into()),
                epistemic: None,
                authority: None,
                publication_state: None,
                support_state: None,
                project_id: None,
                repository_id: None,
                worktree_id: None,
                task_id: Some(task_id.to_string()),
                workstream_id: Some(workstream_id.to_string()),
                session_id: None,
                payload_json: Some(
                    JournalPayload::WorkBindingRecorded(Box::new(binding))
                        .canonical_json()
                        .unwrap()
                        .into(),
                ),
                source_event_seq: seq,
                projection_generation: 1,
            });
        }

        let current = CurrentFacts::try_from(ProjectionSnapshot { frontier: 10, rows }).unwrap();
        let llm = LlmConfig {
            enabled: true,
            ..LlmConfig::default()
        };
        let planner = SynthesisPlanner::new(llm.clone());
        let config_hash = [7; 32];
        let max_wall = std::time::Duration::from_secs(60);
        let job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!("semantic_synthesis:{episode_revision_id}:1:10"),
            target_revision: episode_revision_id.to_string(),
            target_watermark: 10,
            target_generation: 1,
            kind: "semantic_synthesis_v1".into(),
            algorithm_revision: "semantic_synthesis_v1".into(),
            model_id: Some(llm.model),
            priority: 0,
            state: JobStatus::Leased,
            attempt: 1,
            backoff_until_us: None,
            config_hash,
            budget: planner.durable_budget(max_wall).unwrap(),
            terminal: None,
            lease_until_us: Some(1_000),
        };

        let input = scheduled_input(&current, &job).unwrap();
        assert_eq!(
            input
                .delta
                .iter()
                .map(|item| item.direct_refs[0].as_str())
                .collect::<Vec<_>>(),
            vec![
                obs_first.to_string(),
                obs_second.to_string(),
                obs_third.to_string(),
            ]
        );
        assert_eq!(
            input.refs,
            vec![
                obs_third.to_string(),
                obs_second.to_string(),
                obs_first.to_string(),
            ]
        );
        assert!(input.delta[1].value.len() <= 4096);
        assert!(!input.delta[1].value.chars().any(char::is_control));
        assert!(input.delta[1].value.contains("STEP2_START"));
        assert!(input.delta[1].value.contains("STEP2_END: val_bpb=1.184"));
        let omission = input
            .input_omission
            .as_ref()
            .expect("truncation omission expected");
        assert_eq!(omission.category, "episode_input_budget");
        assert_eq!(omission.direct_refs, vec![obs_second.to_string()]);

        let Ok((Ok(prepared), _)) = planner
            .prepare_episode_job(&current, &job, config_hash, 100, max_wall, input)
            .unwrap()
        else {
            panic!("prepared synthesis expected");
        };
        assert_eq!(
            prepared
                .input
                .direct_delta
                .iter()
                .map(|item| item.direct_refs[0].as_str())
                .collect::<Vec<_>>(),
            vec![
                obs_first.to_string(),
                obs_second.to_string(),
                obs_third.to_string(),
            ]
        );
        assert_eq!(
            prepared.input.source_refs,
            vec![
                obs_third.to_string(),
                obs_second.to_string(),
                obs_first.to_string(),
            ]
        );
        assert!(prepared.input_omission.is_some());
    }

    #[test]
    fn direct_session_episode_synthesis_hydrates_without_operations_and_caps_above_64() {
        use evertrace_domain::{
            evidence::{
                CaptureCompleteness, ContentTrust, EvidenceByteRange, EvidenceSourceKind,
                ObservationRole, ProtectedPresentation, SourceArchiveMode, SourceInstanceId,
                SourceObservation, SourceReceipt, SourceRecordIdentity, SourceRevision,
                SourceRevisionMode, SourceRole, source_observation_id, source_receipt_id,
            },
            ids::{
                RepositoryId, SourceObservationId, TaskId, WorkEpisodeId, WorkstreamId, WorktreeId,
            },
            work::{
                BoundaryStatus, CaptureSummary, EpisodeLifecycle, PendingDeltaStats,
                PendingSemanticInterval, PhaseContract, PhaseKind,
            },
        };
        use evertrace_store::{ObjectFamily, ObjectRow, ObjectRowClass, ProjectionSnapshot};

        let task_id = TaskId::new_v7();
        let workstream_id = WorkstreamId::new_v7();
        let episode_id = WorkEpisodeId::new_v7();
        let episode_revision_id = RevisionId::new_v7();
        let repo_id = RepositoryId::new_v7();
        let wt_id = WorktreeId::new_v7();
        let source =
            SourceInstanceId::parse("session-rollout:s1:019d0000-0000-7000-8000-000000000099")
                .unwrap();
        let revision = SourceRevision::parse("rev-1").unwrap();

        let mut rows = Vec::new();
        let mut obs_refs: Vec<SourceObservationId> = Vec::new();
        let mut msg_ids: Vec<SourceObservationId> = Vec::new();
        let mut tool_ids: Vec<SourceObservationId> = Vec::new();

        // 4 messages + 66 tool outputs = 70 observations (> 64 cap), zero Operations/WorkBindings.
        for idx in 1_u64..=70 {
            let record = SourceRecordIdentity::parse(format!("rec-{idx:03}")).unwrap();
            let obs_id = source_observation_id(&source, &revision, &record).unwrap();
            let receipt_id = source_receipt_id(&source, &revision, &record).unwrap();
            obs_refs.push(obs_id);
            let is_msg = matches!(idx, 1 | 25 | 50 | 70);
            if is_msg {
                msg_ids.push(obs_id);
            } else {
                tool_ids.push(obs_id);
            }
            let text = if is_msg {
                format!(
                    r#"{{"type":"event_msg","payload":{{"type":"agent_message","message":"msg-{idx:03}"}}}}"#
                )
            } else {
                format!(
                    r#"{{"type":"response_item","payload":{{"type":"function_call_output","call_id":"c{idx}","output":"tool-{idx:03}"}}}}"#
                )
            };
            let receipt = SourceReceipt {
                source_receipt_id: receipt_id,
                source_observation_id: obs_id,
                source_instance_id: source.clone(),
                source_kind: EvidenceSourceKind::CodexSessionJsonl,
                identity_domain: "codex-session-jsonl-v1".into(),
                source_ref: "session:sess-cap".into(),
                source_session_ref: "sess-cap".into(),
                source_revision: revision.clone(),
                source_record_identity: record.clone(),
                identity_strength:
                    evertrace_domain::evidence::IdentityStrength::StableSourceSequence,
                source_sequence: idx,
                source_sequence_origin: Some(0),
                task_id: None,
                repository_instance_id: Some(repo_id),
                worktree_instance_id: Some(wt_id),
                source_byte_range: Some(EvidenceByteRange {
                    start: idx,
                    end: idx + 1,
                }),
                spool_byte_range: EvidenceByteRange {
                    start: idx,
                    end: idx + 1,
                },
                source_revision_mode: SourceRevisionMode::Append,
                previous_source_revision: None,
                close_watermark: (idx == 70).then_some(70),
                observation_role: if is_msg {
                    ObservationRole::Message
                } else {
                    ObservationRole::Other
                },
                unsupported_record_classification: None,
                capture_completeness: CaptureCompleteness::Complete,
                archive_mode: SourceArchiveMode::Exact,
                cas_ref: "a".repeat(64),
                protected_length: text.len() as u64,
                original_length: text.len() as u64,
                protected_secret_digest: None,
                protected_presentation: Some(ProtectedPresentation::Inline { text }),
                redaction_spans: Vec::new(),
                adapter_revision: 1,
                adapter_manifest_ref: "codex-session-import-v1".into(),
                eligible_event_manifest_ref: "codex-session-import-events-v1".into(),
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
                protection_key_generation: 1,
                event_time_us: idx as i64,
                recorded_at_us: idx as i64,
                event_time_provenance: None,
                lifecycle: None,
            };
            receipt.validate().unwrap();
            let obs = SourceObservation {
                source_observation_id: obs_id,
                source_instance_id: source.clone(),
                source_revision: revision.clone(),
                source_record_identity: record,
                observation_role: if is_msg {
                    ObservationRole::Message
                } else {
                    ObservationRole::Other
                },
                identity_strength:
                    evertrace_domain::evidence::IdentityStrength::StableSourceSequence,
                payload_fingerprint: "b".repeat(64),
                source_receipt_ref: receipt_id,
                source_role: SourceRole::Imported,
                content_trust: ContentTrust::ImportedClaim,
                capture_completeness: CaptureCompleteness::Complete,
                adapter_revision: 1,
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
                correlation: evertrace_domain::evidence::HostCorrelationEvidence {
                    occurrence_schema_version: 1,
                    host_instance_id: None,
                    host_trace_lineage_id: None,
                    host_lane_key: None,
                    canonical_event_family: None,
                    native_request_id: None,
                    physical_execution_ordinal: None,
                    pairing_role: if is_msg {
                        ObservationRole::Message
                    } else {
                        ObservationRole::Other
                    },
                    field_provenance: Vec::new(),
                    adapter_manifest_ref: "codex-session-import-v1".into(),
                    adapter_revision: 1,
                    strong_gate_receipt_ref: None,
                    admission: evertrace_domain::evidence::CorrelationAdmission::Unavailable,
                    partial_correlation_ref: None,
                    possible_duplicate_group_id: None,
                },
                scope_effect_claims: Vec::new(),
                source_local_evidence: None,
            };
            obs.validate().unwrap();
            rows.push(ObjectRow {
                row_id: format!("object:evidence:source_receipt:{receipt_id}"),
                row_class: Some(ObjectRowClass::Object),
                object_family: Some(ObjectFamily::Evidence),
                object_kind: Some("source_receipt".into()),
                object_id: Some(receipt_id.to_string()),
                current_revision_id: Some(receipt_id.to_string()),
                lifecycle: Some("immutable".into()),
                epistemic: Some("observed".into()),
                authority: Some("none".into()),
                publication_state: None,
                support_state: None,
                project_id: None,
                repository_id: Some(repo_id.to_string()),
                worktree_id: Some(wt_id.to_string()),
                task_id: None,
                workstream_id: None,
                session_id: Some(receipt.source_session_ref.clone()),
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::SourceReceiptRecorded(Box::new(
                        receipt,
                    )))
                    .unwrap()
                    .into(),
                ),
                source_event_seq: idx,
                projection_generation: 1,
            });
            rows.push(ObjectRow {
                row_id: format!("object:evidence:source_observation:{obs_id}"),
                row_class: Some(ObjectRowClass::Object),
                object_family: Some(ObjectFamily::Evidence),
                object_kind: Some("source_observation".into()),
                object_id: Some(obs_id.to_string()),
                current_revision_id: Some(obs_id.to_string()),
                lifecycle: Some("immutable".into()),
                epistemic: Some("observed".into()),
                authority: Some("none".into()),
                publication_state: None,
                support_state: None,
                project_id: None,
                repository_id: None,
                worktree_id: None,
                task_id: None,
                workstream_id: None,
                session_id: None,
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::SourceObservationRecorded(Box::new(
                        obs,
                    )))
                    .unwrap()
                    .into(),
                ),
                source_event_seq: idx,
                projection_generation: 1,
            });
        }
        obs_refs.sort();
        let episode = WorkEpisode {
            episode_id,
            revision_id: episode_revision_id,
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id,
            workstream_id,
            repository_instance_id: Some(repo_id),
            worktree_instance_id: Some(wt_id),
            phase_contract: PhaseContract {
                local_goal: "diagnose and verify".into(),
                phase_kind: PhaseKind::Diagnose,
                phase_label: "diag".into(),
                primary_targets: vec![],
                entry_conditions: vec![],
                acceptance_boundary: "bounded".into(),
                expected_state_transition: "closed".into(),
            },
            lifecycle_status: EpisodeLifecycle::Closed,
            boundary_status: BoundaryStatus::Confirmed,
            source_watermark: 70,
            semantic_watermark: 0,
            confirmation_watermark: 70,
            capture_watermark: 0,
            entry_worktree_snapshot_id: None,
            exit_worktree_snapshot_id: None,
            session_ids: vec!["sess-cap".into()],
            execution_lane_ids: vec![],
            attempt_ids: vec![],
            competing_attempt_group_ids: vec![],
            operation_burst_refs: vec![],
            worktree_transition_refs: vec![],
            failed_attempt_ids: vec![],
            interrupted_attempt_ids: vec![],
            returned_but_unselected_attempt_ids: vec![],
            selected_attempt_ids: vec![],
            failure_refs: vec![],
            interruption_refs: vec![],
            completed_outcome_refs: vec![],
            selected_outcome_refs: vec![],
            verification_refs: vec![],
            open_loops: vec![],
            checkpoint_refs: vec![],
            capture_receipt_revision_ids: vec![],
            capture_gap_refs: vec![],
            capture_outage_refs: vec![],
            pending_delta_stats: PendingDeltaStats::default(),
            pending_semantic_delta: Some(PendingSemanticInterval {
                after_watermark: 0,
                through_watermark: 70,
            }),
            boundary_candidate: None,
            capture_summary: CaptureSummary::default(),
            segmentation_correction_refs: vec![],
            work_artifact_refs: vec![],
            semantic_digest_refs: vec![],
            source_observation_refs: obs_refs,
        };
        assert_eq!(
            synthesis_trigger(&episode),
            Some(SemanticDigestTrigger::EpisodeFinalization)
        );
        rows.push(ObjectRow {
            row_id: format!("object:work:work_episode:{episode_revision_id}"),
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::Work),
            object_kind: Some("work_episode".into()),
            object_id: Some(episode_id.to_string()),
            current_revision_id: Some(episode_revision_id.to_string()),
            lifecycle: Some("closed".into()),
            epistemic: Some("current".into()),
            authority: Some("none".into()),
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: Some(repo_id.to_string()),
            worktree_id: Some(wt_id.to_string()),
            task_id: Some(task_id.to_string()),
            workstream_id: Some(workstream_id.to_string()),
            session_id: None,
            payload_json: Some(
                serde_json::to_string(&JournalPayload::WorkEpisodeRecorded(Box::new(episode)))
                    .unwrap()
                    .into(),
            ),
            source_event_seq: 71,
            projection_generation: 1,
        });
        let current = CurrentFacts::try_from(ProjectionSnapshot { frontier: 71, rows }).unwrap();
        let llm = LlmConfig {
            enabled: true,
            ..LlmConfig::default()
        };
        let planner = SynthesisPlanner::new(llm.clone());
        let config_hash = [8; 32];
        let max_wall = std::time::Duration::from_secs(60);
        let job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!("semantic_synthesis:{episode_revision_id}:0:70"),
            target_revision: episode_revision_id.to_string(),
            target_watermark: 70,
            target_generation: 1,
            kind: "semantic_synthesis_v1".into(),
            algorithm_revision: "semantic_synthesis_v1".into(),
            model_id: Some(llm.model),
            priority: 0,
            state: JobStatus::Leased,
            attempt: 1,
            backoff_until_us: None,
            config_hash,
            budget: planner.durable_budget(max_wall).unwrap(),
            terminal: None,
            lease_until_us: Some(1_000),
        };
        assert!(synthesis_target_is_current(&current, &job));
        let input = scheduled_input(&current, &job).unwrap();
        assert_eq!(input.delta.len(), 64);
        assert_eq!(input.refs.len(), 64);
        // All 4 messages plus head and tail tool outputs must be preserved in chronological order.
        for msg_id in &msg_ids {
            assert!(input.refs.contains(&msg_id.to_string()));
        }
        assert!(input.refs.contains(&tool_ids[0].to_string()));
        assert!(input.refs.contains(&tool_ids.last().unwrap().to_string()));
        assert!(input.delta.first().unwrap().value.contains("msg-001"));
        assert!(input.delta.last().unwrap().value.contains("msg-070"));
        let omission = input
            .input_omission
            .as_ref()
            .expect("cap omission expected");
        assert_eq!(omission.category, "episode_input_budget");
        assert!(omission.direct_refs.is_empty());
        let Ok((Ok(prepared), _)) = planner
            .prepare_episode_job(&current, &job, config_hash, 100, max_wall, input)
            .unwrap()
        else {
            panic!("prepared synthesis expected");
        };
        assert_eq!(prepared.input.direct_delta.len(), 64);
        assert_eq!(prepared.input.source_refs.len(), 64);
    }

    #[test]
    fn direct_session_episode_synthesis_bounds_aggregate_input_below_provider_request_limit() {
        use evertrace_domain::{
            evidence::{
                CaptureCompleteness, ContentTrust, EvidenceByteRange, EvidenceSourceKind,
                ObservationRole, ProtectedPresentation, SourceArchiveMode, SourceInstanceId,
                SourceObservation, SourceReceipt, SourceRecordIdentity, SourceRevision,
                SourceRevisionMode, SourceRole, source_observation_id, source_receipt_id,
            },
            ids::{
                RepositoryId, SourceObservationId, TaskId, WorkEpisodeId, WorkstreamId, WorktreeId,
            },
            work::{
                BoundaryStatus, CaptureSummary, EpisodeLifecycle, PendingDeltaStats,
                PendingSemanticInterval, PhaseContract, PhaseKind,
            },
        };
        use evertrace_store::{ObjectFamily, ObjectRow, ObjectRowClass, ProjectionSnapshot};

        let task_id = TaskId::new_v7();
        let workstream_id = WorkstreamId::new_v7();
        let episode_id = WorkEpisodeId::new_v7();
        let episode_revision_id = RevisionId::new_v7();
        let repo_id = RepositoryId::new_v7();
        let wt_id = WorktreeId::new_v7();
        let source =
            SourceInstanceId::parse("session-rollout:s-big:019d0000-0000-7000-8000-000000000101")
                .unwrap();
        let revision = SourceRevision::parse("rev-1").unwrap();

        let mut rows = Vec::new();
        let mut obs_refs: Vec<SourceObservationId> = Vec::new();
        let long_payload = "x".repeat(5_000);
        for idx in 1_u64..=40 {
            let record = SourceRecordIdentity::parse(format!("big-{idx:03}")).unwrap();
            let obs_id = source_observation_id(&source, &revision, &record).unwrap();
            let receipt_id = source_receipt_id(&source, &revision, &record).unwrap();
            obs_refs.push(obs_id);
            let text = format!(
                r#"{{"type":"event_msg","payload":{{"type":"agent_message","message":"msg-{idx:03}-{long_payload}"}}}}"#
            );
            let receipt = SourceReceipt {
                source_receipt_id: receipt_id,
                source_observation_id: obs_id,
                source_instance_id: source.clone(),
                source_kind: EvidenceSourceKind::CodexSessionJsonl,
                identity_domain: "codex-session-jsonl-v1".into(),
                source_ref: "session:s-big".into(),
                source_session_ref: "s-big".into(),
                source_revision: revision.clone(),
                source_record_identity: record.clone(),
                identity_strength:
                    evertrace_domain::evidence::IdentityStrength::StableSourceSequence,
                source_sequence: idx,
                source_sequence_origin: Some(0),
                task_id: None,
                repository_instance_id: Some(repo_id),
                worktree_instance_id: Some(wt_id),
                source_byte_range: Some(EvidenceByteRange {
                    start: idx,
                    end: idx + 1,
                }),
                spool_byte_range: EvidenceByteRange {
                    start: idx,
                    end: idx + 1,
                },
                source_revision_mode: SourceRevisionMode::Append,
                previous_source_revision: None,
                close_watermark: (idx == 40).then_some(40),
                observation_role: ObservationRole::Message,
                unsupported_record_classification: None,
                capture_completeness: CaptureCompleteness::Complete,
                archive_mode: SourceArchiveMode::Exact,
                cas_ref: "a".repeat(64),
                protected_length: text.len() as u64,
                original_length: text.len() as u64,
                protected_secret_digest: None,
                protected_presentation: Some(ProtectedPresentation::Inline { text }),
                redaction_spans: Vec::new(),
                adapter_revision: 1,
                adapter_manifest_ref: "codex-session-import-v1".into(),
                eligible_event_manifest_ref: "codex-session-import-events-v1".into(),
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
                protection_key_generation: 1,
                event_time_us: (idx as i64) * 1_000,
                recorded_at_us: (idx as i64) * 1_000,
                event_time_provenance: None,
                lifecycle: None,
            };
            receipt.validate().unwrap();
            let obs = SourceObservation {
                source_observation_id: obs_id,
                source_instance_id: source.clone(),
                source_revision: revision.clone(),
                source_record_identity: record,
                observation_role: ObservationRole::Message,
                identity_strength:
                    evertrace_domain::evidence::IdentityStrength::StableSourceSequence,
                payload_fingerprint: "b".repeat(64),
                source_receipt_ref: receipt_id,
                source_role: SourceRole::Imported,
                content_trust: ContentTrust::ImportedClaim,
                capture_completeness: CaptureCompleteness::Complete,
                adapter_revision: 1,
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
                correlation: evertrace_domain::evidence::HostCorrelationEvidence {
                    occurrence_schema_version: 1,
                    host_instance_id: None,
                    host_trace_lineage_id: None,
                    host_lane_key: None,
                    canonical_event_family: None,
                    native_request_id: None,
                    physical_execution_ordinal: None,
                    pairing_role: ObservationRole::Message,
                    field_provenance: Vec::new(),
                    adapter_manifest_ref: "codex-session-import-v1".into(),
                    adapter_revision: 1,
                    strong_gate_receipt_ref: None,
                    admission: evertrace_domain::evidence::CorrelationAdmission::Unavailable,
                    partial_correlation_ref: None,
                    possible_duplicate_group_id: None,
                },
                scope_effect_claims: Vec::new(),
                source_local_evidence: None,
            };
            obs.validate().unwrap();
            rows.push(ObjectRow {
                row_id: format!("object:evidence:source_receipt:{receipt_id}"),
                row_class: Some(ObjectRowClass::Object),
                object_family: Some(ObjectFamily::Evidence),
                object_kind: Some("source_receipt".into()),
                object_id: Some(receipt_id.to_string()),
                current_revision_id: Some(receipt_id.to_string()),
                lifecycle: Some("immutable".into()),
                epistemic: Some("observed".into()),
                authority: Some("none".into()),
                publication_state: None,
                support_state: None,
                project_id: None,
                repository_id: Some(repo_id.to_string()),
                worktree_id: Some(wt_id.to_string()),
                task_id: None,
                workstream_id: None,
                session_id: Some(receipt.source_session_ref.clone()),
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::SourceReceiptRecorded(Box::new(
                        receipt,
                    )))
                    .unwrap()
                    .into(),
                ),
                source_event_seq: idx,
                projection_generation: 1,
            });
            rows.push(ObjectRow {
                row_id: format!("object:evidence:source_observation:{obs_id}"),
                row_class: Some(ObjectRowClass::Object),
                object_family: Some(ObjectFamily::Evidence),
                object_kind: Some("source_observation".into()),
                object_id: Some(obs_id.to_string()),
                current_revision_id: Some(obs_id.to_string()),
                lifecycle: Some("immutable".into()),
                epistemic: Some("observed".into()),
                authority: Some("none".into()),
                publication_state: None,
                support_state: None,
                project_id: None,
                repository_id: None,
                worktree_id: None,
                task_id: None,
                workstream_id: None,
                session_id: None,
                payload_json: Some(
                    serde_json::to_string(&JournalPayload::SourceObservationRecorded(Box::new(
                        obs,
                    )))
                    .unwrap()
                    .into(),
                ),
                source_event_seq: idx,
                projection_generation: 1,
            });
        }
        obs_refs.sort();
        let episode = WorkEpisode {
            episode_id,
            revision_id: episode_revision_id,
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id,
            workstream_id,
            repository_instance_id: Some(repo_id),
            worktree_instance_id: Some(wt_id),
            phase_contract: PhaseContract {
                local_goal: "Long outputs episode".into(),
                phase_kind: PhaseKind::Execute,
                phase_label: "exec".into(),
                primary_targets: vec![],
                entry_conditions: vec![],
                acceptance_boundary: "done".into(),
                expected_state_transition: "done".into(),
            },
            lifecycle_status: EpisodeLifecycle::Closed,
            boundary_status: BoundaryStatus::Confirmed,
            source_watermark: 40,
            semantic_watermark: 0,
            confirmation_watermark: 40,
            capture_watermark: 0,
            entry_worktree_snapshot_id: None,
            exit_worktree_snapshot_id: None,
            session_ids: vec!["s-big".into()],
            execution_lane_ids: vec![],
            attempt_ids: vec![],
            competing_attempt_group_ids: vec![],
            operation_burst_refs: vec![],
            worktree_transition_refs: vec![],
            failed_attempt_ids: vec![],
            interrupted_attempt_ids: vec![],
            returned_but_unselected_attempt_ids: vec![],
            selected_attempt_ids: vec![],
            failure_refs: vec![],
            interruption_refs: vec![],
            completed_outcome_refs: vec![],
            selected_outcome_refs: vec![],
            verification_refs: vec![],
            open_loops: vec![],
            checkpoint_refs: vec![],
            capture_receipt_revision_ids: vec![],
            capture_gap_refs: vec![],
            capture_outage_refs: vec![],
            pending_delta_stats: PendingDeltaStats::default(),
            pending_semantic_delta: Some(PendingSemanticInterval {
                after_watermark: 0,
                through_watermark: 40,
            }),
            boundary_candidate: None,
            capture_summary: CaptureSummary::default(),
            segmentation_correction_refs: vec![],
            work_artifact_refs: vec![],
            semantic_digest_refs: vec![],
            source_observation_refs: obs_refs,
        };
        rows.push(ObjectRow {
            row_id: format!("object:work:work_episode:{episode_revision_id}"),
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::Work),
            object_kind: Some("work_episode".into()),
            object_id: Some(episode_id.to_string()),
            current_revision_id: Some(episode_revision_id.to_string()),
            lifecycle: Some("closed".into()),
            epistemic: Some("current".into()),
            authority: Some("none".into()),
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: Some(repo_id.to_string()),
            worktree_id: Some(wt_id.to_string()),
            task_id: Some(task_id.to_string()),
            workstream_id: Some(workstream_id.to_string()),
            session_id: None,
            payload_json: Some(
                serde_json::to_string(&JournalPayload::WorkEpisodeRecorded(Box::new(episode)))
                    .unwrap()
                    .into(),
            ),
            source_event_seq: 41,
            projection_generation: 1,
        });
        let current = CurrentFacts::try_from(ProjectionSnapshot { frontier: 41, rows }).unwrap();
        let llm = LlmConfig {
            enabled: true,
            ..LlmConfig::default()
        };
        let planner = SynthesisPlanner::new(llm.clone());
        let config_hash = [8; 32];
        let max_wall = std::time::Duration::from_secs(60);
        let job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!("semantic_synthesis:{episode_revision_id}:0:40"),
            target_revision: episode_revision_id.to_string(),
            target_watermark: 40,
            target_generation: 1,
            kind: "semantic_synthesis_v1".into(),
            algorithm_revision: "semantic_synthesis_v1".into(),
            model_id: Some(llm.model),
            priority: 0,
            state: JobStatus::Leased,
            attempt: 1,
            backoff_until_us: None,
            config_hash,
            budget: planner.durable_budget(max_wall).unwrap(),
            terminal: None,
            lease_until_us: Some(1_000),
        };
        let input = scheduled_input(&current, &job).unwrap();
        assert!(input.input_omission.is_some());
        let Ok((Ok(prepared), _)) = planner
            .prepare_episode_job(&current, &job, config_hash, 100, max_wall, input)
            .unwrap()
        else {
            panic!("prepared synthesis expected");
        };
        let serialized_len = serde_json::to_vec(&prepared.input).unwrap().len();
        assert!(
            serialized_len < crate::provider::PROVIDER_REQUEST_MAX_BYTES - 16 * 1024,
            "aggregate synthesis payload ({serialized_len} bytes) must fit cleanly under PROVIDER_REQUEST_MAX_BYTES"
        );
    }
}
