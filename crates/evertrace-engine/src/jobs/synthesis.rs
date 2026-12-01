use std::str::FromStr;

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
        for row in current
            .other_rows()
            .iter()
            .filter(|row| row.row_kind == evertrace_store::ObjectRowKind::Data)
        {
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

pub(crate) mod source;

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

// Only this bounded, owned context crosses the provider wait in production.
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

// Preparation either finishes the durable job immediately or leaves a scoped
// synthesis step (provider input or an already-resolved audit/no-delta result).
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
        match &self.target {
            SynthesisTarget::Source {
                after_sequence,
                through_sequence,
                ..
            } => Ok((*after_sequence, *through_sequence)),
            SynthesisTarget::Episode(_) => episode
                .map(|episode| (episode.semantic_watermark, episode.source_watermark))
                .ok_or(crate::semantic::SemanticServiceError::InvalidInput),
        }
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
                        "semantic_synthesis:{}:{}:{}",
                        episode.revision_id, episode.semantic_watermark, episode.source_watermark
                    ),
                    episode.revision_generation,
                    effective_config_hash,
                ))
            })
            .collect::<Vec<_>>();
        episodes.sort_by_key(|episode| {
            (
                episode.lifecycle_status != EpisodeLifecycle::Closed,
                episode.source_watermark,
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
                        "semantic_synthesis:{}:{}:{}",
                        episode.revision_id, episode.semantic_watermark, episode.source_watermark
                    ),
                    target_revision: episode.revision_id.to_string(),
                    target_watermark: episode.source_watermark,
                    target_generation: episode.revision_generation,
                    kind: "semantic_synthesis_v1".into(),
                    algorithm_revision: "semantic_synthesis_v1".into(),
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
        let input = scheduled_input(current, job, None)?;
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
        durable_resolution(job, resolution, occurred_at_us, scope)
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
            None,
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
            Option<&evertrace_codex::HostProbeReport>,
        ),
        admission: F,
    ) -> Result<JournalCommand, crate::semantic::SemanticServiceError>
    where
        F: Fn(Vec<String>) -> Fut + Sync,
        Fut: std::future::Future<Output = Result<(), ProviderError>> + Send,
    {
        let mut physical = Vec::new();
        let mut input = scheduled_input(&current, job, Some(&mut physical))?;
        if !physical.is_empty() {
            input
                .extend_physical(&current, writer, access, physical, job.config_hash)
                .await?;
        }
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
                let verify = || admission(prepared.input.source_refs.clone());
                let derived = self.derive_prepared(&prepared, verify).await;
                let elapsed = started.elapsed();
                admission(prepared.input.source_refs.clone())
                    .await
                    .map_err(|_| crate::semantic::SemanticServiceError::BaseConflict)?;
                let current = writer
                    .project_current(true)
                    .await
                    .map_err(|_| evertrace_store::StoreError::StoreCorrupt)?;
                self.finish_prepared(prepared, &current, derived, elapsed)
                    .await?
            }
            Err(resolution) => resolution,
        };
        durable_resolution(job, resolution, occurred_at_us, scope)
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
                source::validate_input(
                    request.current,
                    source,
                    *after_sequence,
                    *through_sequence,
                    &request.selected_direct_refs,
                )?;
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
        }) || daily.calls >= self.llm.daily_call_budget
            || daily.wall_time_us
                >= self
                    .llm
                    .daily_wall_time_budget
                    .seconds()
                    .saturating_mul(1_000_000)
            || !self.llm.unlimited_token_budget
                && (daily.input_tokens.saturating_add(estimated_input)
                    > self.llm.daily_input_token_budget
                    || daily.output_tokens >= self.llm.daily_output_token_budget);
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
        // The revision is immutable. Require that exact claimed base to remain
        // current before using its skeleton for candidates and the successor.
        let episode = match &request.target {
            SynthesisTarget::Episode(revision) => Some(current_episode(current, *revision)?),
            SynthesisTarget::Source { .. } => None,
        };
        let from_watermark = input.from_watermark;
        let to_watermark = input.to_watermark;
        let derived = match derived {
            Ok(value) => value,
            Err(error) => {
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
                    ProviderError::MissingSecret
                        | ProviderError::Disabled
                        | ProviderError::RequestOversize
                ));
                return audit_resolution(
                    self,
                    &request,
                    episode.as_ref(),
                    fingerprint,
                    status,
                    DerivationQuotaUsage {
                        calls,
                        wall_time_us: u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
                        ..DerivationQuotaUsage::default()
                    },
                );
            }
        };
        if !self.llm.unlimited_token_budget
            && (daily.input_tokens.saturating_add(derived.input_tokens)
                > self.llm.daily_input_token_budget
                || daily.output_tokens.saturating_add(derived.output_tokens)
                    > self.llm.daily_output_token_budget)
            || daily.wall_time_us.saturating_add(derived.wall_time_us)
                > self
                    .llm
                    .daily_wall_time_budget
                    .seconds()
                    .saturating_mul(1_000_000)
        {
            return audit_resolution(
                self,
                &request,
                episode.as_ref(),
                fingerprint,
                DerivationRunStatus::BudgetExhausted,
                DerivationQuotaUsage {
                    input_tokens: derived.input_tokens,
                    output_tokens: derived.output_tokens,
                    calls: 1,
                    wall_time_us: derived.wall_time_us,
                },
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
            application.omissions.push(omission);
            if application.completeness
                == evertrace_domain::semantic::SemanticCompleteness::Complete
            {
                application.completeness =
                    evertrace_domain::semantic::SemanticCompleteness::Partial;
            }
        }
        if let Some(episode) = &episode {
            isolate_invalid_candidates(&mut application, episode, request.current)?;
        }
        // The closed provider result permits at most one candidate. Resolve
        // its cohort's assets once, after schema/protection, not per record.
        let coverage = match (application.candidates.first(), &self.inventory) {
            (Some(SemanticCandidate::ProcedureProposal { payload, .. }), Some(inventory)) => {
                match inventory
                    .procedure_coverage(request.current, payload.draft(), &evidence_refs)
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
        let successor = if let Some(episode) = episode {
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
            episode
                .validate_successor(&successor)
                .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
            Some(Box::new(successor))
        } else {
            None
        };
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

fn durable_resolution(
    job: &DurableJob,
    resolution: SynthesisResolution,
    occurred_at_us: i64,
    scope: EventScope,
) -> Result<JournalCommand, crate::semantic::SemanticServiceError> {
    let backoff = match &resolution {
        SynthesisResolution::Audit { run, .. } if run.source_target.is_some() => {
            source::retry_not_before(run, job.attempt)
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
        .filter(|row| row.row_kind == evertrace_store::ObjectRowKind::Data)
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
            || !episode.experiment_run_refs.is_empty();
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
    job.kind == "semantic_synthesis_v1"
        && job.algorithm_revision == "semantic_synthesis_v1"
        && job.model_id.as_deref() == Some(llm.model.as_str())
        && job.config_hash == effective_config_hash
}

pub(crate) const SYNTHESIS_JOB_MAX_INPUT_TOKENS: u64 = 32_768;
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
        max_items: 64,
        max_bytes: Some(256 * 1024),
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
        Ok(evertrace_domain::semantic::SemanticJobTarget::Episode(_)) => {
            scheduled_input(current, job, None).is_ok()
        }
        Ok(evertrace_domain::semantic::SemanticJobTarget::Source { .. }) => {
            source::input(current, job).is_ok()
        }
        Err(_) => false,
    }
}

struct EpisodeJobInput {
    episode: WorkEpisode,
    trigger: SemanticDigestTrigger,
    delta: Vec<ProtectedDeltaItem>,
    refs: Vec<String>,
    physical_only: bool,
}

type PhysicalSource = std::sync::Arc<evertrace_domain::evidence::SourceObservation>;

fn scheduled_input(
    current: &CurrentFacts,
    job: &DurableJob,
    physical: Option<&mut Vec<PhysicalSource>>,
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
    let task_id = episode.task_id.to_string();
    let authority = SegmentationCurrentView::from_rows(current.frontier(), current.other_rows())
        .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
    let mut by_ref = std::collections::BTreeMap::new();
    for (surface, _seq) in current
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
        if by_ref.len() == 64 && !by_ref.contains_key(&reference) {
            continue;
        }
        by_ref.insert(
            reference,
            (
                ProtectedDeltaKind::Progress,
                bounded_protected_text(&surface.protected_text),
            ),
        );
    }
    if by_ref.is_empty()
        && let Some(physical) = physical
    {
        *physical = physical_result_sources(current, &authority, &episode)?;
    }
    let refs = by_ref.keys().cloned().collect::<Vec<_>>();
    let delta = by_ref
        .into_iter()
        .map(|(reference, (kind, value))| ProtectedDeltaItem {
            kind,
            value,
            direct_refs: vec![reference],
        })
        .collect();
    Ok(EpisodeJobInput {
        episode,
        trigger,
        delta,
        refs,
        physical_only: false,
    })
}

// Select only results already present in this Episode's frozen bursts and still
// admitted under the same precise binding. No history, command line or stdout is sent.
fn physical_result_sources(
    current: &CurrentFacts,
    authority: &SegmentationCurrentView,
    episode: &WorkEpisode,
) -> Result<Vec<PhysicalSource>, crate::semantic::SemanticServiceError> {
    use crate::semantic::SemanticServiceError::InvalidInput;
    use evertrace_domain::evidence::{
        CorrelationStrength, NormalizationState, ObservationRole, PairingState,
    };
    let revision = episode.revision_id.to_string();
    let boundary = current
        .other_data_rows()
        .find(|row| {
            row.object_kind.as_deref() == Some("work_episode")
                && row.current_revision_id.as_deref() == Some(&revision)
        })
        .ok_or(InvalidInput)?
        .source_event_seq;
    let ids = episode
        .operation_burst_refs
        .iter()
        .map(ToString::to_string)
        .collect::<std::collections::BTreeSet<_>>();
    let mut selected = std::collections::BTreeMap::new();
    for row in current.other_data_rows().filter(|row| {
        row.source_event_seq <= boundary
            && row.object_kind.as_deref() == Some("operation_burst")
            && row.object_id.as_ref().is_some_and(|id| ids.contains(id))
    }) {
        let JournalPayload::OperationBurstRecorded(burst) =
            serde_json::from_str(row.payload_json.as_deref().ok_or(InvalidInput)?)
                .map_err(|_| InvalidInput)?
        else {
            return Err(InvalidInput);
        };
        if burst.primary_binding.task_id != Some(episode.task_id)
            || burst.primary_binding.workstream_id != Some(episode.workstream_id)
            || burst.primary_binding.episode_id != Some(episode.episode_id)
        {
            continue;
        }
        for member in &burst.members {
            let Some((op, binding)) = authority
                .operation(member.operation_id)
                .zip(authority.binding(member.operation_id))
            else {
                continue;
            };
            if member.source_watermark > episode.source_watermark
                || member.source_watermark <= episode.semantic_watermark
                || op.operation_revision != member.operation_revision
                || op.pairing_state != PairingState::Paired
                || binding.work_binding_revision_id != member.work_binding_revision_id
                || binding.assignment_status != AssignmentStatus::Resolved
                || binding.primary_binding != burst.primary_binding
                || op.execution_lane_id != Some(burst.execution_lane_id)
                || !authority
                    .occurrence(op.host_occurrence_id)
                    .is_some_and(|occurrence| {
                        occurrence.correlation_strength == CorrelationStrength::Exact
                            && occurrence.possible_duplicate_group_id.is_none()
                            && occurrence.normalization_state
                                != NormalizationState::NormalizationConflicted
                    })
            {
                continue;
            }
            let ([result], [scope]) = (
                op.result_source_observation_refs.as_slice(),
                op.scope_effect_ids.as_slice(),
            ) else {
                continue;
            };
            if !member.source_observation_refs.contains(result)
                || !authority.scope_effect(*scope).is_some_and(|effect| {
                    effect.operation_id == member.operation_id
                        && effect.repository_instance_id == episode.repository_instance_id
                        && effect.worktree_instance_id == episode.worktree_instance_id
                })
            {
                continue;
            }
            let Some((observation, seq)) = current.source_observation(*result) else {
                continue;
            };
            if seq <= episode.semantic_watermark
                || seq > episode.source_watermark
                || observation.observation_role != ObservationRole::Result
                || !current
                    .source_receipt(observation.source_receipt_ref)
                    .is_some_and(|(receipt, _)| {
                        receipt.archive_mode == evertrace_domain::evidence::SourceArchiveMode::Exact
                            && receipt.protected_length <= 128 * 1024
                            && evertrace_capture::execution_source::is_execution(
                                observation,
                                receipt,
                            )
                    })
            {
                continue;
            }
            selected.insert((seq, *result), observation.clone());
            if selected.len() > 8 {
                selected.pop_first();
            }
        }
    }
    Ok(selected.into_values().collect())
}

impl EpisodeJobInput {
    async fn extend_physical(
        &mut self,
        current: &CurrentFacts,
        writer: &crate::WriterHandle,
        (runtime, report): (
            &evertrace_capture::RuntimeSnapshot,
            Option<&evertrace_codex::HostProbeReport>,
        ),
        sources: Vec<PhysicalSource>,
        config_hash: [u8; 32],
    ) -> Result<(), crate::semantic::SemanticServiceError> {
        use crate::semantic::SemanticServiceError::InvalidInput;
        let mut refs = sources
            .iter()
            .map(|row| row.source_observation_id.to_string())
            .collect::<Vec<_>>();
        refs.sort();
        if !crate::session_import::blocked_source_observations(
            writer,
            report,
            current,
            &refs,
            config_hash,
        )
        .await
        .map_err(|_| InvalidInput)?
        .is_empty()
        {
            return Err(InvalidInput);
        }
        let records = sources
            .into_iter()
            .map(|source| {
                current
                    .source_receipt(source.source_receipt_ref)
                    .map(|(receipt, _)| (source, receipt.clone()))
                    .ok_or(InvalidInput)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let dir = runtime.cas_dir.clone();
        let delta = tokio::task::spawn_blocking(move || {
            let cas = evertrace_capture::CasStore::open_existing(dir).map_err(|_| InvalidInput)?;
            let mut delta = Vec::new();
            for (source, receipt) in records {
                let digest = receipt.cas_ref.parse().map_err(|_| InvalidInput)?;
                let (bytes, _) = cas.read_bounded(&digest, 128*1024, 128*1024).map_err(|_| InvalidInput)?;
                let mut verifier = evertrace_capture::cas::SourceArchiveVerifier::new(&receipt, &source).map_err(|_| InvalidInput)?;
                verifier.update(&bytes).map_err(|_| InvalidInput)?;
                verifier.finish().map_err(|_| InvalidInput)?;
                if let Some(exit) = evertrace_capture::execution_source::execution_exit_code(&source, &receipt, &bytes) {
                    delta.push(ProtectedDeltaItem {
                        kind: ProtectedDeltaKind::Progress,
                        value: format!("Observed process exit code {exit}; not an acceptance or verifier result."),
                        direct_refs: vec![source.source_observation_id.to_string()],
                    });
                }
            }
            Ok::<_, crate::semantic::SemanticServiceError>(delta)
        }).await.map_err(|_| InvalidInput)??;
        self.refs = delta
            .iter()
            .flat_map(|item| item.direct_refs.iter().cloned())
            .collect();
        self.refs.sort();
        self.physical_only = !delta.is_empty();
        self.delta = delta;
        Ok(())
    }
}

fn bounded_protected_text(protected_text: &str) -> String {
    const MAX_BYTES: usize = 4096;
    let mut end = protected_text.len().min(MAX_BYTES);
    while !protected_text.is_char_boundary(end) {
        end -= 1;
    }
    protected_text[..end].to_owned()
}

fn current_episode(
    current: &CurrentFacts,
    revision_id: RevisionId,
) -> Result<WorkEpisode, crate::semantic::SemanticServiceError> {
    let episodes = current
        .other_rows()
        .iter()
        .filter(|row| row.row_kind == evertrace_store::ObjectRowKind::Data)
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

/// Rebuild reservations from the existing claim history. Unacknowledged,
/// failed and interrupted calls keep their whole ceiling; a committed synthesis
/// run replaces only its own final reservation, so it is never counted twice.
/// A per-query reduction of bounded daily pages, borrowing existing current jobs.
/// No history payloads or cross-query cache are retained by the writer actor.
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
                                | super::procedure::KIND
                                | crate::segmentation::refinement::KIND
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
                JournalPayload::JobState(job)
                    if job.kind == "semantic_synthesis_v1"
                        && self.run_command == Some(row.command_id) =>
                {
                    // The terminal's real run replaces only its latest claim;
                    // failed/interrupted earlier attempts stay reserved.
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
            // Current leased metadata also reserves a call started on a prior
            // day, without looking up any old journal body or creation event.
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
        // Cap per-job reservation to a single-call ceiling so legacy durable
        // jobs storing full daily budgets do not self-deadlock on the second call.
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

fn daily_usage(prior: &[SemanticDerivationRun], occurred_at_us: i64) -> DerivationQuotaUsage {
    prior
        .iter()
        .filter(|run| run.created_at_us / DAY_US == occurred_at_us / DAY_US)
        .fold(DerivationQuotaUsage::default(), |mut total, run| {
            total.input_tokens = total
                .input_tokens
                .saturating_add(run.quota_usage.input_tokens);
            total.output_tokens = total
                .output_tokens
                .saturating_add(run.quota_usage.output_tokens);
            total.calls = total.calls.saturating_add(run.quota_usage.calls);
            total.wall_time_us = total
                .wall_time_us
                .saturating_add(run.quota_usage.wall_time_us);
            total
        })
}

fn prior_runs(
    current: &CurrentFacts,
) -> Result<Vec<SemanticDerivationRun>, crate::semantic::SemanticServiceError> {
    prior_runs_rows(current.other_rows())
}

fn prior_runs_rows(
    rows: &[evertrace_store::ObjectRow],
) -> Result<Vec<SemanticDerivationRun>, crate::semantic::SemanticServiceError> {
    rows.iter()
        .filter(|row| row.row_kind == evertrace_store::ObjectRowKind::Data)
        .filter(|row| row.object_kind.as_deref() == Some("semantic_derivation_run"))
        .map(|row| {
            let payload: JournalPayload = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(crate::semantic::SemanticServiceError::InvalidInput)?,
            )
            .map_err(|_| crate::semantic::SemanticServiceError::InvalidInput)?;
            match payload {
                JournalPayload::SemanticDerivationRunRecorded(value) => Ok(*value),
                _ => Err(crate::semantic::SemanticServiceError::InvalidInput),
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
                if payload.draft().scope != expected {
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

/// Physical-only input has no authority to add an outcome, decision or reusable asset.
/// The provider can group identical measurements, but may not reinterpret their meaning.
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
    })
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

fn run(
    planner: &SynthesisPlanner,
    request: &SynthesisRequest<'_>,
    episode: Option<&WorkEpisode>,
    fingerprint: [u8; 32],
    status: DerivationRunStatus,
    quota_usage: DerivationQuotaUsage,
) -> Result<SemanticDerivationRun, crate::semantic::SemanticServiceError> {
    let (from_watermark, to_watermark) = request.interval(episode)?;
    Ok(SemanticDerivationRun {
        derivation_run_id: SemanticDerivationRunId::new_v7(),
        episode_id: episode.map(|episode| episode.episode_id),
        episode_revision_id: episode.map(|episode| episode.revision_id),
        from_watermark,
        to_watermark,
        selected_direct_refs: request.selected_direct_refs.clone(),
        job_fingerprint: fingerprint,
        status,
        quota_usage,
        model_id: planner.llm.model.clone(),
        prompt_hash: if request.source_target().is_some() {
            crate::provider::source_prompt_hash()
        } else {
            planner.prompt_hash
        },
        schema_version: SEMANTIC_SCHEMA_VERSION,
        algorithm_revision: request.algorithm_revision.clone(),
        effective_config_hash: request.effective_config_hash,
        created_at_us: request.occurred_at_us,
        source_target: request.source_target().cloned(),
    })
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
            target_revision: RevisionId::new_v7().to_string(),
            target_watermark: 1,
            target_generation: 1,
            kind: super::super::procedure::KIND.into(),
            algorithm_revision: super::super::procedure::KIND.into(),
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
            object_family: None,
            object_id: None,
            revision_id: None,
            scope: EventScope::default(),
            occurred_at_us: at,
            ingested_at_us: at,
            source_kind: SourceKind::System,
            source_ref_json: None,
            payload_schema: 1,
            payload_json: serde_json::to_string(&payload).unwrap(),
            content_hash: [0; 32],
            causation_id: None,
            correlation_id: None,
            effective_config_hash: [1; 32],
            algorithm_revision: super::super::procedure::KIND.into(),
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
        // Rebuilding from the same durable facts never reserves a second call.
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
}
