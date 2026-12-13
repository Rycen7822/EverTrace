use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
    time::Duration,
};

use evertrace_capture::CasStore;
use evertrace_codex::CodexCapabilities;
#[cfg(test)]
use evertrace_domain::ids::CommandId;
use evertrace_domain::{
    canonical::{CanonicalValue, sha256},
    config::{LlmConfig, SessionSegmentationConfig},
    evidence::{
        EvidenceSourceKind, ObservationRole, ProtectedPresentation, SourceInstanceId,
        SourceReceipt, SourceRevision, SourceRole,
    },
    ids::{
        JobId, RepositoryId, SourceObservationId, TaskId, WorkEpisodeId, WorkstreamId, WorktreeId,
    },
    revision::RevisionId,
    semantic::DerivationQuotaUsage,
    work::{
        BoundaryStatus, CaptureSummary, EpisodeLifecycle, PendingDeltaStats,
        PendingSemanticInterval, PhaseContract, PhaseKind, Task, TaskIdentityConfidence,
        TaskLifecycle, TaskScopeMembership, WorkEpisode, Workstream, WorkstreamStatus,
    },
};
#[cfg(test)]
use evertrace_store::JournalCommand;
use evertrace_store::{
    DurableJob, EventScope, JobBudget, JobStatus, JournalEventDraft, JournalPayload,
    ObjectDeletionCandidateAdmissionView, RuntimeSchedulerView, SessionAccessDecision,
    SessionBodyState, SessionImportCurrentView, SourceKind, projections::CurrentFacts,
};
use thiserror::Error;

use crate::{
    WriterHandle,
    jobs::{
        SynthesisPlanner,
        synthesis::{bounded_protected_text_with_limit, claim_reservation},
    },
    provider::{
        BoundaryMessageInput, SessionBoundaryDecision, SessionBoundaryInput, SessionBoundarySegment,
    },
};

pub(crate) const KIND: &str = evertrace_store::SESSION_SEGMENTATION_JOB_KIND;
pub(crate) const MAX_BOUNDARY_MESSAGE_BYTES: usize = 1024;
pub(crate) const BOUNDARY_MAX_INPUT_TOKENS: u64 = 32_768;
pub(crate) const BOUNDARY_MAX_OUTPUT_TOKENS: u64 = 2_048;
const BOUNDARY_WINDOW_MAX_JSON_BYTES: usize = 96 * 1024;
const MAX_EPISODE_OBSERVATIONS: usize = 2048;
const ADMISSION_CHUNK_SIZE: usize = 64;
const DETERMINISTIC_WALL_TIME_MS: u64 = 5_000;
const MAX_BACKOFF_US: i64 = 300_000_000;

type SessionHwm = (
    BTreeMap<(SourceInstanceId, SourceRevision), u64>,
    BTreeSet<SourceObservationId>,
);

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub(crate) enum SessionEpisodeError {
    #[error("session episode input is invalid")]
    InvalidInput,
    #[error("session episode store check failed")]
    Store,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionTriggerKind {
    FinalFlush,
    BatchThreshold,
    QuietWindow,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SessionBufferItemKind {
    Message { role: &'static str, text: String },
    Tool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionBufferItem {
    pub(crate) obs_id: SourceObservationId,
    pub(crate) source_instance_id: SourceInstanceId,
    pub(crate) source_revision: SourceRevision,
    pub(crate) source_sequence: u64,
    pub(crate) journal_seq: u64,
    pub(crate) event_time_us: i64,
    pub(crate) recorded_at_us: i64,
    pub(crate) repository_id: RepositoryId,
    pub(crate) worktree_id: WorktreeId,
    pub(crate) kind: SessionBufferItemKind,
    pub(crate) is_other_role: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionUncutBuffer {
    pub(crate) session_id: String,
    pub(crate) repository_id: RepositoryId,
    pub(crate) worktree_id: WorktreeId,
    pub(crate) worktree_ids: Vec<WorktreeId>,
    pub(crate) items: Vec<SessionBufferItem>,
    pub(crate) boundary_messages: Vec<BoundaryMessageInput>,
    pub(crate) message_positions: Vec<usize>,
    pub(crate) total_uncut_messages: usize,
    pub(crate) window_truncated_by_cap: bool,
    pub(crate) is_final: bool,
    pub(crate) latest_recorded_at_us: i64,
    pub(crate) max_source_sequence: u64,
}

impl SessionUncutBuffer {
    pub(crate) fn max_journal_seq(&self) -> u64 {
        self.items
            .iter()
            .map(|item| item.journal_seq)
            .max()
            .unwrap_or(0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CutEpisodeSlice {
    pub(crate) phase_kind: PhaseKind,
    pub(crate) phase_label: String,
    pub(crate) local_goal: String,
    pub(crate) source_observation_refs: Vec<SourceObservationId>,
    pub(crate) source_watermark: u64,
    pub(crate) worktree_id: WorktreeId,
}

pub(crate) fn deterministic_session_task_id(
    session_id: &str,
) -> Result<TaskId, SessionEpisodeError> {
    let digest = container_digest("task", &[session_id])?;
    format!("task:{}", format_uuid_v7(digest))
        .parse()
        .map_err(|_| SessionEpisodeError::InvalidInput)
}

pub(crate) fn deterministic_session_workstream_id(
    session_id: &str,
) -> Result<WorkstreamId, SessionEpisodeError> {
    let digest = container_digest("workstream", &[session_id])?;
    format!("ws:{}", format_uuid_v7(digest))
        .parse()
        .map_err(|_| SessionEpisodeError::InvalidInput)
}

pub(crate) fn deterministic_session_episode_id(
    session_id: &str,
    first_obs: SourceObservationId,
    last_obs: SourceObservationId,
) -> Result<WorkEpisodeId, SessionEpisodeError> {
    let first = first_obs.to_string();
    let last = last_obs.to_string();
    let digest = container_digest("episode", &[session_id, &first, &last])?;
    format!("ep:{}", format_uuid_v7(digest))
        .parse()
        .map_err(|_| SessionEpisodeError::InvalidInput)
}

fn container_digest(kind: &str, parts: &[&str]) -> Result<[u8; 32], SessionEpisodeError> {
    let mut seq = Vec::with_capacity(parts.len() + 1);
    seq.push(CanonicalValue::String(kind.to_owned()));
    seq.extend(
        parts
            .iter()
            .map(|part| CanonicalValue::String((*part).to_owned())),
    );
    sha256(
        "evertrace.session_container",
        1,
        &CanonicalValue::Sequence(seq),
    )
    .map_err(|_| SessionEpisodeError::InvalidInput)
}

fn format_uuid_v7(digest: [u8; 32]) -> String {
    let mut b = [0_u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn is_session_entry_rejected(entry: &evertrace_store::SessionImportCurrent) -> bool {
    matches!(
        entry.body_state,
        SessionBodyState::BlockedUntrusted
            | SessionBodyState::BlockedUnapproved
            | SessionBodyState::BlockedScopeUnresolved
    ) || entry.access_decision == Some(SessionAccessDecision::Revoked)
}

pub(crate) fn session_segmentation_budget(
    llm: &LlmConfig,
    max_wall_time: Duration,
    use_llm: bool,
) -> Result<JobBudget, SessionEpisodeError> {
    if !use_llm {
        return Ok(JobBudget {
            max_items: 64,
            max_bytes: Some(128 * 1024),
            max_input_tokens: None,
            max_output_tokens: None,
            max_calls: None,
            max_wall_time_ms: DETERMINISTIC_WALL_TIME_MS,
        });
    }
    let max_wall_time_ms = llm
        .timeout
        .seconds()
        .saturating_mul(1_000)
        .min(u64::try_from(max_wall_time.as_millis()).unwrap_or(u64::MAX))
        .min(llm.daily_wall_time_budget.seconds().saturating_mul(1_000));
    if max_wall_time_ms == 0 {
        return Err(SessionEpisodeError::InvalidInput);
    }
    Ok(JobBudget {
        max_items: 64,
        max_bytes: Some(128 * 1024),
        max_input_tokens: Some(
            llm.daily_input_token_budget
                .clamp(1, BOUNDARY_MAX_INPUT_TOKENS),
        ),
        max_output_tokens: Some(
            llm.daily_output_token_budget
                .clamp(1, BOUNDARY_MAX_OUTPUT_TOKENS),
        ),
        max_calls: Some(1),
        max_wall_time_ms,
    })
}

pub(crate) fn buffer_forces_deterministic_fallback(
    buffer: &SessionUncutBuffer,
    config: &SessionSegmentationConfig,
) -> bool {
    buffer.is_final || buffer.total_uncut_messages >= usize::from(config.max_buffer_messages)
}

pub(crate) fn retry_backoff_us(attempt: u32, now_us: i64) -> i64 {
    let shift = attempt.saturating_sub(1).min(6);
    let delay = 5_000_000_i64
        .saturating_mul(1_i64 << shift)
        .min(MAX_BACKOFF_US);
    now_us.saturating_add(delay)
}

pub(crate) fn daily_budget_allows(
    usage: &DerivationQuotaUsage,
    job: &DurableJob,
    llm: &LlmConfig,
) -> bool {
    crate::jobs::llm_budget::quota_allows_additional(llm, *usage, claim_reservation(job))
}

fn trigger_tag(kind: SessionTriggerKind) -> &'static str {
    match kind {
        SessionTriggerKind::FinalFlush => "final",
        SessionTriggerKind::BatchThreshold => "batch",
        SessionTriggerKind::QuietWindow => "quiet",
    }
}

fn job_idempotency_key(
    session_id: &str,
    first_obs: SourceObservationId,
    kind: SessionTriggerKind,
) -> String {
    format!("{KIND}:{session_id}:{first_obs}:{}", trigger_tag(kind))
}

fn parse_key_first_obs(job: &DurableJob) -> Option<SourceObservationId> {
    let prefix = format!("{KIND}:{}:", job.target_revision);
    let tail = job.idempotency_key.strip_prefix(&prefix)?;
    let (obs_str, tag) = tail.rsplit_once(':')?;
    if !matches!(tag, "final" | "batch" | "quiet") {
        return None;
    }
    SourceObservationId::from_str(obs_str).ok()
}

pub(crate) fn job_target_is_current(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    job: &DurableJob,
    config: &SessionSegmentationConfig,
    config_hash: [u8; 32],
) -> Result<bool, SessionEpisodeError> {
    if job.kind != KIND
        || job.algorithm_revision != KIND
        || job.config_hash != config_hash
        || job.target_generation != job.target_watermark.max(1)
    {
        return Ok(false);
    }
    let Some(expected_first_obs) = parse_key_first_obs(job) else {
        return Ok(false);
    };
    if cas.is_some() {
        let Some(buffer) = derive_session_buffer(current, cas, &job.target_revision, config)?
        else {
            return Ok(false);
        };
        return Ok(buffer.max_journal_seq() == job.target_watermark
            && buffer.items.first().map(|item| item.obs_id) == Some(expected_first_obs));
    }
    if session_import_gate(current, &job.target_revision)?.rejected {
        return Ok(false);
    }
    let session_receipts = current.source_receipts_for_session_segmentation(&job.target_revision);
    let receipt_by_obs = session_receipts
        .iter()
        .map(|receipt| (receipt.source_observation_id, receipt))
        .collect::<std::collections::HashMap<_, _>>();
    let (hwm_by_source, committed_obs) =
        session_hwms(current, &job.target_revision, &receipt_by_obs)?;
    let mut has_expected_first = false;
    let mut max_seq = 0_u64;
    for receipt in session_receipts.iter() {
        let seq = receipt.seq;
        if receipt.has_unsupported_classification
            || matches!(
                receipt.observation_role,
                ObservationRole::StateProbe | ObservationRole::Lifecycle
            )
            || committed_obs.contains(&receipt.source_observation_id)
            || hwm_by_source
                .get(&(
                    (*receipt.source_instance_id).clone(),
                    (*receipt.source_revision).clone(),
                ))
                .is_some_and(|&hwm| receipt.source_sequence <= hwm)
        {
            continue;
        }
        if receipt.source_observation_id == expected_first_obs {
            has_expected_first = true;
        }
        max_seq = max_seq.max(seq);
    }
    Ok(has_expected_first && max_seq >= job.target_watermark)
}

type CoveredSessionJobs = (BTreeSet<String>, BTreeSet<String>, BTreeSet<(String, u64)>);

fn covered_session_jobs(
    view: &RuntimeSchedulerView,
    effective_config_hash: [u8; 32],
    now_us: i64,
) -> CoveredSessionJobs {
    let mut active_sessions = BTreeSet::new();
    let mut deferred_llm_sessions = BTreeSet::new();
    let mut covered = BTreeSet::new();
    for job in view.jobs.iter().filter(|job| job.kind == KIND) {
        let is_deferred_llm = job.state == JobStatus::Queued
            && job.model_id.is_some()
            && job
                .backoff_until_us
                .is_some_and(|deadline| deadline > now_us);
        if is_deferred_llm {
            deferred_llm_sessions.insert(job.target_revision.clone());
        } else if matches!(job.state, JobStatus::Queued | JobStatus::Leased) {
            active_sessions.insert(job.target_revision.clone());
        }
        if job.config_hash == effective_config_hash {
            covered.insert((job.idempotency_key.clone(), job.target_generation));
        }
    }
    (active_sessions, deferred_llm_sessions, covered)
}

pub(crate) fn next_quiet_wake_delay_from_candidates(
    candidates: &[SessionUncutBuffer],
    view: &RuntimeSchedulerView,
    config: &SessionSegmentationConfig,
    effective_config_hash: [u8; 32],
    now_us: i64,
) -> Option<Duration> {
    if candidates.is_empty() {
        return None;
    }
    let (active_sessions, deferred_llm_sessions, covered) =
        covered_session_jobs(view, effective_config_hash, now_us);
    let mut min_delay: Option<Duration> = None;
    for buffer in candidates {
        if active_sessions.contains(&buffer.session_id)
            || deferred_llm_sessions.contains(&buffer.session_id)
            || buffer.is_final
        {
            continue;
        }
        let Some(first_obs) = buffer.items.first().map(|item| item.obs_id) else {
            continue;
        };
        let generation = buffer.max_journal_seq().max(1);
        let waiting_for_quiet = match session_trigger_kind(buffer, config, now_us) {
            None => true,
            Some(SessionTriggerKind::BatchThreshold) => {
                let batch_key = job_idempotency_key(
                    &buffer.session_id,
                    first_obs,
                    SessionTriggerKind::BatchThreshold,
                );
                let quiet_key = job_idempotency_key(
                    &buffer.session_id,
                    first_obs,
                    SessionTriggerKind::QuietWindow,
                );
                covered.contains(&(batch_key, generation))
                    && !covered.contains(&(quiet_key, generation))
            }
            Some(_) => false,
        };
        if !waiting_for_quiet {
            continue;
        }
        if let Some(remaining_us) = quiet_remaining_us(buffer, config, now_us)
            && remaining_us > 0
        {
            let delay = Duration::from_micros(remaining_us as u64);
            min_delay = Some(min_delay.map_or(delay, |prev| prev.min(delay)));
        }
    }
    min_delay
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn next_quiet_wake_delay(
    current: &CurrentFacts,
    view: &RuntimeSchedulerView,
    cas: Option<&CasStore>,
    config: &SessionSegmentationConfig,
    effective_config_hash: [u8; 32],
    now_us: i64,
) -> Result<Option<Duration>, SessionEpisodeError> {
    let candidates = session_candidates(current, cas, config)?;
    Ok(next_quiet_wake_delay_from_candidates(
        &candidates,
        view,
        config,
        effective_config_hash,
        now_us,
    ))
}

fn select_trigger_for_buffer(
    buffer: &SessionUncutBuffer,
    config: &SessionSegmentationConfig,
    now_us: i64,
    covered: &BTreeSet<(String, u64)>,
) -> Option<SessionTriggerKind> {
    let first_obs = buffer.items.first().map(|item| item.obs_id)?;
    let generation = buffer.max_journal_seq().max(1);
    let primary_trigger = session_trigger_kind(buffer, config, now_us)?;
    if !covered.contains(&(
        job_idempotency_key(&buffer.session_id, first_obs, primary_trigger),
        generation,
    )) {
        Some(primary_trigger)
    } else if primary_trigger == SessionTriggerKind::BatchThreshold
        && quiet_remaining_us(buffer, config, now_us).is_some_and(|rem| rem <= 0)
        && !covered.contains(&(
            job_idempotency_key(
                &buffer.session_id,
                first_obs,
                SessionTriggerKind::QuietWindow,
            ),
            generation,
        ))
    {
        Some(SessionTriggerKind::QuietWindow)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn build_segmentation_job(
    idempotency_key: String,
    session_id: String,
    max_journal_seq: u64,
    generation: u64,
    model_id: Option<String>,
    effective_config_hash: [u8; 32],
    budget: JobBudget,
) -> DurableJob {
    DurableJob {
        job_id: JobId::new_v7(),
        idempotency_key,
        target_revision: session_id,
        target_watermark: max_journal_seq,
        target_generation: generation,
        kind: KIND.to_owned(),
        algorithm_revision: KIND.to_owned(),
        model_id,
        priority: 8,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash: effective_config_hash,
        budget,
        terminal: None,
        lease_until_us: None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn plan_jobs_from_candidates(
    writer: &WriterHandle,
    current: &CurrentFacts,
    view: &RuntimeSchedulerView,
    candidates: &[SessionUncutBuffer],
    report: Option<&CodexCapabilities>,
    synthesis: &SynthesisPlanner,
    config: &SessionSegmentationConfig,
    effective_config_hash: [u8; 32],
    max_wall_time: Duration,
    now_us: i64,
    limit: usize,
) -> Result<Vec<DurableJob>, SessionEpisodeError> {
    if limit == 0 || candidates.is_empty() {
        return Ok(Vec::new());
    }
    let llm_available = synthesis.llm.enabled && synthesis.provider.is_some();
    let daily_usage = if llm_available {
        Some(
            writer
                .llm_daily_usage(now_us, view.frontier, &view.jobs)
                .await
                .map_err(|_| SessionEpisodeError::Store)?,
        )
    } else {
        None
    };

    let (mut active_sessions, deferred_llm_sessions, mut covered) =
        covered_session_jobs(view, effective_config_hash, now_us);

    let mut planned = Vec::new();
    for buffer in candidates {
        if active_sessions.contains(&buffer.session_id) {
            continue;
        }
        let forced_fallback = buffer_forces_deterministic_fallback(buffer, config);
        if deferred_llm_sessions.contains(&buffer.session_id) && !forced_fallback {
            continue;
        }
        let Some(first_obs) = buffer.items.first().map(|item| item.obs_id) else {
            continue;
        };
        let max_journal_seq = buffer.max_journal_seq();
        let generation = max_journal_seq.max(1);
        let Some(trigger) = select_trigger_for_buffer(buffer, config, now_us, &covered) else {
            continue;
        };
        let idempotency_key = job_idempotency_key(&buffer.session_id, first_obs, trigger);

        let mut use_llm = llm_available && !buffer.boundary_messages.is_empty();
        if use_llm {
            let probe_budget = session_segmentation_budget(&synthesis.llm, max_wall_time, true)?;
            let probe = build_segmentation_job(
                idempotency_key.clone(),
                buffer.session_id.clone(),
                max_journal_seq,
                generation,
                Some(synthesis.llm.model.clone()),
                effective_config_hash,
                probe_budget,
            );
            if let Some(usage) = &daily_usage
                && !daily_budget_allows(usage, &probe, &synthesis.llm)
                && forced_fallback
            {
                use_llm = false;
            }
        }
        if !use_llm && !forced_fallback {
            continue;
        }

        let obs_refs = buffer
            .items
            .iter()
            .map(|item| item.obs_id)
            .collect::<Vec<_>>();
        if !session_slice_allowed(
            writer,
            report,
            current,
            buffer.repository_id,
            &obs_refs,
            effective_config_hash,
        )
        .await?
        {
            continue;
        }

        let budget = session_segmentation_budget(&synthesis.llm, max_wall_time, use_llm)?;
        covered.insert((idempotency_key.clone(), generation));
        active_sessions.insert(buffer.session_id.clone());
        planned.push(build_segmentation_job(
            idempotency_key,
            buffer.session_id.clone(),
            max_journal_seq,
            generation,
            use_llm.then(|| synthesis.llm.model.clone()),
            effective_config_hash,
            budget,
        ));
        if planned.len() >= limit {
            break;
        }
    }
    Ok(planned)
}

type SessionCandidateItemKey = (
    u64,
    u64,
    Vec<(String, u64)>,
    Vec<(JobId, u8, u64)>,
    Vec<(WorkEpisodeId, u64)>,
    Option<u64>,
    Option<u64>,
);

#[derive(Clone, Default)]
pub(crate) struct SessionCandidateCache {
    global_key: Vec<(String, u64)>,
    config: Option<SessionSegmentationConfig>,
    per_session: BTreeMap<String, (SessionCandidateItemKey, Option<SessionUncutBuffer>)>,
}

struct SessionScanCache {
    import_view: SessionImportCurrentView,
    scheduler_view: RuntimeSchedulerView,
    episodes: BTreeMap<WorkEpisodeId, WorkEpisode>,
    bindings: evertrace_store::WorkBindingCurrentView,
    operations: BTreeMap<evertrace_domain::ids::OperationId, evertrace_domain::evidence::Operation>,
    candidate_sessions: Vec<String>,
}

impl SessionScanCache {
    fn from_current(current: &CurrentFacts) -> Result<Self, SessionEpisodeError> {
        let import_view =
            SessionImportCurrentView::from_rows(current.frontier(), current.other_rows())
                .map_err(|_| SessionEpisodeError::Store)?;
        let scheduler_view =
            RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows())
                .map_err(|_| SessionEpisodeError::Store)?;
        let episodes = current_non_superseded_episodes(current)?;
        let bindings = evertrace_store::WorkBindingCurrentView::from_rows(
            current.frontier(),
            current.other_rows(),
        )
        .map_err(|_| SessionEpisodeError::Store)?;
        let operations = if bindings.bindings.is_empty() {
            BTreeMap::new()
        } else {
            current_operations(current)?
        };
        let mut candidate_sessions = Vec::new();
        for session_id in current.distinct_receipt_sessions() {
            if session_import_gate_from_views(&import_view, &scheduler_view, &session_id).rejected {
                continue;
            }
            candidate_sessions.push(session_id);
        }
        Ok(Self {
            import_view,
            scheduler_view,
            episodes,
            bindings,
            operations,
            candidate_sessions,
        })
    }

    fn import_gate(&self, session_id: &str) -> SessionImportGate {
        session_import_gate_from_views(&self.import_view, &self.scheduler_view, session_id)
    }

    fn hwms(
        &self,
        session_id: &str,
        receipt_by_obs: &std::collections::HashMap<
            SourceObservationId,
            &evertrace_store::SessionReceiptSummary,
        >,
    ) -> SessionHwm {
        session_hwms_from_views(
            &self.episodes,
            &self.bindings,
            &self.operations,
            session_id,
            receipt_by_obs,
        )
    }
}

pub(crate) fn session_candidates(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    config: &SessionSegmentationConfig,
) -> Result<Vec<SessionUncutBuffer>, SessionEpisodeError> {
    let mut incremental = SessionCandidateCache::default();
    session_candidates_incremental(current, cas, config, &mut incremental)
}

fn candidate_job_status_tag(state: JobStatus) -> u8 {
    match state {
        JobStatus::Queued => 0,
        JobStatus::Leased => 1,
        JobStatus::Succeeded => 2,
        JobStatus::Failed => 3,
    }
}

pub(crate) fn session_candidates_incremental(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    config: &SessionSegmentationConfig,
    incremental: &mut SessionCandidateCache,
) -> Result<Vec<SessionUncutBuffer>, SessionEpisodeError> {
    let cache = SessionScanCache::from_current(current)?;
    let has_bindings = !cache.bindings.bindings.is_empty();
    let mut global_key = Vec::new();
    let mut import_row_seqs = BTreeMap::<String, u64>::new();
    let mut task_row_seqs = BTreeMap::<String, u64>::new();
    let mut ws_row_seqs = BTreeMap::<String, u64>::new();
    for row in current.other_data_rows() {
        match row.object_kind.as_deref() {
            Some(
                "repository" | "worktree" | "worktree_snapshot" | "work_binding" | "operation"
                | "object_deletion" | "scope_purge",
            ) => global_key.push((row.row_id.clone(), row.source_event_seq)),
            Some("work_episode") if has_bindings => {
                global_key.push((row.row_id.clone(), row.source_event_seq));
            }
            Some("session_import_current") => {
                if let Some(key) = row.row_id.strip_prefix("runtime:session_import:") {
                    import_row_seqs.insert(key.to_owned(), row.source_event_seq);
                }
            }
            Some("task") => {
                if let Some(id) = row.object_id.as_ref() {
                    task_row_seqs.insert(id.clone(), row.source_event_seq);
                }
            }
            Some("workstream") => {
                if let Some(id) = row.object_id.as_ref() {
                    ws_row_seqs.insert(id.clone(), row.source_event_seq);
                }
            }
            _ => {}
        }
    }
    if incremental.global_key != global_key || incremental.config.as_ref() != Some(config) {
        incremental.per_session.clear();
        incremental.global_key = global_key;
        incremental.config = Some(config.clone());
    }

    let mut imports_by_session = BTreeMap::<String, Vec<(String, u64)>>::new();
    for entry in cache.import_view.sessions.values() {
        let source_key = entry.source_key();
        let seq = import_row_seqs.get(&source_key).copied().unwrap_or(0);
        imports_by_session
            .entry(entry.session_id.clone())
            .or_default()
            .push((source_key, seq));
    }
    for entries in imports_by_session.values_mut() {
        entries.sort();
    }

    let mut import_jobs_by_session = BTreeMap::<String, Vec<(JobId, u8, u64)>>::new();
    for job in &cache.scheduler_view.jobs {
        if job.kind == "session_import_v1" {
            let sid = job
                .target_revision
                .strip_prefix("session_import:")
                .unwrap_or(job.target_revision.as_str())
                .to_owned();
            import_jobs_by_session.entry(sid).or_default().push((
                job.job_id,
                candidate_job_status_tag(job.state),
                job.target_watermark,
            ));
        }
    }
    for jobs in import_jobs_by_session.values_mut() {
        jobs.sort();
    }

    let mut episodes_by_session = BTreeMap::<String, Vec<(WorkEpisodeId, u64)>>::new();
    for episode in cache.episodes.values() {
        for sid in &episode.session_ids {
            episodes_by_session
                .entry(sid.clone())
                .or_default()
                .push((episode.episode_id, episode.revision_generation));
        }
    }
    for eps in episodes_by_session.values_mut() {
        eps.sort();
    }

    let receipts_version = current.source_receipts_version();
    let surfaces_version = current.evidence_surfaces_version();
    let active_sessions: BTreeSet<&str> = cache
        .candidate_sessions
        .iter()
        .map(String::as_str)
        .collect();
    incremental
        .per_session
        .retain(|sid, _| active_sessions.contains(sid.as_str()));

    let mut out = Vec::new();
    for session_id in &cache.candidate_sessions {
        let task_seq = deterministic_session_task_id(session_id)
            .ok()
            .and_then(|id| task_row_seqs.get(&id.to_string()).copied());
        let ws_seq = deterministic_session_workstream_id(session_id)
            .ok()
            .and_then(|id| ws_row_seqs.get(&id.to_string()).copied());
        let item_key: SessionCandidateItemKey = (
            receipts_version,
            surfaces_version,
            imports_by_session.remove(session_id).unwrap_or_default(),
            import_jobs_by_session
                .remove(session_id)
                .unwrap_or_default(),
            episodes_by_session.remove(session_id).unwrap_or_default(),
            task_seq,
            ws_seq,
        );
        if let Some((cached_key, cached_buf)) = incremental.per_session.get(session_id)
            && cached_key == &item_key
        {
            if let Some(buffer) = cached_buf {
                out.push(buffer.clone());
            }
            continue;
        }
        let session_receipts = current.source_receipts_for_session_segmentation(session_id);
        let derived = if session_receipts.is_empty() {
            None
        } else {
            derive_session_buffer_with_cache(
                current,
                cas,
                session_id,
                &session_receipts,
                &cache,
                config,
            )?
        };
        if let Some(buffer) = &derived {
            out.push(buffer.clone());
        }
        incremental
            .per_session
            .insert(session_id.clone(), (item_key, derived));
    }
    Ok(out)
}

pub(crate) fn derive_session_buffer(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    session_id: &str,
    config: &SessionSegmentationConfig,
) -> Result<Option<SessionUncutBuffer>, SessionEpisodeError> {
    if session_id.trim().is_empty() {
        return Ok(None);
    }
    let import_state = session_import_gate(current, session_id)?;
    if import_state.rejected {
        return Ok(None);
    }
    let session_receipts = current.source_receipts_for_session_segmentation(session_id);
    if session_receipts.is_empty() {
        return Ok(None);
    }
    let receipt_by_obs = session_receipts
        .iter()
        .map(|receipt| (receipt.source_observation_id, receipt))
        .collect::<std::collections::HashMap<_, _>>();
    let (hwm_by_source, committed_obs) = session_hwms(current, session_id, &receipt_by_obs)?;
    build_session_buffer(
        current,
        cas,
        session_id,
        &session_receipts,
        import_state.imported_and_idle,
        &hwm_by_source,
        &committed_obs,
        config,
    )
}

fn derive_session_buffer_with_cache(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    session_id: &str,
    session_receipts: &[evertrace_store::SessionReceiptSummary],
    cache: &SessionScanCache,
    config: &SessionSegmentationConfig,
) -> Result<Option<SessionUncutBuffer>, SessionEpisodeError> {
    if session_id.trim().is_empty() || session_receipts.is_empty() {
        return Ok(None);
    }
    let import_state = cache.import_gate(session_id);
    if import_state.rejected {
        return Ok(None);
    }
    let receipt_by_obs = session_receipts
        .iter()
        .map(|receipt| (receipt.source_observation_id, receipt))
        .collect::<std::collections::HashMap<_, _>>();
    let (hwm_by_source, committed_obs) = cache.hwms(session_id, &receipt_by_obs);
    build_session_buffer(
        current,
        cas,
        session_id,
        session_receipts,
        import_state.imported_and_idle,
        &hwm_by_source,
        &committed_obs,
        config,
    )
}

pub(crate) struct SourceOrderKey<'a> {
    pub(crate) source_instance_id: &'a SourceInstanceId,
    pub(crate) source_revision: &'a SourceRevision,
    pub(crate) source_sequence: u64,
    pub(crate) event_time_us: i64,
    pub(crate) journal_seq: u64,
    pub(crate) obs_id: SourceObservationId,
}

/// Orders observations chronologically across distinct rollout sources while strictly
/// preserving each source's internal `source_sequence` order via a total-order key.
pub(crate) fn sort_source_chronological<T>(
    items: &mut Vec<T>,
    key_fn: impl Fn(&T) -> SourceOrderKey<'_>,
) {
    if items.len() <= 1 {
        return;
    }
    let mut by_source: BTreeMap<(SourceInstanceId, SourceRevision), Vec<usize>> = BTreeMap::new();
    for (idx, item) in items.iter().enumerate() {
        let key = key_fn(item);
        by_source
            .entry((key.source_instance_id.clone(), key.source_revision.clone()))
            .or_default()
            .push(idx);
    }
    let mut sort_keys = vec![None; items.len()];
    for (stream_id, mut indices) in by_source {
        indices.sort_by(|&a, &b| {
            let ka = key_fn(&items[a]);
            let kb = key_fn(&items[b]);
            ka.source_sequence
                .cmp(&kb.source_sequence)
                .then_with(|| ka.journal_seq.cmp(&kb.journal_seq))
                .then_with(|| ka.obs_id.cmp(&kb.obs_id))
        });
        let stream_min_time = indices
            .iter()
            .map(|&idx| key_fn(&items[idx]).event_time_us)
            .min()
            .unwrap_or(0);
        let stream_min_journal = indices
            .iter()
            .map(|&idx| key_fn(&items[idx]).journal_seq)
            .min()
            .unwrap_or(0);
        let mut running_time = i64::MIN;
        for idx in indices {
            let key = key_fn(&items[idx]);
            running_time = running_time.max(key.event_time_us);
            sort_keys[idx] = Some((
                running_time,
                stream_min_time,
                stream_min_journal,
                stream_id.0.clone(),
                stream_id.1.clone(),
                key.source_sequence,
                key.journal_seq,
                key.obs_id,
            ));
        }
    }
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by(|&a, &b| sort_keys[a].cmp(&sort_keys[b]));
    let mut slots: Vec<Option<T>> = items.drain(..).map(Some).collect();
    for idx in order {
        if let Some(item) = slots[idx].take() {
            items.push(item);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_session_buffer(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    session_id: &str,
    session_receipts: &[evertrace_store::SessionReceiptSummary],
    imported_and_idle: bool,
    hwm_by_source: &BTreeMap<(SourceInstanceId, SourceRevision), u64>,
    committed_obs: &BTreeSet<SourceObservationId>,
    config: &SessionSegmentationConfig,
) -> Result<Option<SessionUncutBuffer>, SessionEpisodeError> {
    build_session_buffer_bounded(
        current,
        cas,
        session_id,
        session_receipts,
        imported_and_idle,
        hwm_by_source,
        committed_obs,
        config,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_session_buffer_exact(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    session_id: &str,
    session_receipts: &[evertrace_store::SessionReceiptSummary],
    imported_and_idle: bool,
    hwm_by_source: &BTreeMap<(SourceInstanceId, SourceRevision), u64>,
    committed_obs: &BTreeSet<SourceObservationId>,
    config: &SessionSegmentationConfig,
) -> Result<Option<SessionUncutBuffer>, SessionEpisodeError> {
    let mut is_final = imported_and_idle;
    let mut candidate_receipts = Vec::new();
    for receipt in session_receipts {
        if receipt.has_final_marker {
            is_final = true;
        }
        if receipt.has_unsupported_classification
            || matches!(
                receipt.observation_role,
                ObservationRole::StateProbe | ObservationRole::Lifecycle
            )
            || committed_obs.contains(&receipt.source_observation_id)
            || hwm_by_source
                .get(&(
                    (*receipt.source_instance_id).clone(),
                    (*receipt.source_revision).clone(),
                ))
                .is_some_and(|&hwm| receipt.source_sequence <= hwm)
        {
            continue;
        }
        candidate_receipts.push(receipt);
    }
    if candidate_receipts.is_empty() {
        return Ok(None);
    }

    let suppressed = suppressed_observation_ids(current, &candidate_receipts)?;
    let needed_ids = candidate_receipts
        .iter()
        .filter(|r| {
            !suppressed.contains(&r.source_observation_id)
                && r.repository_instance_id.is_some()
                && r.worktree_instance_id.is_some()
        })
        .map(|r| r.source_receipt_id)
        .collect::<Vec<_>>();
    let full_receipts = current
        .source_receipts_by_ids(&needed_ids)
        .map_err(|_| SessionEpisodeError::Store)?;
    let mut items = Vec::new();
    let mut repository_id = None;
    let mut worktree_ids = BTreeSet::new();
    let mut latest_recorded_at_us = 0_i64;

    for receipt in candidate_receipts {
        if suppressed.contains(&receipt.source_observation_id) {
            continue;
        }
        let (Some(repo_id), Some(wt_id)) =
            (receipt.repository_instance_id, receipt.worktree_instance_id)
        else {
            continue;
        };
        if let Some(existing_repo) = repository_id {
            if existing_repo != repo_id {
                return Ok(None);
            }
        } else {
            repository_id = Some(repo_id);
        }

        let Some(full_receipt) = full_receipts.get(&receipt.source_receipt_id) else {
            continue;
        };
        let Some(kind) = classify_receipt_item(current, cas, full_receipt) else {
            continue;
        };
        worktree_ids.insert(wt_id);
        latest_recorded_at_us = latest_recorded_at_us.max(receipt.recorded_at_us);
        items.push(SessionBufferItem {
            obs_id: receipt.source_observation_id,
            source_instance_id: (*receipt.source_instance_id).clone(),
            source_revision: (*receipt.source_revision).clone(),
            source_sequence: receipt.source_sequence,
            journal_seq: receipt.seq,
            event_time_us: receipt.event_time_us,
            recorded_at_us: receipt.recorded_at_us,
            repository_id: repo_id,
            worktree_id: wt_id,
            kind,
            is_other_role: receipt.observation_role == ObservationRole::Other,
        });
    }

    let Some(repository_id) = repository_id else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    if load_compatible_containers(current, session_id, repository_id)?.is_none() {
        return Ok(None);
    }

    sort_source_chronological(&mut items, |item| SourceOrderKey {
        source_instance_id: &item.source_instance_id,
        source_revision: &item.source_revision,
        source_sequence: item.source_sequence,
        event_time_us: item.event_time_us,
        journal_seq: item.journal_seq,
        obs_id: item.obs_id,
    });

    let all_messages = collect_boundary_messages(&items);
    if all_messages.is_empty() && !is_final {
        return Ok(None);
    }

    let total_uncut_messages = all_messages.len();
    let max_messages = usize::from(config.max_buffer_messages);
    let mut kept_messages = 0_usize;
    let mut approx_json_bytes = 0_usize;
    for (_, msg) in all_messages.iter().take(max_messages) {
        let entry_bytes = msg.text.len().saturating_add(96);
        if kept_messages > 0
            && approx_json_bytes.saturating_add(entry_bytes) > BOUNDARY_WINDOW_MAX_JSON_BYTES
        {
            break;
        }
        approx_json_bytes = approx_json_bytes.saturating_add(entry_bytes);
        kept_messages += 1;
    }
    let window_truncated_by_cap = kept_messages < total_uncut_messages;
    let item_limit = if window_truncated_by_cap {
        all_messages[kept_messages].0
    } else {
        items.len()
    };
    items.truncate(item_limit);

    let mut boundary_messages = Vec::with_capacity(kept_messages);
    let mut message_positions = Vec::with_capacity(kept_messages);
    for (idx, (pos, msg)) in all_messages.into_iter().take(kept_messages).enumerate() {
        message_positions.push(pos);
        boundary_messages.push(BoundaryMessageInput {
            idx: idx as u32,
            role: msg.role,
            timestamp: crate::provider::format_prompt_timestamp(msg.timestamp_us),
            text: msg.text,
        });
    }
    let worktree_id = items
        .last()
        .map(|item| item.worktree_id)
        .ok_or(SessionEpisodeError::InvalidInput)?;
    let max_source_sequence = items
        .iter()
        .map(|item| item.source_sequence)
        .max()
        .unwrap_or(0);
    let worktree_ids = worktree_ids.into_iter().collect();

    Ok(Some(SessionUncutBuffer {
        session_id: session_id.to_owned(),
        repository_id,
        worktree_id,
        worktree_ids,
        items,
        boundary_messages,
        message_positions,
        total_uncut_messages,
        window_truncated_by_cap,
        is_final,
        latest_recorded_at_us,
        max_source_sequence,
    }))
}

#[allow(clippy::too_many_arguments)]
fn build_session_buffer_bounded(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    session_id: &str,
    session_receipts: &[evertrace_store::SessionReceiptSummary],
    imported_and_idle: bool,
    hwm_by_source: &BTreeMap<(SourceInstanceId, SourceRevision), u64>,
    committed_obs: &BTreeSet<SourceObservationId>,
    config: &SessionSegmentationConfig,
) -> Result<Option<SessionUncutBuffer>, SessionEpisodeError> {
    let mut is_final = imported_and_idle;
    let mut eligible = Vec::new();
    let mut distinct_repos = BTreeSet::new();
    let mut first_stream: Option<(&SourceInstanceId, &SourceRevision)> = None;
    let mut multi_stream = false;
    for receipt in session_receipts {
        if receipt.has_final_marker {
            is_final = true;
        }
        if receipt.has_unsupported_classification
            || matches!(
                receipt.observation_role,
                ObservationRole::StateProbe | ObservationRole::Lifecycle
            )
            || committed_obs.contains(&receipt.source_observation_id)
            || hwm_by_source
                .get(&(
                    (*receipt.source_instance_id).clone(),
                    (*receipt.source_revision).clone(),
                ))
                .is_some_and(|&hwm| receipt.source_sequence <= hwm)
        {
            continue;
        }
        if let (Some(repo_id), Some(_)) =
            (receipt.repository_instance_id, receipt.worktree_instance_id)
        {
            distinct_repos.insert(repo_id);
            let stream = (
                receipt.source_instance_id.as_ref(),
                receipt.source_revision.as_ref(),
            );
            match first_stream {
                Some(first) if first != stream => multi_stream = true,
                None => first_stream = Some(stream),
                _ => {}
            }
            eligible.push(receipt);
        }
    }
    if eligible.is_empty() || distinct_repos.is_empty() {
        return Ok(None);
    }
    if distinct_repos.len() > 1 || multi_stream {
        return build_session_buffer_exact(
            current,
            cas,
            session_id,
            session_receipts,
            imported_and_idle,
            hwm_by_source,
            committed_obs,
            config,
        );
    }
    let repository_id = *distinct_repos.iter().next().unwrap();
    if load_compatible_containers(current, session_id, repository_id)?.is_none() {
        return Ok(None);
    }

    eligible.sort_by(|ra, rb| {
        ra.source_sequence
            .cmp(&rb.source_sequence)
            .then_with(|| ra.seq.cmp(&rb.seq))
            .then_with(|| ra.source_observation_id.cmp(&rb.source_observation_id))
    });

    let max_messages = usize::from(config.max_buffer_messages);
    let stop_after_messages = max_messages.max(usize::from(config.batch_messages));
    let mut items = Vec::new();
    let mut boundary_messages = Vec::new();
    let mut message_positions = Vec::new();
    let mut worktree_ids = BTreeSet::new();
    let mut latest_recorded_at_us = 0_i64;
    let mut kept_messages = 0_usize;
    let mut total_uncut_messages = 0_usize;
    let mut approx_json_bytes = 0_usize;
    let mut window_full = false;
    let mut window_truncated_by_cap = false;
    let mut last_msg: Option<(&'static str, String, bool)> = None;

    'chunks: for (chunk_idx, chunk) in eligible.chunks(ADMISSION_CHUNK_SIZE).enumerate() {
        let suppressed = suppressed_observation_ids(current, chunk)?;
        let chunk_ids = chunk
            .iter()
            .filter(|r| {
                !suppressed.contains(&r.source_observation_id) && r.worktree_instance_id.is_some()
            })
            .map(|r| r.source_receipt_id)
            .collect::<Vec<_>>();
        let chunk_full = current
            .source_receipts_by_ids(&chunk_ids)
            .map_err(|_| SessionEpisodeError::Store)?;
        for (item_idx, &receipt) in chunk.iter().enumerate() {
            if suppressed.contains(&receipt.source_observation_id) {
                continue;
            }
            let Some(wt_id) = receipt.worktree_instance_id else {
                continue;
            };
            let Some(full_receipt) = chunk_full.get(&receipt.source_receipt_id) else {
                continue;
            };
            let Some(kind) = classify_receipt_item(current, cas, full_receipt) else {
                continue;
            };
            latest_recorded_at_us = latest_recorded_at_us.max(receipt.recorded_at_us);
            let is_other_role = receipt.observation_role == ObservationRole::Other;
            if let SessionBufferItemKind::Message { role, text } = &kind {
                let is_dup = last_msg
                    .as_ref()
                    .is_some_and(|(pr, pt, po)| *pr == *role && pt == text && *po != is_other_role);
                if !is_dup {
                    last_msg = Some((*role, text.clone(), is_other_role));
                    total_uncut_messages += 1;
                    if !window_full {
                        let entry_bytes = text.len().saturating_add(96);
                        if kept_messages < max_messages
                            && (kept_messages == 0
                                || approx_json_bytes.saturating_add(entry_bytes)
                                    <= BOUNDARY_WINDOW_MAX_JSON_BYTES)
                        {
                            message_positions.push(items.len());
                            boundary_messages.push(BoundaryMessageInput {
                                idx: kept_messages as u32,
                                role,
                                timestamp: crate::provider::format_prompt_timestamp(
                                    receipt.event_time_us.max(receipt.recorded_at_us),
                                ),
                                text: text.clone(),
                            });
                            approx_json_bytes = approx_json_bytes.saturating_add(entry_bytes);
                            kept_messages += 1;
                        } else {
                            window_full = true;
                            window_truncated_by_cap = true;
                        }
                    }
                }
            }
            if !window_full {
                worktree_ids.insert(wt_id);
                items.push(SessionBufferItem {
                    obs_id: receipt.source_observation_id,
                    source_instance_id: (*receipt.source_instance_id).clone(),
                    source_revision: (*receipt.source_revision).clone(),
                    source_sequence: receipt.source_sequence,
                    journal_seq: receipt.seq,
                    event_time_us: receipt.event_time_us,
                    recorded_at_us: receipt.recorded_at_us,
                    repository_id,
                    worktree_id: wt_id,
                    kind,
                    is_other_role,
                });
            } else {
                worktree_ids.insert(wt_id);
            }
            if window_full && total_uncut_messages >= stop_after_messages {
                let rest_in_chunk = &chunk[item_idx + 1..];
                let rest_chunks = eligible
                    .get((chunk_idx + 1) * ADMISSION_CHUNK_SIZE..)
                    .unwrap_or(&[]);
                let mut newer_tail = rest_in_chunk
                    .iter()
                    .chain(rest_chunks.iter())
                    .copied()
                    .filter(|r| r.recorded_at_us > latest_recorded_at_us)
                    .collect::<Vec<_>>();
                let mut unseen_wt_tail = rest_in_chunk
                    .iter()
                    .chain(rest_chunks.iter())
                    .copied()
                    .filter(|r| {
                        r.worktree_instance_id
                            .is_some_and(|wt| !worktree_ids.contains(&wt))
                    })
                    .collect::<Vec<_>>();
                if !newer_tail.is_empty() || !unseen_wt_tail.is_empty() {
                    let mut check_batch =
                        Vec::with_capacity(newer_tail.len().saturating_add(unseen_wt_tail.len()));
                    check_batch.extend_from_slice(&newer_tail);
                    check_batch.extend_from_slice(&unseen_wt_tail);
                    let tail_suppressed = suppressed_observation_ids(current, &check_batch)?;
                    newer_tail.sort_by(|a, b| b.recorded_at_us.cmp(&a.recorded_at_us));
                    for tail_receipt in newer_tail {
                        if tail_receipt.recorded_at_us <= latest_recorded_at_us {
                            break;
                        }
                        if tail_suppressed.contains(&tail_receipt.source_observation_id) {
                            continue;
                        }
                        if let Some((full_tail, _)) =
                            current.source_receipt(tail_receipt.source_receipt_id)
                            && classify_receipt_item(current, cas, &full_tail).is_some()
                        {
                            latest_recorded_at_us = tail_receipt.recorded_at_us;
                            break;
                        }
                    }
                    for tail_receipt in unseen_wt_tail.drain(..) {
                        let Some(wt) = tail_receipt.worktree_instance_id else {
                            continue;
                        };
                        if worktree_ids.contains(&wt)
                            || tail_suppressed.contains(&tail_receipt.source_observation_id)
                        {
                            continue;
                        }
                        if let Some((full_tail, _)) =
                            current.source_receipt(tail_receipt.source_receipt_id)
                            && classify_receipt_item(current, cas, &full_tail).is_some()
                        {
                            worktree_ids.insert(wt);
                        }
                    }
                }
                break 'chunks;
            }
        }
    }

    if items.is_empty() || (boundary_messages.is_empty() && !is_final) {
        return Ok(None);
    }
    let worktree_id = items
        .last()
        .map(|item| item.worktree_id)
        .ok_or(SessionEpisodeError::InvalidInput)?;
    let max_source_sequence = items
        .iter()
        .map(|item| item.source_sequence)
        .max()
        .unwrap_or(0);
    let worktree_ids = worktree_ids.into_iter().collect();

    Ok(Some(SessionUncutBuffer {
        session_id: session_id.to_owned(),
        repository_id,
        worktree_id,
        worktree_ids,
        items,
        boundary_messages,
        message_positions,
        total_uncut_messages,
        window_truncated_by_cap,
        is_final,
        latest_recorded_at_us,
        max_source_sequence,
    }))
}

pub(crate) fn session_trigger_kind(
    buffer: &SessionUncutBuffer,
    config: &SessionSegmentationConfig,
    now_us: i64,
) -> Option<SessionTriggerKind> {
    if buffer.items.is_empty() {
        return None;
    }
    if buffer.is_final {
        return Some(SessionTriggerKind::FinalFlush);
    }
    if buffer.boundary_messages.is_empty() {
        return None;
    }
    if buffer.total_uncut_messages >= usize::from(config.batch_messages) {
        return Some(SessionTriggerKind::BatchThreshold);
    }
    if quiet_remaining_us(buffer, config, now_us).is_some_and(|remaining| remaining <= 0) {
        return Some(SessionTriggerKind::QuietWindow);
    }
    None
}

fn quiet_remaining_us(
    buffer: &SessionUncutBuffer,
    config: &SessionSegmentationConfig,
    now_us: i64,
) -> Option<i64> {
    if buffer.boundary_messages.is_empty() || buffer.is_final {
        return None;
    }
    let quiet_us = i64::try_from(config.quiet_window.seconds())
        .ok()
        .and_then(|secs| secs.checked_mul(1_000_000))
        .unwrap_or(i64::MAX);
    let due_us = buffer.latest_recorded_at_us.saturating_add(quiet_us);
    Some(due_us.saturating_sub(now_us))
}

#[cfg(test)]
pub(crate) fn session_quiet_delay(
    buffer: &SessionUncutBuffer,
    config: &SessionSegmentationConfig,
    now_us: i64,
) -> Option<Duration> {
    if buffer.total_uncut_messages >= usize::from(config.batch_messages) {
        return None;
    }
    quiet_remaining_us(buffer, config, now_us)
        .filter(|&remaining_us| remaining_us > 0)
        .map(|remaining_us| Duration::from_micros(remaining_us as u64))
}

pub(crate) async fn session_slice_allowed(
    writer: &WriterHandle,
    report: Option<&CodexCapabilities>,
    current: &CurrentFacts,
    repository_id: RepositoryId,
    obs_ids: &[SourceObservationId],
    config_hash: [u8; 32],
) -> Result<bool, SessionEpisodeError> {
    if obs_ids.is_empty() {
        return Ok(false);
    }
    let blocked_repos = crate::repository::blocked_repositories(
        writer,
        BTreeSet::from([repository_id]),
        report,
        config_hash,
    )
    .await
    .map_err(|_| SessionEpisodeError::Store)?;
    if !blocked_repos.is_empty() {
        return Ok(false);
    }
    let mut refs = obs_ids.iter().map(ToString::to_string).collect::<Vec<_>>();
    refs.sort();
    refs.dedup();
    for chunk in refs.chunks(ADMISSION_CHUNK_SIZE) {
        let suppression =
            ObjectDeletionCandidateAdmissionView::for_source_refs_current(current, chunk)
                .map_err(|_| SessionEpisodeError::Store)?;
        if suppression
            .source_refs_suppressed(chunk)
            .map_err(|_| SessionEpisodeError::Store)?
        {
            return Ok(false);
        }
        let blocked_obs = crate::session_import::blocked_source_observations(
            writer,
            report,
            current,
            chunk,
            config_hash,
        )
        .await
        .map_err(|_| SessionEpisodeError::Store)?;
        if !blocked_obs.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn boundary_input_for_buffer(buffer: &SessionUncutBuffer) -> SessionBoundaryInput {
    SessionBoundaryInput {
        session_id: buffer.session_id.clone(),
        is_final: buffer.is_final && !buffer.window_truncated_by_cap,
        messages: buffer.boundary_messages.clone(),
    }
}

fn fallback_cut_decision(buffer: &SessionUncutBuffer, end_msg_idx: u32) -> SessionBoundaryDecision {
    let goal = buffer
        .boundary_messages
        .first()
        .map(|msg| bounded_protected_text_with_limit(&msg.text, 160).0)
        .filter(|text| !text.trim().is_empty())
        .unwrap_or_else(|| "Session work segment".to_owned());
    SessionBoundaryDecision {
        segments: vec![SessionBoundarySegment {
            end_msg_idx,
            phase_kind: PhaseKind::Unknown,
            phase_label: "session-segment".to_owned(),
            local_goal: goal,
        }],
        tail_start_msg_idx: end_msg_idx,
    }
}

pub(crate) fn ensure_capped_progress(
    buffer: &SessionUncutBuffer,
    decision: SessionBoundaryDecision,
    config: &SessionSegmentationConfig,
) -> SessionBoundaryDecision {
    let at_cap = buffer.window_truncated_by_cap
        || buffer.total_uncut_messages >= usize::from(config.max_buffer_messages);
    if !decision.segments.is_empty() || !at_cap || buffer.boundary_messages.is_empty() {
        return decision;
    }
    if let Some(last_user_idx) = buffer
        .boundary_messages
        .iter()
        .rposition(|msg| msg.role == "user")
        && last_user_idx > 0
        && let Ok(cut_idx) = u32::try_from(last_user_idx)
    {
        return fallback_cut_decision(buffer, cut_idx);
    }
    deterministic_boundary_decision(buffer, config)
}

pub(crate) fn deterministic_boundary_decision(
    buffer: &SessionUncutBuffer,
    config: &SessionSegmentationConfig,
) -> SessionBoundaryDecision {
    let msg_count = buffer.boundary_messages.len() as u32;
    if msg_count > 0
        && (buffer.is_final
            || buffer.window_truncated_by_cap
            || buffer.total_uncut_messages >= usize::from(config.max_buffer_messages))
    {
        return fallback_cut_decision(buffer, msg_count);
    }
    SessionBoundaryDecision {
        segments: Vec::new(),
        tail_start_msg_idx: 0,
    }
}

fn split_observation_chunks(items: &[SessionBufferItem], cap: usize) -> Vec<&[SessionBufferItem]> {
    if items.len() <= cap {
        return vec![items];
    }
    let min_split = (cap * 3) / 4;
    let mut out = Vec::new();
    let mut start = 0_usize;
    while start < items.len() {
        let remaining = items.len() - start;
        if remaining <= cap {
            out.push(&items[start..]);
            break;
        }
        let end_max = start + cap;
        let search_lo = start + min_split;
        let cut = (search_lo..end_max)
            .rev()
            .find(|&idx| {
                matches!(
                    items[idx].kind,
                    SessionBufferItemKind::Message { role: "user", .. }
                )
            })
            .unwrap_or(end_max);
        out.push(&items[start..cut]);
        start = cut;
    }
    out
}

fn chunk_items_into_slices(
    items: &[SessionBufferItem],
    fallback_worktree: WorktreeId,
    phase_kind: PhaseKind,
    phase_label: &str,
    local_goal: &str,
) -> Result<Vec<CutEpisodeSlice>, SessionEpisodeError> {
    let mut slices = Vec::new();
    for chunk in split_observation_chunks(items, MAX_EPISODE_OBSERVATIONS) {
        let mut refs = chunk.iter().map(|item| item.obs_id).collect::<Vec<_>>();
        refs.sort();
        refs.dedup();
        let source_watermark = chunk
            .iter()
            .map(|item| item.journal_seq)
            .max()
            .filter(|&seq| seq > 0)
            .ok_or(SessionEpisodeError::InvalidInput)?;
        let worktree_id = chunk
            .last()
            .map(|item| item.worktree_id)
            .unwrap_or(fallback_worktree);
        slices.push(CutEpisodeSlice {
            phase_kind,
            phase_label: phase_label.to_owned(),
            local_goal: local_goal.to_owned(),
            source_observation_refs: refs,
            source_watermark,
            worktree_id,
        });
    }
    Ok(slices)
}

pub(crate) fn apply_cuts(
    buffer: &SessionUncutBuffer,
    decision: &SessionBoundaryDecision,
) -> Result<Vec<CutEpisodeSlice>, SessionEpisodeError> {
    if buffer.boundary_messages.is_empty() {
        if !buffer.is_final || buffer.items.is_empty() || !decision.segments.is_empty() {
            return Err(SessionEpisodeError::InvalidInput);
        }
        return chunk_items_into_slices(
            &buffer.items,
            buffer.worktree_id,
            PhaseKind::Unknown,
            "session-tool-remainder",
            "Session tool outputs before close",
        );
    }
    let msg_count = u32::try_from(buffer.boundary_messages.len())
        .map_err(|_| SessionEpisodeError::InvalidInput)?;
    let effective_final = buffer.is_final && !buffer.window_truncated_by_cap;
    decision
        .validate(msg_count, effective_final)
        .map_err(|_| SessionEpisodeError::InvalidInput)?;
    if decision.segments.is_empty() {
        return Ok(Vec::new());
    }

    let mut slices = Vec::new();
    let mut start_pos = 0_usize;
    for segment in &decision.segments {
        let end_msg_idx = segment.end_msg_idx as usize;
        let end_pos = if end_msg_idx < buffer.message_positions.len() {
            buffer.message_positions[end_msg_idx]
        } else {
            buffer.items.len()
        };
        if end_pos <= start_pos || end_pos > buffer.items.len() {
            return Err(SessionEpisodeError::InvalidInput);
        }
        let phase_label = bounded_protected_text_with_limit(&segment.phase_label, 256).0;
        let local_goal = bounded_protected_text_with_limit(&segment.local_goal, 512).0;
        if phase_label.trim().is_empty() || local_goal.trim().is_empty() {
            return Err(SessionEpisodeError::InvalidInput);
        }
        slices.extend(chunk_items_into_slices(
            &buffer.items[start_pos..end_pos],
            buffer.worktree_id,
            segment.phase_kind,
            &phase_label,
            &local_goal,
        )?);
        start_pos = end_pos;
    }
    Ok(slices)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_session_episodes_command(
    current: &CurrentFacts,
    buffer: &SessionUncutBuffer,
    slices: &[CutEpisodeSlice],
    occurred_at_us: i64,
    effective_config_hash: [u8; 32],
    algorithm_revision: &str,
) -> Result<(JournalCommand, Vec<WorkEpisode>), SessionEpisodeError> {
    let (events, episodes) = build_session_episodes_events(
        current,
        buffer,
        slices,
        occurred_at_us,
        effective_config_hash,
        algorithm_revision,
    )?;
    let command = JournalCommand::new(CommandId::new_v7(), events)
        .map_err(|_| SessionEpisodeError::InvalidInput)?;
    Ok((command, episodes))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_session_episodes_events(
    current: &CurrentFacts,
    buffer: &SessionUncutBuffer,
    slices: &[CutEpisodeSlice],
    occurred_at_us: i64,
    effective_config_hash: [u8; 32],
    algorithm_revision: &str,
) -> Result<(Vec<JournalEventDraft>, Vec<WorkEpisode>), SessionEpisodeError> {
    if slices.is_empty() || occurred_at_us < 0 {
        return Err(SessionEpisodeError::InvalidInput);
    }
    let Some((task_id, workstream_id, existing_task, existing_workstream)) =
        load_compatible_containers(current, &buffer.session_id, buffer.repository_id)?
    else {
        return Err(SessionEpisodeError::InvalidInput);
    };

    let min_watermark = slices
        .iter()
        .map(|slice| slice.source_watermark)
        .min()
        .filter(|&seq| seq > 0)
        .ok_or(SessionEpisodeError::InvalidInput)?;
    let max_watermark = slices
        .iter()
        .map(|slice| slice.source_watermark)
        .max()
        .filter(|&seq| seq > 0)
        .ok_or(SessionEpisodeError::InvalidInput)?;
    let mut payloads = Vec::new();
    let first_goal = slices[0].local_goal.clone();

    if let Some(existing) = &existing_task {
        let mut updated = existing.clone();
        let mut changed = false;
        if let Some(membership) = updated
            .scope_memberships
            .iter_mut()
            .find(|m| m.repository_instance_id == Some(buffer.repository_id))
        {
            for wt in &buffer.worktree_ids {
                if !membership.worktree_instance_ids.contains(wt) {
                    membership.worktree_instance_ids.push(*wt);
                    changed = true;
                }
            }
            if changed {
                membership.worktree_instance_ids.sort();
            }
        }
        if changed {
            updated.revision_id = RevisionId::new_v7();
            updated.predecessor_revision_id = Some(existing.revision_id);
            updated.source_watermark = existing.source_watermark.max(max_watermark) + 1;
            updated
                .validate()
                .map_err(|_| SessionEpisodeError::InvalidInput)?;
            payloads.push(JournalPayload::TaskRecorded(Box::new(updated)));
        }
    } else {
        let root_ref = slices[0]
            .source_observation_refs
            .first()
            .ok_or(SessionEpisodeError::InvalidInput)?
            .to_string();
        let task = Task {
            task_id,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            request_root_refs: vec![root_ref],
            canonical_goal: first_goal.clone(),
            scope_memberships: vec![TaskScopeMembership {
                repository_instance_id: Some(buffer.repository_id),
                worktree_instance_ids: buffer.worktree_ids.clone(),
            }],
            identity_confidence: TaskIdentityConfidence::Provisional,
            lifecycle: TaskLifecycle::Active,
            continuation_of_task_id: None,
            split_from_task_id: None,
            split_into_task_ids: Vec::new(),
            merged_from_task_ids: Vec::new(),
            merged_into_task_id: None,
            created_at_us: occurred_at_us,
            closed_at_us: None,
            source_watermark: min_watermark,
        };
        task.validate()
            .map_err(|_| SessionEpisodeError::InvalidInput)?;
        payloads.push(JournalPayload::TaskRecorded(Box::new(task)));
    }

    if let Some(existing) = &existing_workstream {
        let mut updated = existing.clone();
        let mut changed = false;
        for wt in &buffer.worktree_ids {
            if !updated.worktree_instance_ids.contains(wt) {
                updated.worktree_instance_ids.push(*wt);
                changed = true;
            }
        }
        if changed {
            updated.worktree_instance_ids.sort();
            updated.active_worktree_instance_id = Some(buffer.worktree_id);
            updated.revision_id = RevisionId::new_v7();
            updated.predecessor_revision_id = Some(existing.revision_id);
            updated.source_watermark = existing.source_watermark.max(max_watermark) + 1;
            updated
                .validate()
                .map_err(|_| SessionEpisodeError::InvalidInput)?;
            payloads.push(JournalPayload::WorkstreamRecorded(Box::new(updated)));
        }
    } else {
        let workstream = Workstream {
            workstream_id,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            task_id,
            repository_instance_id: Some(buffer.repository_id),
            worktree_instance_ids: buffer.worktree_ids.clone(),
            active_worktree_instance_id: Some(buffer.worktree_id),
            worktree_lineage_refs: Vec::new(),
            parent_workstream_id: None,
            dependency_workstream_ids: Vec::new(),
            status: WorkstreamStatus::Active,
            root_goal: first_goal.clone(),
            workstream_goal: first_goal,
            target_family: "session_work".to_owned(),
            hypothesis_or_failure_family: "session_execution".to_owned(),
            acceptance_boundary: "Bounded session workstream".to_owned(),
            phase_contract: PhaseContract {
                local_goal: slices[0].local_goal.clone(),
                phase_kind: slices[0].phase_kind,
                phase_label: slices[0].phase_label.clone(),
                primary_targets: Vec::new(),
                entry_conditions: Vec::new(),
                acceptance_boundary: "Session segment boundary".to_owned(),
                expected_state_transition: "Segment closed for semantic digest".to_owned(),
            },
            active_episode_id: None,
            execution_lane_ids: Vec::new(),
            source_watermark: min_watermark,
        };
        workstream
            .validate()
            .map_err(|_| SessionEpisodeError::InvalidInput)?;
        payloads.push(JournalPayload::WorkstreamRecorded(Box::new(workstream)));
    }

    let mut episodes = Vec::with_capacity(slices.len());
    for slice in slices {
        let first_obs = *slice
            .source_observation_refs
            .first()
            .ok_or(SessionEpisodeError::InvalidInput)?;
        let last_obs = *slice
            .source_observation_refs
            .last()
            .ok_or(SessionEpisodeError::InvalidInput)?;
        let episode = WorkEpisode {
            episode_id: deterministic_session_episode_id(&buffer.session_id, first_obs, last_obs)?,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            revision_generation: 1,
            task_id,
            workstream_id,
            repository_instance_id: Some(buffer.repository_id),
            worktree_instance_id: Some(slice.worktree_id),
            phase_contract: PhaseContract {
                local_goal: slice.local_goal.clone(),
                phase_kind: slice.phase_kind,
                phase_label: slice.phase_label.clone(),
                primary_targets: Vec::new(),
                entry_conditions: Vec::new(),
                acceptance_boundary: "Session segment boundary".to_owned(),
                expected_state_transition: "Segment closed for semantic digest".to_owned(),
            },
            lifecycle_status: EpisodeLifecycle::Closed,
            boundary_status: BoundaryStatus::Confirmed,
            source_watermark: slice.source_watermark,
            semantic_watermark: 0,
            confirmation_watermark: slice.source_watermark,
            capture_watermark: 0,
            entry_worktree_snapshot_id: None,
            exit_worktree_snapshot_id: None,
            session_ids: vec![buffer.session_id.clone()],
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
            pending_semantic_delta: Some(PendingSemanticInterval {
                after_watermark: 0,
                through_watermark: slice.source_watermark,
            }),
            boundary_candidate: None,
            capture_summary: CaptureSummary::default(),
            segmentation_correction_refs: Vec::new(),
            work_artifact_refs: Vec::new(),
            semantic_digest_refs: Vec::new(),
            source_observation_refs: slice.source_observation_refs.clone(),
        };
        episode
            .validate()
            .map_err(|_| SessionEpisodeError::InvalidInput)?;
        payloads.push(JournalPayload::WorkEpisodeRecorded(Box::new(
            episode.clone(),
        )));
        episodes.push(episode);
    }

    let scope = EventScope {
        repository_id: Some(buffer.repository_id.to_string()),
        worktree_id: Some(buffer.worktree_id.to_string()),
        task_id: Some(task_id.to_string()),
        workstream_id: Some(workstream_id.to_string()),
        session_id: Some(buffer.session_id.clone()),
        ..EventScope::default()
    };
    let events = payloads
        .into_iter()
        .map(|payload| JournalEventDraft {
            occurred_at_us,
            source_kind: SourceKind::System,
            scope: scope.clone(),
            causation_id: None,
            correlation_id: None,
            effective_config_hash,
            algorithm_revision: algorithm_revision.to_owned(),
            payload,
        })
        .collect();
    Ok((events, episodes))
}

struct SessionImportGate {
    rejected: bool,
    imported_and_idle: bool,
}

fn session_import_gate(
    current: &CurrentFacts,
    session_id: &str,
) -> Result<SessionImportGate, SessionEpisodeError> {
    let view = SessionImportCurrentView::from_rows(current.frontier(), current.other_rows())
        .map_err(|_| SessionEpisodeError::Store)?;
    let jobs = RuntimeSchedulerView::from_rows(current.frontier(), current.other_rows())
        .map_err(|_| SessionEpisodeError::Store)?;
    Ok(session_import_gate_from_views(&view, &jobs, session_id))
}

fn session_import_gate_from_views(
    view: &SessionImportCurrentView,
    jobs: &RuntimeSchedulerView,
    session_id: &str,
) -> SessionImportGate {
    let mut imported = false;
    let mut active_rollout_body = false;
    let mut source_keys = BTreeSet::new();
    for entry in view
        .sessions
        .values()
        .filter(|s| s.session_id == session_id)
    {
        if is_session_entry_rejected(entry) {
            return SessionImportGate {
                rejected: true,
                imported_and_idle: false,
            };
        }
        source_keys.insert(entry.source_key());
        if matches!(
            entry.body_state,
            SessionBodyState::Queued | SessionBodyState::Importing
        ) {
            active_rollout_body = true;
        }
        let final_body = match entry.body_state {
            SessionBodyState::Imported => entry
                .metadata
                .prospective_origin
                .as_ref()
                .is_none_or(|origin| origin.closed),
            SessionBodyState::Partial => entry
                .metadata
                .prospective_origin
                .as_ref()
                .is_some_and(|origin| origin.closed),
            _ => false,
        };
        if final_body {
            imported = true;
        }
    }
    let rollout_prefix = format!("session-rollout:{session_id}:");
    let pi_source_key = format!("session-pi:{session_id}");
    let agy_source_key = format!("session-agy:{session_id}");
    let active_import = active_rollout_body
        || jobs.jobs.iter().any(|job| {
            job.kind == "session_import_v1"
                && matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                && job
                    .idempotency_key
                    .strip_prefix("session_import:")
                    .is_some_and(|key| {
                        key == session_id
                            || key == pi_source_key
                            || key == agy_source_key
                            || source_keys.contains(key)
                            || key.starts_with(&rollout_prefix)
                    })
        });
    SessionImportGate {
        rejected: false,
        imported_and_idle: imported && !active_import,
    }
}

fn current_non_superseded_episodes(
    current: &CurrentFacts,
) -> Result<BTreeMap<WorkEpisodeId, WorkEpisode>, SessionEpisodeError> {
    let mut episodes = BTreeMap::<WorkEpisodeId, WorkEpisode>::new();
    for row in current
        .other_rows()
        .iter()
        .filter(|row| row.object_kind.as_deref() == Some("work_episode"))
    {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionEpisodeError::Store)?,
        )
        .map_err(|_| SessionEpisodeError::Store)?;
        let JournalPayload::WorkEpisodeRecorded(episode) = payload else {
            return Err(SessionEpisodeError::Store);
        };
        match episodes.get(&episode.episode_id) {
            Some(existing) if existing.revision_generation > episode.revision_generation => {}
            _ => {
                episodes.insert(episode.episode_id, *episode);
            }
        }
    }
    episodes.retain(|_, episode| episode.lifecycle_status != EpisodeLifecycle::Superseded);
    Ok(episodes)
}

fn current_operations(
    current: &CurrentFacts,
) -> Result<
    BTreeMap<evertrace_domain::ids::OperationId, evertrace_domain::evidence::Operation>,
    SessionEpisodeError,
> {
    let mut operations =
        BTreeMap::<evertrace_domain::ids::OperationId, evertrace_domain::evidence::Operation>::new(
        );
    for row in current
        .other_rows()
        .iter()
        .filter(|row| row.object_kind.as_deref() == Some("operation"))
    {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionEpisodeError::Store)?,
        )
        .map_err(|_| SessionEpisodeError::Store)?;
        let JournalPayload::OperationDerived(operation) = payload else {
            return Err(SessionEpisodeError::Store);
        };
        match operations.get(&operation.operation_id) {
            Some(existing) if existing.operation_revision >= operation.operation_revision => {}
            _ => {
                operations.insert(operation.operation_id, *operation);
            }
        }
    }
    Ok(operations)
}

fn session_hwms(
    current: &CurrentFacts,
    session_id: &str,
    receipt_by_obs: &std::collections::HashMap<
        SourceObservationId,
        &evertrace_store::SessionReceiptSummary,
    >,
) -> Result<SessionHwm, SessionEpisodeError> {
    let episodes = current_non_superseded_episodes(current)?;
    let bindings = evertrace_store::WorkBindingCurrentView::from_rows(
        current.frontier(),
        current.other_rows(),
    )
    .map_err(|_| SessionEpisodeError::Store)?;
    let operations = if bindings.bindings.is_empty() {
        BTreeMap::new()
    } else {
        current_operations(current)?
    };
    Ok(session_hwms_from_views(
        &episodes,
        &bindings,
        &operations,
        session_id,
        receipt_by_obs,
    ))
}

fn session_hwms_from_views(
    episodes: &BTreeMap<WorkEpisodeId, WorkEpisode>,
    bindings: &evertrace_store::WorkBindingCurrentView,
    operations: &BTreeMap<
        evertrace_domain::ids::OperationId,
        evertrace_domain::evidence::Operation,
    >,
    session_id: &str,
    receipt_by_obs: &std::collections::HashMap<
        SourceObservationId,
        &evertrace_store::SessionReceiptSummary,
    >,
) -> SessionHwm {
    let mut hwm = BTreeMap::<(SourceInstanceId, SourceRevision), u64>::new();
    let mut committed = BTreeSet::new();
    let mut record_hwm = |obs_id: SourceObservationId| {
        if let Some(receipt) = receipt_by_obs.get(&obs_id) {
            let key = (
                (*receipt.source_instance_id).clone(),
                (*receipt.source_revision).clone(),
            );
            let entry = hwm.entry(key).or_insert(0);
            *entry = (*entry).max(receipt.source_sequence);
        }
    };
    for episode in episodes.values() {
        if !episode.session_ids.iter().any(|id| id == session_id) {
            continue;
        }
        for &obs_id in &episode.source_observation_refs {
            committed.insert(obs_id);
            record_hwm(obs_id);
        }
    }
    for (op_id, binding) in &bindings.bindings {
        if binding.assignment_status != evertrace_domain::work::AssignmentStatus::Resolved {
            continue;
        }
        let Some(ep_id) = binding.primary_binding.episode_id else {
            continue;
        };
        if !episodes.contains_key(&ep_id) {
            continue;
        }
        let Some(operation) = operations.get(op_id) else {
            continue;
        };
        for &obs_id in operation
            .input_source_observation_refs
            .iter()
            .chain(&operation.result_source_observation_refs)
        {
            if receipt_by_obs.contains_key(&obs_id) {
                committed.insert(obs_id);
                record_hwm(obs_id);
            }
        }
    }
    (hwm, committed)
}

fn suppressed_observation_ids(
    current: &CurrentFacts,
    receipts: &[&evertrace_store::SessionReceiptSummary],
) -> Result<BTreeSet<SourceObservationId>, SessionEpisodeError> {
    let mut suppressed = BTreeSet::new();
    let mut refs = receipts
        .iter()
        .map(|receipt| receipt.source_observation_id.to_string())
        .collect::<Vec<_>>();
    refs.sort();
    refs.dedup();
    for chunk in refs.chunks(ADMISSION_CHUNK_SIZE) {
        let view = ObjectDeletionCandidateAdmissionView::for_source_refs_current(current, chunk)
            .map_err(|_| SessionEpisodeError::Store)?;
        for reference in chunk {
            if view
                .source_refs_suppressed(std::slice::from_ref(reference))
                .map_err(|_| SessionEpisodeError::Store)?
                && let Ok(id) = reference.parse::<SourceObservationId>()
            {
                suppressed.insert(id);
            }
        }
    }
    Ok(suppressed)
}

type CompatibleContainers = (TaskId, WorkstreamId, Option<Task>, Option<Workstream>);

fn load_compatible_containers(
    current: &CurrentFacts,
    session_id: &str,
    repository_id: RepositoryId,
) -> Result<Option<CompatibleContainers>, SessionEpisodeError> {
    let task_id = deterministic_session_task_id(session_id)?;
    let workstream_id = deterministic_session_workstream_id(session_id)?;
    let existing_task = current_task(current, task_id)?;
    if let Some(task) = &existing_task
        && (task.lifecycle.is_terminal()
            || !task
                .scope_memberships
                .iter()
                .any(|m| m.repository_instance_id == Some(repository_id)))
    {
        return Ok(None);
    }
    let existing_workstream = current_workstream(current, workstream_id)?;
    if let Some(stream) = &existing_workstream
        && (stream.status.is_terminal()
            || stream.task_id != task_id
            || stream.repository_instance_id != Some(repository_id))
    {
        return Ok(None);
    }
    Ok(Some((
        task_id,
        workstream_id,
        existing_task,
        existing_workstream,
    )))
}

fn current_task(
    current: &CurrentFacts,
    task_id: TaskId,
) -> Result<Option<Task>, SessionEpisodeError> {
    let target = task_id.to_string();
    let mut latest: Option<(u64, Task)> = None;
    for row in current.other_rows().iter().filter(|row| {
        row.object_kind.as_deref() == Some("task")
            && row.object_id.as_deref() == Some(target.as_str())
    }) {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionEpisodeError::Store)?,
        )
        .map_err(|_| SessionEpisodeError::Store)?;
        let JournalPayload::TaskRecorded(task) = payload else {
            return Err(SessionEpisodeError::Store);
        };
        if latest
            .as_ref()
            .is_none_or(|(seq, _)| row.source_event_seq >= *seq)
        {
            latest = Some((row.source_event_seq, *task));
        }
    }
    Ok(latest.map(|(_, task)| task))
}

fn current_workstream(
    current: &CurrentFacts,
    workstream_id: WorkstreamId,
) -> Result<Option<Workstream>, SessionEpisodeError> {
    let target = workstream_id.to_string();
    let mut latest: Option<(u64, Workstream)> = None;
    for row in current.other_rows().iter().filter(|row| {
        row.object_kind.as_deref() == Some("workstream")
            && row.object_id.as_deref() == Some(target.as_str())
    }) {
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionEpisodeError::Store)?,
        )
        .map_err(|_| SessionEpisodeError::Store)?;
        let JournalPayload::WorkstreamRecorded(stream) = payload else {
            return Err(SessionEpisodeError::Store);
        };
        if latest
            .as_ref()
            .is_none_or(|(seq, _)| row.source_event_seq >= *seq)
        {
            latest = Some((row.source_event_seq, *stream));
        }
    }
    Ok(latest.map(|(_, stream)| stream))
}

fn read_receipt_text_with_origin(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    receipt: &SourceReceipt,
) -> Option<(String, bool)> {
    if let Some((surface, _)) = current.evidence_surface(receipt.source_observation_id) {
        return Some((surface.protected_text.clone(), true));
    }
    if let Some(ProtectedPresentation::Inline { text }) = &receipt.protected_presentation {
        return Some((text.clone(), false));
    }
    if let Some(cas) = cas
        && let Ok(digest) = evertrace_capture::CasDigest::from_str(&receipt.cas_ref)
        && let Ok((bytes, _)) = cas.read_bounded(&digest, 512 * 1024, 256 * 1024)
        && bytes.len() as u64 == receipt.protected_length
        && let Ok(text) = std::str::from_utf8(&bytes)
    {
        return Some((text.to_owned(), false));
    }
    if let Some(ProtectedPresentation::Preview { text }) = &receipt.protected_presentation {
        return Some((text.clone(), false));
    }
    None
}

fn read_receipt_text(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    receipt: &SourceReceipt,
) -> Option<String> {
    read_receipt_text_with_origin(current, cas, receipt).map(|(text, _)| text)
}

enum ParsedReceiptContent {
    Message { role: &'static str, text: String },
    Tool { text: Option<String> },
}

fn parse_receipt_content(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    receipt: &SourceReceipt,
    need_tool_text: bool,
) -> Option<ParsedReceiptContent> {
    match receipt.source_kind {
        EvidenceSourceKind::PiSessionJsonl => {
            return parse_pi_receipt_content(current, cas, receipt, need_tool_text);
        }
        EvidenceSourceKind::AgySessionJsonl => {
            return parse_agy_receipt_content(current, cas, receipt, need_tool_text);
        }
        _ => {}
    }
    let surface = current.evidence_surface(receipt.source_observation_id);
    let surface_role = surface.as_ref().map(|(s, _)| s.source_role);
    match receipt.observation_role {
        ObservationRole::Message => {
            let raw = read_receipt_text(current, cas, receipt)?;
            let (role, text) = extract_message_full(surface_role, &raw)?;
            Some(ParsedReceiptContent::Message { role, text })
        }
        ObservationRole::Intent | ObservationRole::Result | ObservationRole::Artifact => {
            if !need_tool_text {
                return Some(ParsedReceiptContent::Tool { text: None });
            }
            let raw = read_receipt_text(current, cas, receipt)?;
            let trimmed = raw.trim();
            (!trimmed.is_empty()).then(|| ParsedReceiptContent::Tool {
                text: Some(trimmed.to_owned()),
            })
        }
        ObservationRole::Other => {
            let raw = read_receipt_text(current, cas, receipt);
            if let Some(raw_text) = raw.as_deref()
                && let Ok(json) = serde_json::from_str::<serde_json::Value>(raw_text)
                && json.get("type").and_then(serde_json::Value::as_str) == Some("response_item")
            {
                let payload = json.get("payload")?;
                return match payload.get("type").and_then(serde_json::Value::as_str) {
                    Some("reasoning") => None,
                    Some("function_call") => {
                        let text = need_tool_text.then(|| {
                            let name = payload
                                .get("name")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("tool");
                            let args = payload
                                .get("arguments")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("");
                            if args.trim().is_empty() {
                                format!("[tool_call:{name}]")
                            } else {
                                format!("[tool_call:{name}] {args}")
                            }
                        });
                        Some(ParsedReceiptContent::Tool { text })
                    }
                    Some("function_call_output") => {
                        if !need_tool_text {
                            return Some(ParsedReceiptContent::Tool { text: None });
                        }
                        let output = payload
                            .get("output")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        (!output.trim().is_empty()).then(|| ParsedReceiptContent::Tool {
                            text: Some(format!("[tool_output] {output}")),
                        })
                    }
                    Some("message") => {
                        let role = payload.get("role").and_then(serde_json::Value::as_str);
                        if matches!(role, Some("developer" | "system")) {
                            let text = if need_tool_text {
                                let (_, extracted) =
                                    extract_message_from_json(surface_role, raw_text, Some(&json))?;
                                Some(format!("[context] {extracted}"))
                            } else {
                                None
                            };
                            return Some(ParsedReceiptContent::Tool { text });
                        }
                        let (mapped_role, text) =
                            extract_message_from_json(surface_role, raw_text, Some(&json))?;
                        Some(ParsedReceiptContent::Message {
                            role: mapped_role,
                            text,
                        })
                    }
                    _ => None,
                };
            }
            if surface.is_some() {
                if !need_tool_text {
                    return Some(ParsedReceiptContent::Tool { text: None });
                }
                let raw_text = raw?;
                (!raw_text.trim().is_empty()).then_some(ParsedReceiptContent::Tool {
                    text: Some(raw_text),
                })
            } else {
                None
            }
        }
        ObservationRole::StateProbe | ObservationRole::Lifecycle => None,
    }
}

fn parse_pi_receipt_content(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    receipt: &SourceReceipt,
    need_tool_text: bool,
) -> Option<ParsedReceiptContent> {
    if matches!(
        receipt.observation_role,
        ObservationRole::StateProbe | ObservationRole::Lifecycle
    ) || receipt.unsupported_record_classification.is_some()
    {
        return None;
    }
    let raw = read_receipt_text(current, cas, receipt)?;
    let json = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    match json.get("type").and_then(serde_json::Value::as_str)? {
        "branch_summary" => {
            let summary = json
                .get("summary")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())?;
            Some(ParsedReceiptContent::Tool {
                text: need_tool_text.then(|| format!("[branch_abandoned] {summary}")),
            })
        }
        "custom_message" => {
            let text = json.get("content").and_then(extract_pi_text_only)?;
            Some(ParsedReceiptContent::Tool {
                text: need_tool_text.then(|| format!("[context] {text}")),
            })
        }
        "message" => {
            let message = json.get("message")?.as_object()?;
            match message.get("role").and_then(serde_json::Value::as_str)? {
                "user" => {
                    let text = message.get("content").and_then(extract_pi_text_only)?;
                    Some(ParsedReceiptContent::Message { role: "user", text })
                }
                "assistant" => {
                    let content = message.get("content")?;
                    compose_assistant_content(
                        extract_pi_text_only(content),
                        extract_pi_tool_calls(content),
                        need_tool_text,
                    )
                }
                "toolResult" => {
                    let tool_name = message
                        .get("toolName")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                        .unwrap_or("tool");
                    let is_error = message
                        .get("isError")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let suffix = if is_error { ":err" } else { "" };
                    let text = if need_tool_text {
                        let body = message
                            .get("content")
                            .and_then(extract_pi_text_only)
                            .unwrap_or_default();
                        if body.is_empty() {
                            Some(format!("[tool_output:{tool_name}{suffix}]"))
                        } else {
                            Some(format!("[tool_output:{tool_name}{suffix}] {body}"))
                        }
                    } else {
                        None
                    };
                    Some(ParsedReceiptContent::Tool { text })
                }
                "bashExecution" => {
                    if message
                        .get("excludeFromContext")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                    {
                        return None;
                    }
                    let text = if need_tool_text {
                        let command = message
                            .get("command")
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .unwrap_or("");
                        let output = message
                            .get("output")
                            .and_then(serde_json::Value::as_str)
                            .map(str::trim)
                            .unwrap_or("");
                        let exit_code = message
                            .get("exitCode")
                            .and_then(serde_json::Value::as_i64)
                            .map_or_else(|| "?".to_owned(), |code| code.to_string());
                        if output.is_empty() {
                            Some(format!("[bash exit={exit_code}] $ {command}"))
                        } else {
                            Some(format!("[bash exit={exit_code}] $ {command}\n{output}"))
                        }
                    } else {
                        None
                    };
                    Some(ParsedReceiptContent::Tool { text })
                }
                "branchSummary" => {
                    let summary = message
                        .get("summary")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|text| !text.is_empty())?;
                    Some(ParsedReceiptContent::Tool {
                        text: need_tool_text.then(|| format!("[branch_abandoned] {summary}")),
                    })
                }
                "custom" => {
                    let text = message.get("content").and_then(extract_pi_text_only)?;
                    Some(ParsedReceiptContent::Tool {
                        text: need_tool_text.then(|| format!("[context] {text}")),
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn extract_pi_text_only(content: &serde_json::Value) -> Option<String> {
    if let Some(text) = content.as_str() {
        let trimmed = text.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_owned());
    }
    let parts = content
        .as_array()?
        .iter()
        .filter(|block| block.get("type").and_then(serde_json::Value::as_str) == Some("text"))
        .filter_map(|block| block.get("text").and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>();
    (!parts.is_empty()).then(|| parts.join("\n"))
}

fn compose_assistant_content(
    content: Option<String>,
    tool_calls: Vec<String>,
    need_tool_text: bool,
) -> Option<ParsedReceiptContent> {
    if let Some(mut text) = content {
        if need_tool_text && !tool_calls.is_empty() {
            text.push('\n');
            text.push_str(&tool_calls.join("\n"));
        }
        Some(ParsedReceiptContent::Message {
            role: "assistant",
            text,
        })
    } else if !tool_calls.is_empty() {
        Some(ParsedReceiptContent::Tool {
            text: need_tool_text.then(|| tool_calls.join("\n")),
        })
    } else {
        None
    }
}

fn format_tool_call_entry(
    obj: &serde_json::Map<String, serde_json::Value>,
    args_key: &str,
) -> String {
    let name = obj
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("tool");
    let args = obj
        .get(args_key)
        .and_then(|val| serde_json::to_string(val).ok())
        .filter(|val| val != "{}" && val != "null")
        .unwrap_or_default();
    if args.is_empty() {
        format!("[tool_call:{name}]")
    } else {
        format!("[tool_call:{name}] {args}")
    }
}

fn extract_pi_tool_calls(content: &serde_json::Value) -> Vec<String> {
    let Some(blocks) = content.as_array() else {
        return Vec::new();
    };
    blocks
        .iter()
        .filter_map(serde_json::Value::as_object)
        .filter(|block| block.get("type").and_then(serde_json::Value::as_str) == Some("toolCall"))
        .map(|block| format_tool_call_entry(block, "arguments"))
        .collect()
}

fn parse_agy_receipt_content(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    receipt: &SourceReceipt,
    need_tool_text: bool,
) -> Option<ParsedReceiptContent> {
    if matches!(
        receipt.observation_role,
        ObservationRole::StateProbe | ObservationRole::Lifecycle
    ) || receipt.unsupported_record_classification.is_some()
    {
        return None;
    }
    let (raw, from_surface) = read_receipt_text_with_origin(current, cas, receipt)?;
    let json = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    match json.get("type").and_then(serde_json::Value::as_str)? {
        "USER_INPUT" => {
            let content = json.get("content").and_then(serde_json::Value::as_str)?;
            let normalized = if from_surface {
                std::borrow::Cow::Borrowed(content)
            } else {
                std::borrow::Cow::Owned(evertrace_agy::session_import::normalize_agy_user_input(
                    content,
                ))
            };
            let trimmed = normalized.trim();
            (!trimmed.is_empty()).then(|| ParsedReceiptContent::Message {
                role: "user",
                text: trimmed.to_owned(),
            })
        }
        "PLANNER_RESPONSE" => {
            let content = json
                .get("content")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(ToOwned::to_owned);
            compose_assistant_content(
                content,
                extract_agy_tool_calls(json.get("tool_calls")),
                need_tool_text,
            )
        }
        "GENERIC" => {
            let error = json
                .get("error")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty());
            let suffix = if error.is_some() { ":err" } else { "" };
            let text = if need_tool_text {
                let raw_body = json
                    .get("content")
                    .and_then(serde_json::Value::as_str)
                    .map(strip_agy_generic_timestamps)
                    .map(str::trim)
                    .unwrap_or("");
                let body = if !raw_body.is_empty() {
                    raw_body
                } else {
                    error.unwrap_or("")
                };
                if body.is_empty() {
                    Some(format!("[tool_output{suffix}]"))
                } else {
                    Some(format!("[tool_output{suffix}] {body}"))
                }
            } else {
                None
            };
            Some(ParsedReceiptContent::Tool { text })
        }
        _ => None,
    }
}

fn extract_agy_tool_calls(value: Option<&serde_json::Value>) -> Vec<String> {
    let Some(calls) = value.and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    calls
        .iter()
        .filter_map(serde_json::Value::as_object)
        .map(|call| format_tool_call_entry(call, "args"))
        .collect()
}

fn strip_agy_generic_timestamps(mut raw: &str) -> &str {
    loop {
        let trimmed = raw.trim_start_matches(['\r', '\n']);
        if trimmed.starts_with("Created At:") || trimmed.starts_with("Completed At:") {
            match trimmed.find('\n') {
                Some(idx) => raw = &trimmed[idx + 1..],
                None => return "",
            }
        } else {
            return trimmed;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SynthesisRole {
    User,
    Assistant,
    ToolCall,
    ToolResult,
    Context,
}

impl SynthesisRole {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::ToolCall => "tool_call",
            Self::ToolResult => "tool_result",
            Self::Context => "context",
        }
    }

    pub(crate) const fn is_message(self) -> bool {
        matches!(self, Self::User | Self::Assistant)
    }
}

const INJECTED_WRAPPER_TAGS: &[&str] = &[
    "evertrace_memory",
    "hindsight_memory",
    "hindsight_memories",
    "system-reminder",
    "task-notification",
];

pub(crate) fn strip_injected_transport_wrappers(raw: &str) -> String {
    let mut out = raw.to_owned();
    for tag in INJECTED_WRAPPER_TAGS {
        let open_prefix = format!("<{tag}");
        let close_tag = format!("</{tag}>");
        loop {
            let Some(start) = out.find(&open_prefix) else {
                break;
            };
            let after_name = start + open_prefix.len();
            let valid_open = out
                .as_bytes()
                .get(after_name)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>');
            if !valid_open {
                break;
            }
            let Some(open_end_rel) = out[after_name..].find('>') else {
                break;
            };
            let body_start = after_name + open_end_rel + 1;
            let Some(close_rel) = out[body_start..].find(&close_tag) else {
                break;
            };
            let close_end = body_start + close_rel + close_tag.len();
            out.replace_range(start..close_end, "");
        }
    }
    out.trim().to_owned()
}

pub(crate) fn extract_synthesis_entry(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    receipt: &SourceReceipt,
) -> Option<(SynthesisRole, String)> {
    match parse_receipt_content(current, cas, receipt, true)? {
        ParsedReceiptContent::Message { role, text } => {
            let synth_role = match role {
                "user" => SynthesisRole::User,
                "assistant" => SynthesisRole::Assistant,
                _ => SynthesisRole::Context,
            };
            let cleaned = if matches!(synth_role, SynthesisRole::User | SynthesisRole::Context) {
                strip_injected_transport_wrappers(&text)
            } else {
                text
            };
            if cleaned.trim().is_empty() {
                return None;
            }
            Some((synth_role, cleaned))
        }
        ParsedReceiptContent::Tool { text } => {
            let text = text?;
            let synth_role = if text.starts_with("[tool_call:") {
                SynthesisRole::ToolCall
            } else if text.starts_with("[tool_output") || text.starts_with("[bash ") {
                SynthesisRole::ToolResult
            } else if text.starts_with("[context]") || text.starts_with("[branch_abandoned]") {
                SynthesisRole::Context
            } else if receipt.observation_role == ObservationRole::Intent {
                SynthesisRole::ToolCall
            } else {
                SynthesisRole::ToolResult
            };
            Some((synth_role, text))
        }
    }
}

pub(crate) fn extract_synthesis_text(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    receipt: &SourceReceipt,
) -> Option<(bool, String)> {
    match parse_receipt_content(current, cas, receipt, true)? {
        ParsedReceiptContent::Message { role, text } => {
            let formatted = if role == "message" {
                text
            } else {
                format!("[{role}] {text}")
            };
            Some((true, formatted))
        }
        ParsedReceiptContent::Tool { text } => text.map(|t| (false, t)),
    }
}

fn extract_message_full(
    surface_role: Option<SourceRole>,
    raw: &str,
) -> Option<(&'static str, String)> {
    let parsed = serde_json::from_str::<serde_json::Value>(raw).ok();
    extract_message_from_json(surface_role, raw, parsed.as_ref())
}

fn extract_message_from_json(
    surface_role: Option<SourceRole>,
    raw: &str,
    parsed: Option<&serde_json::Value>,
) -> Option<(&'static str, String)> {
    let default_role = match surface_role {
        Some(SourceRole::User) => "user",
        Some(SourceRole::Assistant) => "assistant",
        _ => "message",
    };
    let (role, extracted) = if let Some(json) = parsed {
        match json.get("type").and_then(serde_json::Value::as_str) {
            Some("event_msg") => {
                let payload = json.get("payload");
                match payload
                    .and_then(|p| p.get("type"))
                    .and_then(serde_json::Value::as_str)
                {
                    Some("user_message") => (
                        "user",
                        payload
                            .and_then(|p| p.get("message"))
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or(raw)
                            .to_owned(),
                    ),
                    Some("agent_message") => (
                        "assistant",
                        payload
                            .and_then(|p| p.get("message"))
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or(raw)
                            .to_owned(),
                    ),
                    Some("item_completed") => {
                        let item = payload.and_then(|p| p.get("item"));
                        let item_type = item
                            .and_then(|i| i.get("type"))
                            .and_then(serde_json::Value::as_str);
                        let role = match item_type {
                            Some("UserMessage") => "user",
                            Some("AgentMessage") => "assistant",
                            _ => default_role,
                        };
                        let text = item
                            .and_then(|i| i.get("content"))
                            .and_then(extract_content_text)
                            .unwrap_or_else(|| raw.to_owned());
                        (role, text)
                    }
                    _ => (default_role, raw.to_owned()),
                }
            }
            Some("response_item") => {
                let payload = json.get("payload");
                let role = match payload
                    .and_then(|p| p.get("role"))
                    .and_then(serde_json::Value::as_str)
                {
                    Some("user") => "user",
                    Some("assistant") => "assistant",
                    _ => default_role,
                };
                let text = payload
                    .and_then(|p| p.get("content"))
                    .and_then(extract_content_text)
                    .unwrap_or_else(|| raw.to_owned());
                (role, text)
            }
            _ => (default_role, raw.to_owned()),
        }
    } else {
        (default_role, raw.to_owned())
    };
    (!extracted.trim().is_empty()).then_some((role, extracted))
}

fn classify_receipt_item(
    current: &CurrentFacts,
    cas: Option<&CasStore>,
    receipt: &SourceReceipt,
) -> Option<SessionBufferItemKind> {
    match parse_receipt_content(current, cas, receipt, false)? {
        ParsedReceiptContent::Message { role, text } => {
            let (bounded, _) = bounded_protected_text_with_limit(&text, MAX_BOUNDARY_MESSAGE_BYTES);
            (!bounded.trim().is_empty()).then_some(SessionBufferItemKind::Message {
                role,
                text: bounded,
            })
        }
        ParsedReceiptContent::Tool { .. } => Some(SessionBufferItemKind::Tool),
    }
}

fn extract_content_text(content: &serde_json::Value) -> Option<String> {
    if let Some(text) = content.as_str() {
        return (!text.trim().is_empty()).then(|| text.to_owned());
    }
    let parts = content
        .as_array()?
        .iter()
        .filter_map(|item| item.get("text").and_then(serde_json::Value::as_str))
        .filter(|text| !text.trim().is_empty())
        .collect::<Vec<_>>();
    (!parts.is_empty()).then(|| parts.join(" "))
}

struct ProjectedMessage {
    role: &'static str,
    timestamp_us: i64,
    text: String,
    is_other_role: bool,
}

fn collect_boundary_messages(items: &[SessionBufferItem]) -> Vec<(usize, ProjectedMessage)> {
    let mut messages: Vec<(usize, ProjectedMessage)> = Vec::new();
    for (pos, item) in items.iter().enumerate() {
        let SessionBufferItemKind::Message { role, text } = &item.kind else {
            continue;
        };
        if let Some((_, prev)) = messages.last()
            && prev.role == *role
            && prev.text == *text
            && prev.is_other_role != item.is_other_role
        {
            continue;
        }
        messages.push((
            pos,
            ProjectedMessage {
                role,
                timestamp_us: item.event_time_us.max(item.recorded_at_us),
                text: text.clone(),
                is_other_role: item.is_other_role,
            },
        ));
    }
    messages
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_domain::evidence::{
        CaptureCompleteness, ContentTrust, EvidenceByteRange, EvidenceSurface, IdentityStrength,
        InstructionAuthority, SourceArchiveMode, SourceRecordIdentity, SourceRevisionMode,
        UnsupportedRecordClassification, evidence_span_hash,
    };
    use evertrace_store::{
        MetadataState, ObjectFamily, ObjectRow, ObjectRowClass, ProjectionSnapshot,
        SessionImportCurrent, SessionMetadata, WorkspaceResolutionKind,
    };

    fn hex_hash(bytes: [u8; 32]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn receipt_and_surface(
        session_id: &str,
        source_instance: &str,
        seq: u64,
        journal_seq: u64,
        repo: Option<RepositoryId>,
        wt: Option<WorktreeId>,
        role: ObservationRole,
        unsupported: Option<UnsupportedRecordClassification>,
        text: &str,
        with_surface: bool,
        close_watermark: Option<u64>,
    ) -> Vec<ObjectRow> {
        let source_instance_id = SourceInstanceId::parse(source_instance).unwrap();
        let source_revision = SourceRevision::parse("rev-1").unwrap();
        let source_record_identity =
            SourceRecordIdentity::parse(format!("bytes:{seq}-{}", seq + 1)).unwrap();
        let obs_id = evertrace_domain::evidence::source_observation_id(
            &source_instance_id,
            &source_revision,
            &source_record_identity,
        )
        .unwrap();
        let receipt_id = evertrace_domain::evidence::source_receipt_id(
            &source_instance_id,
            &source_revision,
            &source_record_identity,
        )
        .unwrap();
        let receipt = SourceReceipt {
            source_receipt_id: receipt_id,
            source_observation_id: obs_id,
            source_instance_id,
            source_kind: EvidenceSourceKind::CodexSessionJsonl,
            identity_domain: "codex-session-jsonl-v1".into(),
            source_ref: format!("session:{session_id}"),
            source_session_ref: session_id.into(),
            source_revision,
            source_record_identity,
            identity_strength: IdentityStrength::StableSourceSequence,
            source_sequence: seq,
            source_sequence_origin: Some(0),
            task_id: None,
            repository_instance_id: repo,
            worktree_instance_id: wt,
            source_byte_range: Some(EvidenceByteRange {
                start: seq,
                end: seq + 1,
            }),
            spool_byte_range: EvidenceByteRange {
                start: seq,
                end: seq + 1,
            },
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            close_watermark,
            observation_role: role,
            unsupported_record_classification: unsupported,
            capture_completeness: if unsupported.is_some() {
                CaptureCompleteness::Partial
            } else {
                CaptureCompleteness::Complete
            },
            archive_mode: SourceArchiveMode::Exact,
            cas_ref: "a".repeat(64),
            protected_length: text.len() as u64,
            protected_presentation: Some(ProtectedPresentation::Inline {
                text: text.to_owned(),
            }),
            original_length: text.len() as u64,
            protected_secret_digest: None,
            redaction_spans: Vec::new(),
            adapter_revision: 1,
            adapter_manifest_ref: "codex-session-import-v1".into(),
            eligible_event_manifest_ref: "codex-session-import-events-v1".into(),
            parser_revision: 2,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
            protection_key_generation: 1,
            event_time_us: journal_seq as i64 * 1_000,
            recorded_at_us: journal_seq as i64 * 1_000,
            event_time_provenance: None,
            lifecycle: None,
        };
        let mut rows = vec![ObjectRow {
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
            repository_id: repo.map(|id| id.to_string()),
            worktree_id: wt.map(|id| id.to_string()),
            task_id: None,
            workstream_id: None,
            session_id: Some(receipt.source_session_ref.clone()),
            payload_json: Some(
                JournalPayload::SourceReceiptRecorded(Box::new(receipt))
                    .canonical_json()
                    .unwrap()
                    .into(),
            ),
            source_event_seq: journal_seq,
            projection_generation: 1,
        }];
        if with_surface {
            let surface = EvidenceSurface {
                source_observation_revision_ref: obs_id,
                source_role: SourceRole::Imported,
                content_trust: ContentTrust::ImportedClaim,
                instruction_authority: InstructionAuthority::None,
                task_id: None,
                repository_instance_id: repo,
                worktree_instance_id: wt,
                event_time_us: journal_seq as i64 * 1_000,
                recorded_at_us: journal_seq as i64 * 1_000,
                source_sequence: seq,
                capture_completeness: CaptureCompleteness::Complete,
                canonicalization_version: 1,
                span_hash: hex_hash(evidence_span_hash(obs_id, 1, text).unwrap()),
                projection_generation: 1,
                protected_text: text.to_owned(),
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
                repository_id: repo.map(|id| id.to_string()),
                worktree_id: wt.map(|id| id.to_string()),
                task_id: None,
                workstream_id: None,
                session_id: None,
                payload_json: Some(
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(surface))
                        .canonical_json()
                        .unwrap()
                        .into(),
                ),
                source_event_seq: journal_seq,
                projection_generation: 1,
            });
        }
        rows
    }

    #[tokio::test]
    async fn multi_stage_cuts_bundle_tool_rows_retain_uncut_tail_and_advance_hwm() {
        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let session_id = "sess-multi-stage";
        let source = "session-rollout:sess-multi-stage:sess-multi-stage";
        let cfg = SessionSegmentationConfig::default();

        let msg_resp_0 = concat!(
            r#"{"type":"response_item","payload":{"type":"message","role":"user","#,
            r#""content":[{"type":"input_text","text":"Reproduce the CUDA OOM in train.py"}]}}"#,
        );
        let tool_call_1 = concat!(
            r#"{"type":"response_item","payload":{"type":"function_call","#,
            r#""name":"shell","arguments":"python train.py --lr 1e-2"}}"#,
        );
        let tool_out_2 = concat!(
            r#"{"type":"response_item","payload":{"type":"function_call_output","#,
            r#""output":"RuntimeError: CUDA out of memory"}}"#,
        );
        let reasoning_3 = concat!(
            r#"{"type":"response_item","payload":{"type":"reasoning","#,
            r#""summary":[{"text":"hidden chain"}]}}"#,
        );
        let msg_event_4 = r#"{"type":"event_msg","payload":{"type":"agent_message","message":"Confirmed CUDA OOM at lr=1e-2."}}"#;
        let msg_event_5 = r#"{"type":"event_msg","payload":{"type":"user_message","message":"Try lr=3e-4 with cosine warmup."}}"#;
        let tool_res_6 = concat!(
            r#"{"type":"event_msg","payload":{"type":"item_completed","#,
            r#""item":{"type":"CommandExecution","command":"python train.py --lr 3e-4"}}}"#,
        );
        let msg_event_7 = r#"{"type":"event_msg","payload":{"type":"agent_message","message":"val_bpb dropped to 1.184 without OOM."}}"#;
        let msg_tail_8 = r#"{"type":"event_msg","payload":{"type":"user_message","message":"Now inspect dataloader checkpoint resume."}}"#;

        let mut rows = Vec::new();
        rows.extend(receipt_and_surface(
            session_id,
            source,
            1,
            1,
            Some(repo),
            Some(wt),
            ObservationRole::Other,
            None,
            msg_resp_0,
            true,
            None,
        ));
        rows.extend(receipt_and_surface(
            session_id,
            source,
            2,
            2,
            Some(repo),
            Some(wt),
            ObservationRole::Other,
            None,
            tool_call_1,
            true,
            None,
        ));
        rows.extend(receipt_and_surface(
            session_id,
            source,
            3,
            3,
            Some(repo),
            Some(wt),
            ObservationRole::Other,
            None,
            tool_out_2,
            true,
            None,
        ));
        rows.extend(receipt_and_surface(
            session_id,
            source,
            4,
            4,
            Some(repo),
            Some(wt),
            ObservationRole::Other,
            Some(UnsupportedRecordClassification::Reasoning),
            reasoning_3,
            false,
            None,
        ));
        rows.extend(receipt_and_surface(
            session_id,
            source,
            5,
            5,
            Some(repo),
            Some(wt),
            ObservationRole::Message,
            None,
            msg_event_4,
            true,
            None,
        ));
        rows.extend(receipt_and_surface(
            session_id,
            source,
            6,
            6,
            Some(repo),
            Some(wt),
            ObservationRole::Message,
            None,
            msg_event_5,
            true,
            None,
        ));
        rows.extend(receipt_and_surface(
            session_id,
            source,
            7,
            7,
            Some(repo),
            Some(wt),
            ObservationRole::Result,
            None,
            tool_res_6,
            true,
            None,
        ));
        rows.extend(receipt_and_surface(
            session_id,
            source,
            8,
            8,
            Some(repo),
            Some(wt),
            ObservationRole::Message,
            None,
            msg_event_7,
            true,
            None,
        ));
        rows.extend(receipt_and_surface(
            session_id,
            source,
            9,
            9,
            Some(repo),
            Some(wt),
            ObservationRole::Message,
            None,
            msg_tail_8,
            true,
            None,
        ));

        let current = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 9,
            rows: rows.clone(),
        })
        .unwrap();
        let candidates = session_candidates(&current, None, &cfg).unwrap();
        assert_eq!(candidates.len(), 1);
        let buffer = &candidates[0];

        assert!(!buffer.is_final);
        // 8 eligible items (reasoning excluded); 5 conversation messages shown to boundary LLM.
        assert_eq!(buffer.items.len(), 8);
        assert_eq!(buffer.boundary_messages.len(), 5);
        assert!(
            buffer
                .boundary_messages
                .iter()
                .all(|m| !m.text.contains("function_call"))
        );
        assert!(
            buffer
                .boundary_messages
                .iter()
                .all(|m| !m.text.contains("hidden chain"))
        );
        assert_eq!(buffer.boundary_messages[0].role, "user");
        assert!(
            buffer.boundary_messages[0]
                .text
                .contains("Reproduce the CUDA OOM")
        );
        assert!(session_trigger_kind(buffer, &cfg, 10_000).is_none());
        assert!(session_quiet_delay(buffer, &cfg, 10_000).is_some());
        assert_eq!(
            session_trigger_kind(buffer, &cfg, 10_000 + 180_000_000),
            Some(SessionTriggerKind::QuietWindow)
        );
        let llm_input = boundary_input_for_buffer(buffer);
        assert!(!llm_input.is_final);
        assert_eq!(llm_input.messages.len(), 5);

        let decision = SessionBoundaryDecision {
            segments: vec![
                SessionBoundarySegment {
                    end_msg_idx: 2,
                    phase_kind: PhaseKind::Reproduce,
                    phase_label: "oom-repro".into(),
                    local_goal: "Reproduce CUDA OOM at lr=1e-2".into(),
                },
                SessionBoundarySegment {
                    end_msg_idx: 4,
                    phase_kind: PhaseKind::Verify,
                    phase_label: "lr-3e-4".into(),
                    local_goal: "Verify lr=3e-4 cosine warmup reaches val_bpb=1.184".into(),
                },
            ],
            tail_start_msg_idx: 4,
        };
        let slices = apply_cuts(buffer, &decision).unwrap();
        assert_eq!(slices.len(), 2);
        // Segment 0 bundles msg0 + tool_call_1 + tool_out_2 + msg4 = 4 observations.
        assert_eq!(slices[0].source_observation_refs.len(), 4);
        // Segment 1 bundles msg5 + tool_res_6 + msg7 = 3 observations; msg_tail_8 stays uncut!
        assert_eq!(slices[1].source_observation_refs.len(), 3);

        let (cmd, episodes) =
            build_session_episodes_command(&current, buffer, &slices, 100_000, [9; 32], KIND)
                .unwrap();
        assert_eq!(episodes.len(), 2);
        assert_eq!(cmd.events().len(), 4); // Task + Workstream + 2 closed WorkEpisodes.

        let root = std::env::temp_dir().join(format!("evertrace-sess-ep-{}", CommandId::new_v7()));
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
            .create(&root)
            .unwrap();
        let (writer, task) =
            crate::spawn_writer(crate::open_writer(&root).await.unwrap(), 8).unwrap();
        let obs = evertrace_domain::repository::PathObservation {
            path: "/tmp/sess-ep-repo".into(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["fixture-probe".into()],
        };
        let repo_obj = evertrace_domain::repository::RepositoryInstance {
            repository_id: repo,
            repository_revision: 1,
            predecessor_revision: None,
            current_path: obs.path.clone(),
            path_history: vec![obs.clone()],
            git_common_dir_path: Some("/tmp/sess-ep-repo/.git".into()),
            common_dir_filesystem: Some(evertrace_domain::repository::FilesystemIdentity {
                device: 1,
                inode: 2,
            }),
            object_format: Some(evertrace_domain::repository::GitObjectFormat::Sha1),
            remote_fingerprints: Vec::new(),
            derived_from: None,
            identity_evidence_refs: vec!["fixture-probe".into()],
            recorded_at_us: 1,
            user_disabled: false,
            capability_state: None,
        };
        let wt_obj = evertrace_domain::repository::WorktreeInstance {
            worktree_instance_id: wt,
            worktree_revision: 1,
            predecessor_revision: None,
            repository_instance_id: repo,
            kind: evertrace_domain::repository::WorktreeKind::Main,
            lifecycle: evertrace_domain::repository::WorktreeLifecycle::Active,
            current_path: Some(obs.path.clone()),
            path_history: vec![obs.clone()],
            git_admin_path_history: vec![evertrace_domain::repository::PathObservation {
                path: "/tmp/sess-ep-repo/.git".into(),
                ..obs
            }],
            git_registration_state: evertrace_domain::repository::GitRegistrationState::Registered,
            current_snapshot_id: None,
            created_event_ref: "fixture-probe".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: 1,
        };
        let seed_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![
                JournalEventDraft::runtime(
                    1,
                    [9; 32],
                    "fixture-seed",
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repo_obj)),
                ),
                JournalEventDraft::runtime(
                    1,
                    [9; 32],
                    "fixture-seed",
                    JournalPayload::WorktreeInstanceRecorded(Box::new(wt_obj)),
                ),
            ],
        )
        .unwrap();
        writer.commit(seed_cmd, 1).await.unwrap();
        writer.commit(cmd, 100_000).await.unwrap();
        let committed = writer.project().await.unwrap();
        assert_eq!(
            committed
                .rows
                .iter()
                .filter(|r| r.object_kind.as_deref() == Some("work_episode"))
                .count(),
            2
        );
        // Explicitly untrusted repo fails closed under async admission gate.
        let untrusted_adapter = root.join("untrusted-adapter");
        let untrusted_dated = untrusted_adapter.join("sessions/2026/09/09");
        std::fs::create_dir_all(&untrusted_dated).unwrap();
        std::fs::set_permissions(
            &untrusted_adapter,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let untrusted_session = "019d0000-0000-7000-8000-000000000999";
        let untrusted_transcript = untrusted_dated.join(format!(
            "rollout-2026-09-09T00-00-00-{untrusted_session}.jsonl"
        ));
        std::fs::write(
            &untrusted_transcript,
            format!(
                "{{\"timestamp\":\"2026-09-09T00:00:00Z\",\"type\":\"session_meta\",\
                 \"payload\":{{\"id\":\"{untrusted_session}\",\
                 \"session_id\":\"{untrusted_session}\",\"cwd\":\"/tmp/sess-ep-repo\"}}}}\n"
            ),
        )
        .unwrap();
        std::fs::write(
            untrusted_adapter.join("config.toml"),
            "[projects.\"/tmp/sess-ep-repo\"]\ntrust_level = \"untrusted\"\n",
        )
        .unwrap();
        let untrusted_report = crate::repository::observe_session_catalog_report(
            untrusted_transcript.to_str(),
            untrusted_session,
            "fixture-untrusted",
            None,
        )
        .unwrap();
        let allowed = session_slice_allowed(
            &writer,
            Some(&untrusted_report),
            &current,
            repo,
            &slices[0].source_observation_refs,
            [9; 32],
        )
        .await
        .unwrap();
        assert!(!allowed);

        let mut next_rows = rows;
        next_rows.extend(committed.rows);
        // Mark session final by adding close_watermark on a final assistant message.
        next_rows.extend(receipt_and_surface(
            session_id,
            source,
            10,
            20,
            Some(repo),
            Some(wt),
            ObservationRole::Message,
            None,
            r#"{"type":"event_msg","payload":{"type":"agent_message","message":"Checkpoint resume verified."}}"#,
            true,
            Some(10),
        ));
        let after = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 20,
            rows: next_rows,
        })
        .unwrap();
        let tail_buffer = derive_session_buffer(&after, None, session_id, &cfg)
            .unwrap()
            .expect("tail buffer expected");
        assert!(tail_buffer.is_final);
        assert_eq!(tail_buffer.items.len(), 2); // Only seq 9 + seq 10!
        assert_eq!(tail_buffer.boundary_messages.len(), 2);

        let final_decision = deterministic_boundary_decision(&tail_buffer, &cfg);
        let final_slices = apply_cuts(&tail_buffer, &final_decision).unwrap();
        let (final_cmd, final_episodes) = build_session_episodes_command(
            &after,
            &tail_buffer,
            &final_slices,
            200_000,
            [9; 32],
            KIND,
        )
        .unwrap();
        // Existing 1:1 Task & Workstream reused -> only 1 WorkEpisodeRecorded event!
        assert_eq!(final_cmd.events().len(), 1);
        assert_eq!(final_episodes[0].task_id, episodes[0].task_id);
        assert_eq!(final_episodes[0].workstream_id, episodes[0].workstream_id);
        assert_eq!(final_episodes[0].source_observation_refs.len(), 2);
        writer.commit(final_cmd, 200_000).await.unwrap();
        writer.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn deterministic_fallback_closes_on_final_or_max_buffer_and_waits_otherwise() {
        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let cfg = SessionSegmentationConfig {
            batch_messages: 4,
            max_buffer_messages: 8,
            ..Default::default()
        };
        let mut rows = Vec::new();
        for seq in 1..=3 {
            rows.extend(receipt_and_surface(
                "sess-fallback",
                "session-rollout:sess-fallback:sess-fallback",
                seq,
                seq,
                Some(repo),
                Some(wt),
                ObservationRole::Message,
                None,
                &format!("turn {seq}"),
                true,
                None,
            ));
        }
        let current = CurrentFacts::try_from(ProjectionSnapshot { frontier: 3, rows }).unwrap();
        let buffer = derive_session_buffer(&current, None, "sess-fallback", &cfg)
            .unwrap()
            .unwrap();
        assert!(
            deterministic_boundary_decision(&buffer, &cfg)
                .segments
                .is_empty()
        );

        let mut final_buf = buffer.clone();
        final_buf.is_final = true;
        let final_dec = deterministic_boundary_decision(&final_buf, &cfg);
        assert_eq!(final_dec.segments.len(), 1);
        assert_eq!(final_dec.segments[0].phase_kind, PhaseKind::Unknown);
        assert_eq!(final_dec.tail_start_msg_idx, 3);

        let mut full_buf = buffer;
        full_buf.total_uncut_messages = 8;
        let full_dec = deterministic_boundary_decision(&full_buf, &cfg);
        assert_eq!(full_dec.segments.len(), 1);
        assert_eq!(full_dec.tail_start_msg_idx, 3);
    }

    #[test]
    fn unapproved_untrusted_and_unassigned_sessions_fail_closed() {
        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let cfg = SessionSegmentationConfig::default();

        // Missing repository/worktree attribution fails closed.
        let unassigned_rows = receipt_and_surface(
            "sess-unassigned",
            "session-rollout:sess-unassigned:sess-unassigned",
            1,
            1,
            None,
            None,
            ObservationRole::Message,
            None,
            "unattributed message",
            true,
            Some(1),
        );
        let unassigned = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 1,
            rows: unassigned_rows,
        })
        .unwrap();
        assert!(
            derive_session_buffer(&unassigned, None, "sess-unassigned", &cfg)
                .unwrap()
                .is_none()
        );

        // BlockedUnapproved / BlockedUntrusted / Revoked catalog entries fail closed.
        for (body_state, decision, resolution_kind, catalog_repo, catalog_wt) in [
            (
                SessionBodyState::BlockedUnapproved,
                None,
                WorkspaceResolutionKind::NonRepository,
                None,
                None,
            ),
            (
                SessionBodyState::BlockedUntrusted,
                None,
                WorkspaceResolutionKind::Repository,
                Some(repo),
                Some(wt),
            ),
            (
                SessionBodyState::NotImported,
                Some(SessionAccessDecision::Revoked),
                WorkspaceResolutionKind::NonRepository,
                None,
                None,
            ),
        ] {
            let sid = "sess-blocked";
            let src = "session-rollout:sess-blocked:019d0000-0000-7000-8000-000000000001";
            let mut rows = receipt_and_surface(
                sid,
                src,
                1,
                1,
                Some(repo),
                Some(wt),
                ObservationRole::Message,
                None,
                "sensitive message",
                true,
                Some(1),
            );
            let catalog = SessionImportCurrent {
                session_id: sid.into(),
                source_instance_id: Some(src.into()),
                revision: 1,
                source_event_seq: 1,
                body_state,
                access_decision: decision,
                metadata: SessionMetadata {
                    source_path: "/tmp/rollout.jsonl".into(),
                    source_format: "codex_session_jsonl".into(),
                    started_at_us: Some(1),
                    ended_at_us: Some(1),
                    host: None,
                    model_profile: None,
                    title: None,
                    is_subagent: false,
                    source_missing: false,
                    workspace_hint: Some("/tmp/repo".into()),
                    repository_hint: None,
                    worktree_hint: None,
                    workspace_resolution_kind: resolution_kind,
                    resolved_repository_instance_id: catalog_repo,
                    resolved_worktree_instance_id: catalog_wt,
                    repository_read_restrictions: None,
                    prospective_origin: None,
                    file_size: 64,
                    file_mtime_us: 1,
                    source_fingerprint: "b".repeat(64),
                    source_revision: SourceRevision::parse("rev-1").unwrap(),
                    parser_version: 2,
                    metadata_state: MetadataState::Discovered,
                },
            };
            rows.push(evertrace_store::session_import::current_row(&catalog, 1).unwrap());
            let current = CurrentFacts::try_from(ProjectionSnapshot { frontier: 1, rows }).unwrap();
            assert!(
                derive_session_buffer(&current, None, sid, &cfg)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn distinct_sessions_get_strictly_isolated_provisional_containers() {
        let t1 = deterministic_session_task_id("session-alpha").unwrap();
        let t1_again = deterministic_session_task_id("session-alpha").unwrap();
        let t2 = deterministic_session_task_id("session-beta").unwrap();
        let w1 = deterministic_session_workstream_id("session-alpha").unwrap();
        let w2 = deterministic_session_workstream_id("session-beta").unwrap();
        assert_eq!(t1, t1_again);
        assert_ne!(t1, t2);
        assert_ne!(w1, w2);
    }

    #[test]
    fn covered_empty_batch_schedules_quiet_wake_and_plans_quiet_window_fallback() {
        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let sid = "sess-batch-empty";
        let src = "session-rollout:sess-batch-empty:sess-batch-empty";
        let cfg = SessionSegmentationConfig {
            batch_messages: 4,
            quiet_window: evertrace_domain::config::DurationValue::from_seconds(180).unwrap(),
            ..Default::default()
        };
        let config_hash = [7_u8; 32];
        let mut rows = Vec::new();
        for idx in 1_u64..=4 {
            rows.extend(receipt_and_surface(
                sid,
                src,
                idx,
                idx,
                Some(repo),
                Some(wt),
                ObservationRole::Message,
                None,
                &format!("ongoing work message {idx}"),
                true,
                None,
            ));
        }
        let current = CurrentFacts::try_from(ProjectionSnapshot { frontier: 4, rows }).unwrap();
        let candidates = session_candidates(&current, None, &cfg).unwrap();
        assert_eq!(candidates.len(), 1);
        let buffer = &candidates[0];
        let first_obs = buffer.items[0].obs_id;
        let generation = buffer.max_journal_seq().max(1);
        assert!(!buffer.is_final);
        assert_eq!(buffer.latest_recorded_at_us, 4_000);

        let batch_job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: job_idempotency_key(
                sid,
                first_obs,
                SessionTriggerKind::BatchThreshold,
            ),
            target_revision: sid.to_owned(),
            target_watermark: buffer.max_journal_seq(),
            target_generation: generation,
            kind: KIND.to_owned(),
            algorithm_revision: KIND.to_owned(),
            model_id: Some("test-model".to_owned()),
            priority: 8,
            state: JobStatus::Succeeded,
            attempt: 1,
            backoff_until_us: None,
            config_hash,
            budget: session_segmentation_budget(
                &LlmConfig::default(),
                Duration::from_secs(60),
                true,
            )
            .unwrap(),
            terminal: None,
            lease_until_us: None,
        };
        let view_after_batch = RuntimeSchedulerView {
            frontier: 4,
            jobs: vec![batch_job.clone()],
            dirty: Vec::new(),
            outbox: Vec::new(),
        };
        let (_, _, covered_after_batch) = covered_session_jobs(&view_after_batch, config_hash, 0);

        // Before quiet_window elapses: BatchThreshold is covered, QuietWindow not yet due -> must schedule wake timer!
        let before_quiet = 4_000 + 60_000_000;
        assert_eq!(
            select_trigger_for_buffer(buffer, &cfg, before_quiet, &covered_after_batch),
            None
        );
        assert_eq!(
            next_quiet_wake_delay(
                &current,
                &view_after_batch,
                None,
                &cfg,
                config_hash,
                before_quiet
            )
            .unwrap(),
            Some(Duration::from_secs(120))
        );

        // Once quiet_window elapses: must fall back to QuietWindow and no longer report a positive wake delay.
        let after_quiet = 4_000 + 180_000_000;
        assert_eq!(
            select_trigger_for_buffer(buffer, &cfg, after_quiet, &covered_after_batch),
            Some(SessionTriggerKind::QuietWindow)
        );
        assert_eq!(
            next_quiet_wake_delay(
                &current,
                &view_after_batch,
                None,
                &cfg,
                config_hash,
                after_quiet
            )
            .unwrap(),
            None
        );

        // Once QuietWindow is also covered at the same generation: neither trigger nor wake delay fires.
        let quiet_job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: job_idempotency_key(sid, first_obs, SessionTriggerKind::QuietWindow),
            ..batch_job
        };
        let view_after_quiet = RuntimeSchedulerView {
            frontier: 4,
            jobs: vec![view_after_batch.jobs[0].clone(), quiet_job],
            dirty: Vec::new(),
            outbox: Vec::new(),
        };
        let (_, _, covered_after_quiet) = covered_session_jobs(&view_after_quiet, config_hash, 0);
        assert_eq!(
            select_trigger_for_buffer(buffer, &cfg, after_quiet, &covered_after_quiet),
            None
        );
        assert_eq!(
            next_quiet_wake_delay(
                &current,
                &view_after_quiet,
                None,
                &cfg,
                config_hash,
                before_quiet
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn unassigned_prefix_does_not_block_scoped_suffix_and_cross_repo_still_fails_closed() {
        let repo_a = RepositoryId::new_v7();
        let wt_a = WorktreeId::new_v7();
        let repo_b = RepositoryId::new_v7();
        let wt_b = WorktreeId::new_v7();
        let sid = "sess-unassigned-prefix";
        let src = "session-rollout:sess-unassigned-prefix:sess-unassigned-prefix";
        let cfg = SessionSegmentationConfig::default();

        let mut rows = Vec::new();
        // Historical unassigned prefix (repository_id = None, worktree_id = None).
        rows.extend(receipt_and_surface(
            sid,
            src,
            1,
            1,
            None,
            None,
            ObservationRole::Message,
            None,
            "unassigned historical prefix message",
            true,
            None,
        ));
        // Repository-scoped suffix.
        rows.extend(receipt_and_surface(
            sid,
            src,
            2,
            2,
            Some(repo_a),
            Some(wt_a),
            ObservationRole::Message,
            None,
            "scoped work message in repo A",
            true,
            Some(2),
        ));
        let current = CurrentFacts::try_from(ProjectionSnapshot { frontier: 2, rows }).unwrap();
        let buffer = derive_session_buffer(&current, None, sid, &cfg)
            .unwrap()
            .expect("scoped suffix must still produce a buffer");
        assert_eq!(buffer.repository_id, repo_a);
        assert_eq!(buffer.worktree_id, wt_a);
        assert_eq!(buffer.items.len(), 1);
        assert_eq!(buffer.items[0].source_sequence, 2);
        assert!(buffer.is_final);

        // Two distinct assigned repositories in one session still fail closed.
        let mut mixed_rows = Vec::new();
        mixed_rows.extend(receipt_and_surface(
            sid,
            src,
            1,
            1,
            Some(repo_a),
            Some(wt_a),
            ObservationRole::Message,
            None,
            "message in repo A",
            true,
            None,
        ));
        mixed_rows.extend(receipt_and_surface(
            sid,
            src,
            2,
            2,
            Some(repo_b),
            Some(wt_b),
            ObservationRole::Message,
            None,
            "message in repo B",
            true,
            Some(2),
        ));
        let mixed = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 2,
            rows: mixed_rows,
        })
        .unwrap();
        assert!(
            derive_session_buffer(&mixed, None, sid, &cfg)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn tool_only_final_remainder_flushes_deterministically_on_session_close() {
        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let sid = "sess-tool-remainder";
        let src = "session-rollout:sess-tool-remainder:sess-tool-remainder";
        let cfg = SessionSegmentationConfig::default();

        // Ongoing session with only a tool result waits (returns None).
        let open_rows = receipt_and_surface(
            sid,
            src,
            5,
            5,
            Some(repo),
            Some(wt),
            ObservationRole::Result,
            None,
            "cargo test ok: 12 passed",
            true,
            None,
        );
        let open_current = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 5,
            rows: open_rows,
        })
        .unwrap();
        assert!(
            derive_session_buffer(&open_current, None, sid, &cfg)
                .unwrap()
                .is_none()
        );

        // Once the session closes, the tool-only remainder flushes deterministically.
        let closed_rows = receipt_and_surface(
            sid,
            src,
            5,
            5,
            Some(repo),
            Some(wt),
            ObservationRole::Result,
            None,
            "cargo test ok: 12 passed",
            true,
            Some(5),
        );
        let closed_current = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 5,
            rows: closed_rows,
        })
        .unwrap();
        let buffer = derive_session_buffer(&closed_current, None, sid, &cfg)
            .unwrap()
            .expect("closed tool-only remainder must produce a final buffer");
        assert!(buffer.is_final);
        assert!(buffer.boundary_messages.is_empty());
        assert_eq!(buffer.items.len(), 1);
        assert_eq!(
            session_trigger_kind(&buffer, &cfg, 10_000),
            Some(SessionTriggerKind::FinalFlush)
        );
        assert!(buffer_forces_deterministic_fallback(&buffer, &cfg));
        let decision = deterministic_boundary_decision(&buffer, &cfg);
        assert!(decision.segments.is_empty());
        let slices = apply_cuts(&buffer, &decision).unwrap();
        assert_eq!(slices.len(), 1);
        assert_eq!(slices[0].phase_label, "session-tool-remainder");
        assert_eq!(
            slices[0].source_observation_refs,
            vec![buffer.items[0].obs_id]
        );
    }

    #[test]
    fn deferred_llm_job_blocks_open_session_but_allows_forced_final_or_capped_bypass() {
        let sid = "sess-deferred-bypass";
        let config_hash = [9_u8; 32];
        let now_us = 10_000_000;
        let deferred_job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!(
                "{KIND}:{sid}:{}:batch",
                SourceObservationId::from_digest([1_u8; 32])
            ),
            target_revision: sid.to_owned(),
            target_watermark: 12,
            target_generation: 12,
            kind: KIND.to_owned(),
            algorithm_revision: KIND.to_owned(),
            model_id: Some("test-model".to_owned()),
            priority: 8,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: Some(now_us + 86_400_000_000),
            config_hash,
            budget: session_segmentation_budget(
                &LlmConfig::default(),
                Duration::from_secs(60),
                true,
            )
            .unwrap(),
            terminal: None,
            lease_until_us: None,
        };
        let view = RuntimeSchedulerView {
            frontier: 12,
            jobs: vec![deferred_job],
            dirty: Vec::new(),
            outbox: Vec::new(),
        };
        let (active, deferred, _) = covered_session_jobs(&view, config_hash, now_us);
        assert!(!active.contains(sid));
        assert!(deferred.contains(sid));

        // Once the backoff expires, the queued job counts as active again.
        let (active_after, deferred_after, _) =
            covered_session_jobs(&view, config_hash, now_us + 86_400_000_000);
        assert!(active_after.contains(sid));
        assert!(!deferred_after.contains(sid));
    }

    #[test]
    fn source_keyed_import_job_blocks_imported_and_idle() {
        let sid = "sess-multi-rollout-import";
        let rollout1 = format!("session-rollout:{sid}:rollout-1");
        let rollout2 = format!("session-rollout:{sid}:rollout-2");
        let mut sessions = BTreeMap::new();
        sessions.insert(
            rollout1.clone(),
            evertrace_store::SessionImportCurrent {
                session_id: sid.to_owned(),
                source_instance_id: Some(rollout1.clone()),
                revision: 1,
                source_event_seq: 1,
                body_state: SessionBodyState::Imported,
                access_decision: Some(SessionAccessDecision::Approved),
                metadata: evertrace_store::SessionMetadata {
                    source_path: "/tmp/rollout-1.jsonl".into(),
                    source_format: "codex_session_jsonl".into(),
                    started_at_us: Some(1_000),
                    ended_at_us: Some(2_000),
                    host: None,
                    model_profile: None,
                    title: None,
                    is_subagent: false,
                    source_missing: false,
                    workspace_hint: Some("/tmp/repo".into()),
                    repository_hint: None,
                    worktree_hint: None,
                    workspace_resolution_kind: evertrace_store::WorkspaceResolutionKind::Repository,
                    resolved_repository_instance_id: None,
                    resolved_worktree_instance_id: None,
                    repository_read_restrictions: None,
                    prospective_origin: None,
                    file_size: 100,
                    file_mtime_us: 2_000,
                    source_fingerprint: "b".repeat(64),
                    source_revision: SourceRevision::parse("rev-1").unwrap(),
                    parser_version: 2,
                    metadata_state: evertrace_store::MetadataState::Discovered,
                },
            },
        );
        let view = SessionImportCurrentView {
            frontier: 10,
            sessions,
        };
        let active_job = DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!("session_import:{rollout2}"),
            target_revision: rollout2.clone(),
            target_watermark: 1,
            target_generation: 1,
            kind: "session_import_v1".into(),
            algorithm_revision: "session_import_v1".into(),
            model_id: None,
            priority: 1,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1; 32],
            budget: JobBudget {
                max_items: 1,
                max_bytes: None,
                max_input_tokens: None,
                max_output_tokens: None,
                max_calls: None,
                max_wall_time_ms: 5_000,
            },
            terminal: None,
            lease_until_us: None,
        };
        let jobs_active = RuntimeSchedulerView {
            frontier: 10,
            jobs: vec![active_job],
            dirty: Vec::new(),
            outbox: Vec::new(),
        };
        let gate_active = session_import_gate_from_views(&view, &jobs_active, sid);
        assert!(!gate_active.rejected);
        assert!(
            !gate_active.imported_and_idle,
            "active source-keyed rollout import must prevent premature FinalFlush"
        );

        let jobs_idle = RuntimeSchedulerView {
            frontier: 10,
            jobs: Vec::new(),
            dirty: Vec::new(),
            outbox: Vec::new(),
        };
        let gate_idle = session_import_gate_from_views(&view, &jobs_idle, sid);
        assert!(!gate_idle.rejected);
        assert!(gate_idle.imported_and_idle);
    }

    #[test]
    fn multi_rollout_buffer_orders_chronologically_without_comparing_source_local_offsets() {
        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let sid = "sess-multi-rollout-order";
        let src1 = format!("session-rollout:{sid}:rollout-early");
        let src2 = format!("session-rollout:{sid}:rollout-late");
        let cfg = SessionSegmentationConfig::default();

        // Rollout 1 happened earlier (seq=1,2 -> event_time=1000,2000) with LARGE byte offsets (5000, 9000).
        // Rollout 2 happened later (seq=3,4 -> event_time=3000,4000) with TINY byte offsets (50, 120).
        let mut rows = Vec::new();
        rows.extend(receipt_and_surface(
            sid,
            &src1,
            5_000,
            1,
            Some(repo),
            Some(wt),
            ObservationRole::Message,
            None,
            "early rollout message 1",
            true,
            None,
        ));
        rows.extend(receipt_and_surface(
            sid,
            &src1,
            9_000,
            2,
            Some(repo),
            Some(wt),
            ObservationRole::Message,
            None,
            "early rollout message 2",
            true,
            None,
        ));
        rows.extend(receipt_and_surface(
            sid,
            &src2,
            50,
            3,
            Some(repo),
            Some(wt),
            ObservationRole::Message,
            None,
            "late rollout message 3",
            true,
            None,
        ));
        rows.extend(receipt_and_surface(
            sid,
            &src2,
            120,
            4,
            Some(repo),
            Some(wt),
            ObservationRole::Message,
            None,
            "late rollout message 4",
            true,
            Some(120),
        ));
        let current = CurrentFacts::try_from(ProjectionSnapshot { frontier: 4, rows }).unwrap();
        let buffer = derive_session_buffer(&current, None, sid, &cfg)
            .unwrap()
            .expect("multi-rollout session must produce a buffer");
        let texts = buffer
            .boundary_messages
            .iter()
            .map(|m| m.text.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            texts,
            vec![
                "early rollout message 1",
                "early rollout message 2",
                "late rollout message 3",
                "late rollout message 4",
            ]
        );
    }

    #[test]
    fn pi_receipt_content_filters_thinking_excluded_bash_and_formats_synthesis_text() {
        let current = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 1,
            rows: Vec::new(),
        })
        .unwrap();
        let make_pi_receipt = |seq: u64,
                               role: ObservationRole,
                               unsupported: Option<UnsupportedRecordClassification>,
                               payload: &str| {
            let src = SourceInstanceId::parse("session-pi:pi-parse-test").unwrap();
            let rev = SourceRevision::parse("rev-pi-1").unwrap();
            let rec_id = SourceRecordIdentity::parse(format!("bytes:{seq}-{}", seq + 1)).unwrap();
            let obs_id =
                evertrace_domain::evidence::source_observation_id(&src, &rev, &rec_id).unwrap();
            let receipt_id =
                evertrace_domain::evidence::source_receipt_id(&src, &rev, &rec_id).unwrap();
            SourceReceipt {
                source_receipt_id: receipt_id,
                source_observation_id: obs_id,
                source_instance_id: src,
                source_kind: EvidenceSourceKind::PiSessionJsonl,
                identity_domain: evertrace_pi::PI_IDENTITY_DOMAIN.into(),
                source_ref: "session:pi-parse-test".into(),
                source_session_ref: "pi-parse-test".into(),
                source_revision: rev,
                source_record_identity: rec_id,
                identity_strength: IdentityStrength::StableSourceSequence,
                source_sequence: seq + 1,
                source_sequence_origin: Some(0),
                task_id: None,
                repository_instance_id: None,
                worktree_instance_id: None,
                source_byte_range: Some(EvidenceByteRange {
                    start: seq,
                    end: seq + 1,
                }),
                spool_byte_range: EvidenceByteRange {
                    start: seq,
                    end: seq + 1,
                },
                source_revision_mode: SourceRevisionMode::Append,
                previous_source_revision: None,
                close_watermark: None,
                observation_role: role,
                unsupported_record_classification: unsupported,
                capture_completeness: if unsupported.is_some() {
                    CaptureCompleteness::Partial
                } else {
                    CaptureCompleteness::Complete
                },
                archive_mode: SourceArchiveMode::Exact,
                cas_ref: "a".repeat(64),
                protected_length: payload.len() as u64,
                protected_presentation: Some(ProtectedPresentation::Inline {
                    text: payload.to_owned(),
                }),
                original_length: payload.len() as u64,
                protected_secret_digest: None,
                redaction_spans: Vec::new(),
                adapter_revision: 1,
                adapter_manifest_ref: "pi-session-import-v1".into(),
                eligible_event_manifest_ref: "pi-session-import-events-v1".into(),
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
                protection_key_generation: 1,
                event_time_us: 1_000,
                recorded_at_us: 1_000,
                event_time_provenance: None,
                lifecycle: None,
            }
        };

        let mixed_assistant = make_pi_receipt(
            1,
            ObservationRole::Message,
            None,
            concat!(
                r#"{"type":"message","id":"m1","message":{"role":"assistant","content":["#,
                r#"{"type":"thinking","thinking":"SECRET_THOUGHT"},"#,
                r#"{"type":"text","text":"Visible answer"},"#,
                r#"{"type":"toolCall","id":"c1","name":"read","arguments":{"path":"src/lib.rs"}}"#,
                r#"]}}"#,
            ),
        );
        let (is_msg, synth) = extract_synthesis_text(&current, None, &mixed_assistant).unwrap();
        assert!(is_msg);
        assert!(!synth.contains("SECRET_THOUGHT"));
        assert!(synth.contains("[assistant] Visible answer"));
        assert!(synth.contains(r#"[tool_call:read] {"path":"src/lib.rs"}"#));

        let thinking_only = make_pi_receipt(
            2,
            ObservationRole::Other,
            Some(UnsupportedRecordClassification::Reasoning),
            concat!(
                r#"{"type":"message","id":"m2","message":{"role":"assistant","content":["#,
                r#"{"type":"thinking","thinking":"ONLY_THOUGHT"}]}}"#,
            ),
        );
        assert!(parse_receipt_content(&current, None, &thinking_only, false).is_none());
        assert!(extract_synthesis_text(&current, None, &thinking_only).is_none());

        let excluded_bash = make_pi_receipt(
            3,
            ObservationRole::Result,
            None,
            concat!(
                r#"{"type":"message","id":"m3","message":{"role":"bashExecution","#,
                r#""command":"secret-cmd","output":"PRIVATE","exitCode":0,"#,
                r#""excludeFromContext":true}}"#,
            ),
        );
        assert!(parse_receipt_content(&current, None, &excluded_bash, false).is_none());
        assert!(extract_synthesis_text(&current, None, &excluded_bash).is_none());

        let included_bash = make_pi_receipt(
            4,
            ObservationRole::Result,
            None,
            concat!(
                r#"{"type":"message","id":"m4","message":{"role":"bashExecution","#,
                r#""command":"cargo test","output":"ok","exitCode":0,"#,
                r#""excludeFromContext":false}}"#,
            ),
        );
        let (is_msg, bash_synth) = extract_synthesis_text(&current, None, &included_bash).unwrap();
        assert!(!is_msg);
        assert_eq!(bash_synth, "[bash exit=0] $ cargo test\nok");

        let branch_summary = make_pi_receipt(
            5,
            ObservationRole::Other,
            None,
            r#"{"type":"branch_summary","id":"b1","summary":"Dropped prototype approach"}"#,
        );
        let (is_msg, branch_synth) =
            extract_synthesis_text(&current, None, &branch_summary).unwrap();
        assert!(!is_msg);
        assert_eq!(
            branch_synth,
            "[branch_abandoned] Dropped prototype approach"
        );

        let custom_msg = make_pi_receipt(
            6,
            ObservationRole::Other,
            None,
            r#"{"type":"custom_message","id":"cm1","customType":"ext","content":"Injected note"}"#,
        );
        let (is_msg, custom_synth) = extract_synthesis_text(&current, None, &custom_msg).unwrap();
        assert!(!is_msg);
        assert_eq!(custom_synth, "[context] Injected note");
    }

    #[test]
    fn capped_final_window_preserves_rolling_tail_and_prevents_deadlock() {
        let sid = "sess-capped-tail";
        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let src = "session-rollout:capped-tail:1";
        let cfg = SessionSegmentationConfig {
            batch_messages: 4,
            max_buffer_messages: 8,
            ..SessionSegmentationConfig::default()
        };
        let mut rows = Vec::new();
        for seq in 1..=10_u64 {
            let ptype = if seq % 2 == 1 {
                "user_message"
            } else {
                "agent_message"
            };
            let text = format!(
                r#"{{"type":"event_msg","payload":{{"type":"{ptype}","message":"turn {seq} work context"}}}}"#
            );
            let close = (seq == 10).then_some(seq);
            rows.extend(receipt_and_surface(
                sid,
                src,
                seq,
                seq,
                Some(repo),
                Some(wt),
                ObservationRole::Message,
                None,
                &text,
                true,
                close,
            ));
        }
        let current = CurrentFacts::try_from(ProjectionSnapshot { frontier: 10, rows }).unwrap();
        let buffer = derive_session_buffer(&current, None, sid, &cfg)
            .unwrap()
            .expect("capped buffer");
        assert!(buffer.is_final);
        assert!(buffer.window_truncated_by_cap);
        assert_eq!(buffer.boundary_messages.len(), 8);

        // Non-last window must pass is_final=false so unfinished trailing turns roll over.
        let llm_input = boundary_input_for_buffer(&buffer);
        assert!(!llm_input.is_final);

        let partial_decision = SessionBoundaryDecision {
            segments: vec![SessionBoundarySegment {
                end_msg_idx: 6,
                phase_kind: PhaseKind::Implement,
                phase_label: "First cohesive task".into(),
                local_goal: "Complete first task and leave trailing turns in tail".into(),
            }],
            tail_start_msg_idx: 6,
        };
        let slices = apply_cuts(&buffer, &partial_decision).unwrap();
        assert_eq!(slices.len(), 1);
        assert_eq!(slices[0].source_observation_refs.len(), 6);

        // If the model returns segments=[] on a capped window, progress guard must advance.
        let empty_decision = SessionBoundaryDecision {
            segments: Vec::new(),
            tail_start_msg_idx: 0,
        };
        let guarded = ensure_capped_progress(&buffer, empty_decision, &cfg);
        assert_eq!(guarded.segments.len(), 1);
        assert_eq!(guarded.segments[0].end_msg_idx, 6);
        assert_eq!(guarded.tail_start_msg_idx, 6);
        let guarded_slices = apply_cuts(&buffer, &guarded).unwrap();
        assert_eq!(guarded_slices[0].source_observation_refs.len(), 6);
    }

    #[test]
    fn boundary_window_byte_cap_truncates_dense_messages_and_preserves_rolling_tail() {
        let sid = "sess-dense-bytes";
        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let src = "session-rollout:dense-bytes:1";
        let cfg = SessionSegmentationConfig {
            batch_messages: 64,
            max_buffer_messages: 128,
            ..SessionSegmentationConfig::default()
        };
        let long_body = "x".repeat(1200);
        let mut rows = Vec::new();
        for seq in 1..=120_u64 {
            let text = format!(
                r#"{{"type":"event_msg","payload":{{"type":"user_message","message":"m{seq} {long_body}"}}}}"#
            );
            let close = (seq == 120).then_some(seq);
            rows.extend(receipt_and_surface(
                sid,
                src,
                seq,
                seq,
                Some(repo),
                Some(wt),
                ObservationRole::Message,
                None,
                &text,
                true,
                close,
            ));
        }
        let current = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 120,
            rows,
        })
        .unwrap();
        let buffer = derive_session_buffer(&current, None, sid, &cfg)
            .unwrap()
            .expect("dense buffer");
        assert!(buffer.is_final);
        assert!(buffer.window_truncated_by_cap);
        assert!(buffer.boundary_messages.len() < 120);
        assert!(buffer.boundary_messages.len() >= 80);
        let llm_input = boundary_input_for_buffer(&buffer);
        assert!(!llm_input.is_final);
        let encoded = serde_json::to_string(&llm_input).unwrap();
        assert!(encoded.len() < crate::provider::PROVIDER_REQUEST_MAX_BYTES - 16 * 1024);
    }

    #[test]
    fn agy_receipt_parsing_normalizes_user_input_excludes_thinking_and_formats_tools() {
        let current = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 0,
            rows: Vec::new(),
        })
        .unwrap();
        let make_agy_receipt = |seq: u64,
                                role: ObservationRole,
                                unsupported: Option<UnsupportedRecordClassification>,
                                payload: &str| {
            let src = SourceInstanceId::parse("session-agy:agy-parse-test").unwrap();
            let rev = SourceRevision::parse("rev-agy-1").unwrap();
            let rec_id = SourceRecordIdentity::parse(format!("bytes:{seq}-{}", seq + 1)).unwrap();
            let obs_id =
                evertrace_domain::evidence::source_observation_id(&src, &rev, &rec_id).unwrap();
            let receipt_id =
                evertrace_domain::evidence::source_receipt_id(&src, &rev, &rec_id).unwrap();
            SourceReceipt {
                source_receipt_id: receipt_id,
                source_observation_id: obs_id,
                source_instance_id: src,
                source_kind: EvidenceSourceKind::AgySessionJsonl,
                identity_domain: evertrace_agy::AGY_IDENTITY_DOMAIN.into(),
                source_ref: "session:agy-parse-test".into(),
                source_session_ref: "agy-parse-test".into(),
                source_revision: rev,
                source_record_identity: rec_id,
                identity_strength: IdentityStrength::StableSourceSequence,
                source_sequence: seq + 1,
                source_sequence_origin: Some(0),
                task_id: None,
                repository_instance_id: None,
                worktree_instance_id: None,
                source_byte_range: Some(EvidenceByteRange {
                    start: seq,
                    end: seq + 1,
                }),
                spool_byte_range: EvidenceByteRange {
                    start: seq,
                    end: seq + 1,
                },
                source_revision_mode: SourceRevisionMode::Append,
                previous_source_revision: None,
                close_watermark: None,
                observation_role: role,
                unsupported_record_classification: unsupported,
                capture_completeness: if unsupported.is_some() {
                    CaptureCompleteness::Partial
                } else {
                    CaptureCompleteness::Complete
                },
                archive_mode: SourceArchiveMode::Exact,
                cas_ref: "a".repeat(64),
                protected_length: payload.len() as u64,
                protected_presentation: Some(ProtectedPresentation::Inline {
                    text: payload.to_owned(),
                }),
                original_length: payload.len() as u64,
                protected_secret_digest: None,
                redaction_spans: Vec::new(),
                adapter_revision: 1,
                adapter_manifest_ref: "agy-session-import-v1".into(),
                eligible_event_manifest_ref: "agy-session-import-events-v1".into(),
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
                protection_key_generation: 1,
                event_time_us: 1_000,
                recorded_at_us: 1_000,
                event_time_provenance: None,
                lifecycle: None,
            }
        };

        let user = make_agy_receipt(
            1,
            ObservationRole::Message,
            None,
            concat!(
                r#"{"type":"USER_INPUT","content":"<USER_REQUEST>\nFix AGY parser\n</USER_REQUEST>\n"#,
                r#"<ADDITIONAL_METADATA>\nLocal time: now\n</ADDITIONAL_METADATA>"}"#
            ),
        );
        let (is_msg, user_text) = extract_synthesis_text(&current, None, &user).unwrap();
        assert!(is_msg);
        assert_eq!(user_text, "[user] Fix AGY parser");

        let planner = make_agy_receipt(
            2,
            ObservationRole::Message,
            None,
            concat!(
                r#"{"type":"PLANNER_RESPONSE","thinking":"HIDDEN_THOUGHT","#,
                r#""content":"Checking files","tool_calls":[{"name":"read_file","args":{"Path":"a.rs"}}]}"#
            ),
        );
        let (is_msg, synth) = extract_synthesis_text(&current, None, &planner).unwrap();
        assert!(is_msg);
        assert!(!synth.contains("HIDDEN_THOUGHT"));
        assert!(synth.contains("[assistant] Checking files"));
        assert!(synth.contains(r#"[tool_call:read_file] {"Path":"a.rs"}"#));

        let tool_only = make_agy_receipt(
            3,
            ObservationRole::Intent,
            None,
            r#"{"type":"PLANNER_RESPONSE","thinking":"HIDDEN","tool_calls":[{"name":"run_command","args":{"CommandLine":"ls"}}]}"#,
        );
        let (is_msg, tool_synth) = extract_synthesis_text(&current, None, &tool_only).unwrap();
        assert!(!is_msg);
        assert!(!tool_synth.contains("HIDDEN"));
        assert!(tool_synth.contains(r#"[tool_call:run_command] {"CommandLine":"ls"}"#));

        let thinking_only = make_agy_receipt(
            4,
            ObservationRole::Other,
            Some(UnsupportedRecordClassification::Reasoning),
            r#"{"type":"PLANNER_RESPONSE","thinking":"ONLY_THOUGHT"}"#,
        );
        assert!(extract_synthesis_text(&current, None, &thinking_only).is_none());

        let generic_ok = make_agy_receipt(
            5,
            ObservationRole::Result,
            None,
            concat!(
                r#"{"type":"GENERIC","content":"Created At: 2026-12-08T01:00:00Z\n"#,
                r#"Completed At: 2026-12-08T01:00:01Z\nCreated At: 2026-12-08T01:00:00Z\n"#,
                r#"Completed At: 2026-12-08T01:00:01Z\nCommand output OK"}"#
            ),
        );
        let (is_msg, ok_out) = extract_synthesis_text(&current, None, &generic_ok).unwrap();
        assert!(!is_msg);
        assert_eq!(ok_out, "[tool_output] Command output OK");

        let generic_err = make_agy_receipt(
            6,
            ObservationRole::Result,
            None,
            r#"{"type":"GENERIC","content":"Created At: 2026-12-08T01:00:00Z\nCompleted At: 2026-12-08T01:00:01Z\n","error":"exit status 1"}"#,
        );
        let (is_msg, err_out) = extract_synthesis_text(&current, None, &generic_err).unwrap();
        assert!(!is_msg);
        assert_eq!(err_out, "[tool_output:err] exit status 1");

        // E5: EvidenceSurface text is already normalized; literal <ADDITIONAL_METADATA> in content must not be stripped a second time.
        let literal_payload = r#"{"type":"USER_INPUT","content":"Keep <ADDITIONAL_METADATA>one</ADDITIONAL_METADATA> verbatim"}"#;
        let surface_user = make_agy_receipt(7, ObservationRole::Message, None, literal_payload);
        let obs_id = surface_user.source_observation_id;
        let surface = EvidenceSurface {
            source_observation_revision_ref: obs_id,
            source_role: SourceRole::Imported,
            content_trust: ContentTrust::ImportedClaim,
            instruction_authority: InstructionAuthority::None,
            task_id: None,
            repository_instance_id: None,
            worktree_instance_id: None,
            event_time_us: 1_000,
            recorded_at_us: 1_000,
            source_sequence: 8,
            capture_completeness: CaptureCompleteness::Complete,
            canonicalization_version: 1,
            span_hash: hex_hash(evidence_span_hash(obs_id, 1, literal_payload).unwrap()),
            projection_generation: 1,
            protected_text: literal_payload.to_owned(),
        };
        let with_surface = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 1,
            rows: vec![ObjectRow {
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
                task_id: None,
                workstream_id: None,
                session_id: None,
                payload_json: Some(
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(surface))
                        .canonical_json()
                        .unwrap()
                        .into(),
                ),
                source_event_seq: 1,
                projection_generation: 1,
            }],
        })
        .unwrap();
        let (is_msg, literal_out) =
            extract_synthesis_text(&with_surface, None, &surface_user).unwrap();
        assert!(is_msg);
        assert_eq!(
            literal_out,
            "[user] Keep <ADDITIONAL_METADATA>one</ADDITIONAL_METADATA> verbatim"
        );
    }

    #[test]
    fn build_session_buffer_bounded_matches_exact_on_capped_single_and_multi_stream() {
        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let cfg = SessionSegmentationConfig {
            batch_messages: 2,
            max_buffer_messages: 3,
            ..Default::default()
        };

        let assert_equiv =
            |label: &str,
             current: &CurrentFacts,
             sid: &str,
             refs: &[evertrace_store::SessionReceiptSummary]| {
                let hwm = BTreeMap::new();
                let committed = BTreeSet::new();
                let exact = build_session_buffer_exact(
                    current, None, sid, refs, true, &hwm, &committed, &cfg,
                )
                .unwrap()
                .expect("exact buffer");
                let bounded = build_session_buffer_bounded(
                    current, None, sid, refs, true, &hwm, &committed, &cfg,
                )
                .unwrap()
                .expect("bounded buffer");
                assert_eq!(exact.items, bounded.items, "{label} items");
                assert_eq!(
                    exact.boundary_messages, bounded.boundary_messages,
                    "{label} boundary_messages"
                );
                assert_eq!(
                    exact.message_positions, bounded.message_positions,
                    "{label} message_positions"
                );
                assert_eq!(
                    exact.worktree_id, bounded.worktree_id,
                    "{label} worktree_id"
                );
                assert_eq!(
                    exact.worktree_ids, bounded.worktree_ids,
                    "{label} worktree_ids"
                );
                assert_eq!(
                    exact.max_source_sequence, bounded.max_source_sequence,
                    "{label} max_source_sequence"
                );
                assert_eq!(
                    exact.latest_recorded_at_us, bounded.latest_recorded_at_us,
                    "{label} latest_recorded_at_us"
                );
                assert_eq!(exact.is_final, bounded.is_final, "{label} is_final");
                assert_eq!(
                    exact.window_truncated_by_cap, bounded.window_truncated_by_cap,
                    "{label} window_truncated_by_cap"
                );
                assert_eq!(
                    session_trigger_kind(&exact, &cfg, exact.latest_recorded_at_us + 10),
                    session_trigger_kind(&bounded, &cfg, bounded.latest_recorded_at_us + 10),
                    "{label} trigger"
                );
                bounded
            };

        // 1. Single-stream capped window (6 messages with max_buffer_messages = 3).
        let sid_single = "sess-bounded-single";
        let src_single = "session-rollout:sess-bounded-single:sess-bounded-single";
        let mut rows_single = Vec::new();
        for seq in 1..=6_u64 {
            let role_txt = if seq % 2 == 1 {
                format!(
                    r#"{{"type":"event_msg","payload":{{"type":"user_message","message":"u{seq}"}}}}"#
                )
            } else {
                format!(
                    r#"{{"type":"event_msg","payload":{{"type":"agent_message","message":"a{seq}"}}}}"#
                )
            };
            rows_single.extend(receipt_and_surface(
                sid_single,
                src_single,
                seq,
                seq,
                Some(repo),
                Some(wt),
                ObservationRole::Message,
                None,
                &role_txt,
                true,
                None,
            ));
        }
        let cur_single = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 6,
            rows: rows_single,
        })
        .unwrap();
        let rec_single = cur_single.source_receipts_for_session_segmentation(sid_single);
        let b_single = assert_equiv("single-capped", &cur_single, sid_single, &rec_single);
        assert!(b_single.window_truncated_by_cap);
        assert_eq!(b_single.boundary_messages.len(), 3);

        // 2. Multi-stream session triggers exact fallback cleanly.
        let sid_multi = "sess-bounded-multi";
        let mut rows_multi = Vec::new();
        for (idx, src) in [
            "session-rollout:sess-bounded-multi:stream-a",
            "session-rollout:sess-bounded-multi:stream-b",
        ]
        .into_iter()
        .enumerate()
        {
            let seq = (idx + 1) as u64;
            let text = format!(
                r#"{{"type":"event_msg","payload":{{"type":"user_message","message":"m{seq}"}}}}"#
            );
            rows_multi.extend(receipt_and_surface(
                sid_multi,
                src,
                seq,
                seq,
                Some(repo),
                Some(wt),
                ObservationRole::Message,
                None,
                &text,
                true,
                None,
            ));
        }
        let cur_multi = CurrentFacts::try_from(ProjectionSnapshot {
            frontier: 2,
            rows: rows_multi,
        })
        .unwrap();
        let rec_multi = cur_multi.source_receipts_for_session_segmentation(sid_multi);
        let b_multi = assert_equiv("multi-stream", &cur_multi, sid_multi, &rec_multi);
        assert!(!b_multi.window_truncated_by_cap);
        assert_eq!(b_multi.boundary_messages.len(), 2);
    }

    #[test]
    fn split_observation_chunks_prefers_user_turn_boundary_and_strips_injected_wrappers() {
        let repo = RepositoryId::new_v7();
        let wt = WorktreeId::new_v7();
        let src_inst = SourceInstanceId::parse("session-pi:s1").unwrap();
        let src_rev = SourceRevision::parse("rev-1").unwrap();
        let mk = |seq: u64, kind: SessionBufferItemKind| SessionBufferItem {
            obs_id: SourceObservationId::from_digest([seq as u8; 32]),
            source_instance_id: src_inst.clone(),
            source_revision: src_rev.clone(),
            source_sequence: seq,
            journal_seq: seq,
            event_time_us: (seq as i64) * 1000,
            recorded_at_us: (seq as i64) * 1000,
            repository_id: repo,
            worktree_id: wt,
            kind,
            is_other_role: false,
        };
        let mut items = Vec::new();
        for seq in 1..=12_u64 {
            let kind = if seq == 1 || seq == 7 {
                SessionBufferItemKind::Message {
                    role: "user",
                    text: format!("user {seq}"),
                }
            } else {
                SessionBufferItemKind::Tool
            };
            items.push(mk(seq, kind));
        }
        // cap=8 -> min_split=6, user message sits at idx=6 (seq=7) -> splits cleanly [0..6], [6..12].
        let chunks = split_observation_chunks(&items, 8);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 6);
        assert_eq!(chunks[1].len(), 6);
        assert!(matches!(
            chunks[1][0].kind,
            SessionBufferItemKind::Message { role: "user", .. }
        ));

        let wrapped = "<evertrace_memory>injected</evertrace_memory>\nFix parser\n<system-reminder>ignore</system-reminder>";
        assert_eq!(strip_injected_transport_wrappers(wrapped), "Fix parser");
        assert_eq!(
            strip_injected_transport_wrappers("<task-notification>done</task-notification>"),
            ""
        );
        // Preserves literal <ADDITIONAL_METADATA> (E5 contract).
        assert_eq!(
            strip_injected_transport_wrappers("Keep <ADDITIONAL_METADATA>x</ADDITIONAL_METADATA>"),
            "Keep <ADDITIONAL_METADATA>x</ADDITIONAL_METADATA>"
        );
    }
}
