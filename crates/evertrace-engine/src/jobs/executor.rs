use evertrace_domain::{ids::ProcedureNegativeEvidenceId, revision::RevisionId};
use evertrace_store::{
    BackupError, BackupSummary, CommitOutcome, CommittedCommand, DurableJob, JobStatus,
    JournalCommand, JournalWriter, ObjectDeletionCurrentView, ProjectionSnapshot,
    RecallCurrentContext, ReconciliationArtifactDescriptor, ReconciliationArtifactFrontier,
    ReconciliationFrontier, RuntimeSchedulerView, ScopePurgeCurrentView,
    SessionCatalogCurrentContext, SessionImportContext, SessionImportPrefixPage,
    SessionImportPrefixRequest, SessionImportSelection, SourceObservationGuard,
    SourceObservationRepositorySelector, StoreError,
    projections::{CompetingSelectionCurrentView, MarkNewAttemptCurrentView, NegativeReviewFacts},
};
use std::{
    collections::BTreeSet,
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};

use crate::ingest::CapturePurgeScope;

enum WriterRequest {
    ConfirmProcedureReturn {
        original_request: evertrace_domain::ids::RequestId,
        acknowledgement: evertrace_domain::ids::RequestId,
        returned: Vec<evertrace_domain::revision::RevisionId>,
        effective_config_hash: [u8; 32],
        stable_min_outcome_supported: u32,
        reply: oneshot::Sender<Result<(), WriterActorError>>,
    },
    MarkGc {
        runtime: Box<evertrace_capture::RuntimeSnapshot>,
        cursor: evertrace_capture::cas::CasGcCursor,
        reply: oneshot::Sender<Result<evertrace_store::optimize::GcScanPage, WriterActorError>>,
    },
    SweepGc {
        runtime: Box<evertrace_capture::RuntimeSnapshot>,
        job_id: evertrace_domain::ids::JobId,
        round: evertrace_store::optimize::GcRound,
        reply: oneshot::Sender<Result<evertrace_store::optimize::GcReport, WriterActorError>>,
    },
    Commit {
        command: JournalCommand,
        ingested_at_us: i64,
        condition: WriterCommitCondition,
        reply: oneshot::Sender<Result<CommitOutcome, WriterActorError>>,
    },
    CreateBackup {
        backup_job_id: evertrace_domain::ids::JobId,
        config_path: PathBuf,
        runtime: Box<evertrace_capture::RuntimeSnapshot>,
        reply: oneshot::Sender<Result<Result<BackupSummary, BackupError>, WriterActorError>>,
    },
    UpsertVectors {
        expected_frontier: u64,
        model: String,
        dimension: u32,
        entries: Vec<evertrace_store::vector_index::VectorUpsertEntry>,
        reply: oneshot::Sender<Result<usize, WriterActorError>>,
    },
    DeleteVectors {
        row_ids: Vec<String>,
        optimize: bool,
        reply: oneshot::Sender<Result<(), WriterActorError>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

enum WriterCommitCondition {
    None,
    Frontier(u64),
    SourceObservation(Box<SourceObservationGuard>),
}

const INTERACTIVE_LLM_QUOTA_FILE: &str = "interactive_llm_daily_usage.json";

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PersistedInteractiveLlmUsage {
    utc_day: i64,
    input_tokens: u64,
    output_tokens: u64,
    calls: u32,
    wall_time_us: u64,
}

struct InteractiveLlmDailyState {
    quota_path: PathBuf,
    utc_day: i64,
    committed: evertrace_domain::semantic::DerivationQuotaUsage,
    reserved: evertrace_domain::semantic::DerivationQuotaUsage,
}

impl InteractiveLlmDailyState {
    fn load(data_dir: &Path) -> Self {
        let quota_path = data_dir.join("runtime").join(INTERACTIVE_LLM_QUOTA_FILE);
        let mut state = Self {
            quota_path,
            utc_day: 0,
            committed: evertrace_domain::semantic::DerivationQuotaUsage::default(),
            reserved: evertrace_domain::semantic::DerivationQuotaUsage::default(),
        };
        if let Ok(meta) = std::fs::symlink_metadata(&state.quota_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && let Ok(bytes) = std::fs::read(&state.quota_path)
            && let Ok(persisted) = serde_json::from_slice::<PersistedInteractiveLlmUsage>(&bytes)
        {
            state.utc_day = persisted.utc_day;
            state.committed = evertrace_domain::semantic::DerivationQuotaUsage {
                input_tokens: persisted.input_tokens,
                output_tokens: persisted.output_tokens,
                calls: persisted.calls,
                wall_time_us: persisted.wall_time_us,
            };
        }
        state
    }

    fn sync_day(&mut self, utc_day: i64) {
        if self.utc_day != utc_day {
            self.utc_day = utc_day;
            self.committed = evertrace_domain::semantic::DerivationQuotaUsage::default();
            self.reserved = evertrace_domain::semantic::DerivationQuotaUsage::default();
        }
    }

    fn persist(&self) {
        use std::{
            io::Write as _,
            os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
        };
        let Some(parent) = self.quota_path.parent() else {
            return;
        };
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        if std::fs::symlink_metadata(&self.quota_path)
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            return;
        }
        let total = add_quota_usage(self.committed, self.reserved);
        let payload = PersistedInteractiveLlmUsage {
            utc_day: self.utc_day,
            input_tokens: total.input_tokens,
            output_tokens: total.output_tokens,
            calls: total.calls,
            wall_time_us: total.wall_time_us,
        };
        let Ok(bytes) = serde_json::to_vec(&payload) else {
            return;
        };
        let tmp_path = parent.join(format!(
            ".{INTERACTIVE_LLM_QUOTA_FILE}.{}.tmp",
            evertrace_domain::ids::CommandId::new_v7()
        ));
        let write_ok = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .and_then(|mut file| {
                file.write_all(&bytes)?;
                file.sync_all()
            })
            .is_ok();
        if write_ok {
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
            if std::fs::rename(&tmp_path, &self.quota_path).is_err() {
                let _ = std::fs::remove_file(&tmp_path);
            }
        } else {
            let _ = std::fs::remove_file(&tmp_path);
        }
    }
}

fn add_quota_usage(
    left: evertrace_domain::semantic::DerivationQuotaUsage,
    right: evertrace_domain::semantic::DerivationQuotaUsage,
) -> evertrace_domain::semantic::DerivationQuotaUsage {
    evertrace_domain::semantic::DerivationQuotaUsage {
        input_tokens: left.input_tokens.saturating_add(right.input_tokens),
        output_tokens: left.output_tokens.saturating_add(right.output_tokens),
        calls: left.calls.saturating_add(right.calls),
        wall_time_us: left.wall_time_us.saturating_add(right.wall_time_us),
    }
}

fn sub_quota_usage(
    left: evertrace_domain::semantic::DerivationQuotaUsage,
    right: evertrace_domain::semantic::DerivationQuotaUsage,
) -> evertrace_domain::semantic::DerivationQuotaUsage {
    evertrace_domain::semantic::DerivationQuotaUsage {
        input_tokens: left.input_tokens.saturating_sub(right.input_tokens),
        output_tokens: left.output_tokens.saturating_sub(right.output_tokens),
        calls: left.calls.saturating_sub(right.calls),
        wall_time_us: left.wall_time_us.saturating_sub(right.wall_time_us),
    }
}

pub(crate) struct DeepSearchLlmReservation {
    state: Arc<std::sync::Mutex<InteractiveLlmDailyState>>,
    utc_day: i64,
    reserved: evertrace_domain::semantic::DerivationQuotaUsage,
    started: std::time::Instant,
    finished: bool,
}

impl DeepSearchLlmReservation {
    pub(crate) fn finish(mut self, input_tokens: u64, output_tokens: u64, wall_time_us: u64) {
        self.settle(evertrace_domain::semantic::DerivationQuotaUsage {
            input_tokens,
            output_tokens,
            calls: 1,
            wall_time_us,
        });
        self.finished = true;
    }

    fn settle(&self, actual: evertrace_domain::semantic::DerivationQuotaUsage) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.utc_day == self.utc_day {
            guard.reserved = sub_quota_usage(guard.reserved, self.reserved);
            guard.committed = add_quota_usage(guard.committed, actual);
            guard.persist();
        }
    }
}

impl Drop for DeepSearchLlmReservation {
    fn drop(&mut self) {
        if !self.finished {
            let elapsed = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
            // Conservatively retain token reservations when actual provider usage is unavailable.
            self.settle(evertrace_domain::semantic::DerivationQuotaUsage {
                input_tokens: self.reserved.input_tokens,
                output_tokens: self.reserved.output_tokens,
                calls: 1,
                wall_time_us: elapsed,
            });
            self.finished = true;
        }
    }
}

#[derive(Clone)]
pub struct WriterHandle {
    sender: mpsc::Sender<WriterRequest>,
    readers: evertrace_store::StoreReadHandle,
    startup_ready: watch::Receiver<bool>,
    recall_frontier: watch::Sender<u64>,
    background_frontier: watch::Sender<u64>,
    interactive_llm: Arc<std::sync::Mutex<InteractiveLlmDailyState>>,
    llm_concurrency: Arc<crate::provider::ProviderConcurrency>,
    llm_admission: Arc<tokio::sync::Mutex<()>>,
}

impl WriterHandle {
    async fn readers(&self) -> Result<&evertrace_store::StoreReadHandle, WriterActorError> {
        if !*self.startup_ready.borrow() {
            let mut ready = self.startup_ready.clone();
            if ready.wait_for(|done| *done).await.is_err() {
                return Err(WriterActorError::Stopped);
            }
        }
        Ok(&self.readers)
    }

    async fn persisted_llm_daily_usage(
        &self,
        at: i64,
        frontier: u64,
        jobs: &[DurableJob],
    ) -> Result<evertrace_domain::semantic::DerivationQuotaUsage, WriterActorError> {
        let readers = self.readers().await?;
        let mut usage = super::synthesis::DailyLlmUsage::new(jobs, at);
        let mut after = 0;
        let mut bound = None;
        loop {
            let (upper, rows) = readers
                .llm_budget_page(usage.day_start_us(), after, frontier, bound)
                .await
                .map_err(map_store_error)?;
            bound = Some(upper);
            let Some(last) = rows.last() else {
                break;
            };
            after = last.seq;
            usage.extend(&rows).map_err(map_store_error)?;
        }
        Ok(usage.finish())
    }

    pub(crate) async fn llm_daily_usage(
        &self,
        at: i64,
        frontier: u64,
        jobs: &[DurableJob],
    ) -> Result<evertrace_domain::semantic::DerivationQuotaUsage, WriterActorError> {
        let persisted = self.persisted_llm_daily_usage(at, frontier, jobs).await?;
        let utc_day = at.div_euclid(86_400_000_000);
        let interactive = {
            let mut guard = self
                .interactive_llm
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.sync_day(utc_day);
            add_quota_usage(guard.committed, guard.reserved)
        };
        Ok(add_quota_usage(persisted, interactive))
    }

    pub(crate) fn llm_concurrency(&self, limit: u8) -> Arc<crate::provider::ProviderConcurrency> {
        self.llm_concurrency.set_limit(limit);
        Arc::clone(&self.llm_concurrency)
    }

    pub(crate) async fn lock_llm_admission(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.llm_admission).lock_owned().await
    }

    pub(crate) fn record_extra_llm_usage(
        &self,
        at: i64,
        extra: evertrace_domain::semantic::DerivationQuotaUsage,
    ) {
        if extra.input_tokens == 0
            && extra.output_tokens == 0
            && extra.calls == 0
            && extra.wall_time_us == 0
        {
            return;
        }
        let utc_day = at.div_euclid(86_400_000_000);
        let mut guard = self
            .interactive_llm
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sync_day(utc_day);
        guard.committed = add_quota_usage(guard.committed, extra);
        guard.persist();
    }

    pub(crate) async fn try_reserve_deep_search_llm(
        &self,
        at: i64,
        llm: &evertrace_domain::config::LlmConfig,
        mut reserve: evertrace_domain::semantic::DerivationQuotaUsage,
        reserve_deadline: Option<std::time::Instant>,
    ) -> Result<Option<DeepSearchLlmReservation>, WriterActorError> {
        let _gate = self.lock_llm_admission().await;
        let current_snap = self.project().await?;
        let scheduler_view =
            RuntimeSchedulerView::from_rows(current_snap.frontier, &current_snap.rows)
                .map_err(map_store_error)?;
        let persisted = self
            .persisted_llm_daily_usage(at, current_snap.frontier, &scheduler_view.jobs)
            .await?;
        if let Some(deadline) = reserve_deadline {
            let Some(remaining) = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|duration| !duration.is_zero())
            else {
                return Ok(None);
            };
            let capped_wall = remaining.min(std::time::Duration::from_secs(llm.timeout.seconds()));
            reserve.wall_time_us = u64::try_from(capped_wall.as_micros()).unwrap_or(u64::MAX);
        }
        let utc_day = at.div_euclid(86_400_000_000);
        let max_wall_us = llm
            .daily_wall_time_budget
            .seconds()
            .saturating_mul(1_000_000);
        let mut guard = self
            .interactive_llm
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sync_day(utc_day);
        let current = add_quota_usage(persisted, add_quota_usage(guard.committed, guard.reserved));
        let projected = add_quota_usage(current, reserve);
        let allowed = projected.calls <= llm.daily_call_budget
            && projected.wall_time_us <= max_wall_us
            && (llm.unlimited_token_budget
                || (projected.input_tokens <= llm.daily_input_token_budget
                    && projected.output_tokens <= llm.daily_output_token_budget));
        if !allowed {
            return Ok(None);
        }
        guard.reserved = add_quota_usage(guard.reserved, reserve);
        guard.persist();
        Ok(Some(DeepSearchLlmReservation {
            state: Arc::clone(&self.interactive_llm),
            utc_day,
            reserved: reserve,
            started: std::time::Instant::now(),
            finished: false,
        }))
    }
    pub async fn read_diagnostics(
        &self,
    ) -> Result<evertrace_store::NativeDiagnostics, WriterActorError> {
        self.readers()
            .await?
            .read_diagnostics()
            .await
            .map_err(map_store_error)
    }

    pub async fn mark_gc(
        &self,
        runtime: evertrace_capture::RuntimeSnapshot,
        shard: u8,
    ) -> Result<evertrace_store::optimize::GcRound, WriterActorError> {
        Ok(self
            .mark_gc_page(runtime, evertrace_capture::cas::CasGcCursor::new(shard))
            .await?
            .round)
    }

    pub async fn mark_gc_page(
        &self,
        runtime: evertrace_capture::RuntimeSnapshot,
        cursor: evertrace_capture::cas::CasGcCursor,
    ) -> Result<evertrace_store::optimize::GcScanPage, WriterActorError> {
        let (reply, response) = oneshot::channel();
        self.sender
            .send(WriterRequest::MarkGc {
                runtime: Box::new(runtime),
                cursor,
                reply,
            })
            .await
            .map_err(|_| WriterActorError::Stopped)?;
        response.await.map_err(|_| WriterActorError::Stopped)?
    }

    pub async fn sweep_gc(
        &self,
        runtime: evertrace_capture::RuntimeSnapshot,
        job_id: evertrace_domain::ids::JobId,
        round: evertrace_store::optimize::GcRound,
    ) -> Result<evertrace_store::optimize::GcReport, WriterActorError> {
        let (reply, response) = oneshot::channel();
        self.sender
            .send(WriterRequest::SweepGc {
                runtime: Box::new(runtime),
                job_id,
                round,
                reply,
            })
            .await
            .map_err(|_| WriterActorError::Stopped)?;
        response.await.map_err(|_| WriterActorError::Stopped)?
    }

    /// The writer's shared read handle, so search snapshots participate in the
    /// same read fence and backup quiesce as every other reader.
    pub fn read_handle(&self) -> evertrace_store::StoreReadHandle {
        self.readers.clone()
    }

    pub fn subscribe_recall_frontier(&self) -> watch::Receiver<u64> {
        self.recall_frontier.subscribe()
    }

    pub fn subscribe_background_frontier(&self) -> watch::Receiver<u64> {
        self.background_frontier.subscribe()
    }

    pub async fn recall_current_contexts(
        &self,
        limit: usize,
    ) -> Result<Vec<RecallCurrentContext>, WriterActorError> {
        self.readers()
            .await?
            .recall_current_contexts(limit, None)
            .await
            .map_err(map_store_error)
    }

    pub async fn recall_source_contexts(
        &self,
        episode: evertrace_domain::revision::RevisionId,
        limit: usize,
    ) -> Result<Vec<RecallCurrentContext>, WriterActorError> {
        self.readers()
            .await?
            .recall_current_contexts(limit, Some(episode))
            .await
            .map_err(map_store_error)
    }

    pub async fn session_import_context(
        &self,
        source: &str,
    ) -> Result<Option<SessionImportContext>, WriterActorError> {
        self.readers()
            .await?
            .session_import_context(source.to_owned(), None)
            .await
            .map_err(map_store_error)
    }

    pub async fn session_catalog_current_context(
        &self,
    ) -> Result<SessionCatalogCurrentContext, WriterActorError> {
        self.readers()
            .await?
            .session_catalog_current_context()
            .await
            .map_err(map_store_error)
    }

    pub async fn source_observation_authority_context(
        &self,
        selector: SourceObservationRepositorySelector,
    ) -> Result<evertrace_store::RepositoryReadContext, WriterActorError> {
        self.readers()
            .await?
            .source_observation_authority_context(selector)
            .await
            .map_err(map_store_error)
    }

    pub async fn source_observation_revision_has_facts(
        &self,
        source: evertrace_domain::evidence::SourceInstanceId,
        revision: evertrace_domain::evidence::SourceRevision,
    ) -> Result<bool, WriterActorError> {
        self.readers()
            .await?
            .source_observation_revision_has_facts(source, revision)
            .await
            .map_err(map_store_error)
    }

    pub async fn observation_repository_scopes(
        &self,
        sources: std::collections::BTreeSet<evertrace_domain::ids::SourceObservationId>,
        deadline: Instant,
    ) -> Result<Option<evertrace_store::projections::ObservationRepositoryScopes>, WriterActorError>
    {
        self.readers()
            .await?
            .observation_repository_scopes(sources, deadline)
            .await
            .map_err(map_store_error)
    }

    pub async fn repository_read_context(
        &self,
        ids: std::collections::BTreeSet<evertrace_domain::ids::RepositoryId>,
    ) -> Result<evertrace_store::RepositoryReadContext, WriterActorError> {
        self.readers()
            .await?
            .repository_read_context(ids, None)
            .await
            .map_err(map_store_error)
    }

    pub async fn source_repository_read_context(
        &self,
        identity: evertrace_domain::repository::FilesystemIdentity,
        retained_ids: std::collections::BTreeSet<evertrace_domain::ids::RepositoryId>,
    ) -> Result<evertrace_store::RepositoryReadContext, WriterActorError> {
        self.readers()
            .await?
            .repository_read_context(retained_ids, Some(identity))
            .await
            .map_err(map_store_error)
    }

    pub async fn inventory_context(
        &self,
        context: &evertrace_domain::inventory::InventoryContext,
        job_id: Option<evertrace_domain::ids::JobId>,
    ) -> Result<evertrace_store::InventoryCurrentContext, WriterActorError> {
        self.readers()
            .await?
            .inventory_context(context.clone(), job_id)
            .await
            .map_err(map_store_error)
    }

    pub async fn session_import_context_with_repository(
        &self,
        source: &str,
        identity: evertrace_domain::repository::FilesystemIdentity,
        common_dir: &str,
    ) -> Result<Option<SessionImportContext>, WriterActorError> {
        self.readers()
            .await?
            .session_import_context(source.to_owned(), Some((identity, common_dir.to_owned())))
            .await
            .map_err(map_store_error)
    }

    pub async fn session_import_contexts(
        &self,
        after: Option<String>,
        limit: usize,
    ) -> Result<SessionImportSelection, WriterActorError> {
        self.readers()
            .await?
            .session_import_contexts(after, limit)
            .await
            .map_err(map_store_error)
    }

    pub async fn session_import_prefix_page(
        &self,
        request: SessionImportPrefixRequest,
    ) -> Result<SessionImportPrefixPage, WriterActorError> {
        self.readers()
            .await?
            .session_import_prefix_page(request)
            .await
            .map_err(map_store_error)
    }

    pub async fn commit(
        &self,
        command: JournalCommand,
        ingested_at_us: i64,
    ) -> Result<CommitOutcome, WriterActorError> {
        self.commit_with_condition(command, ingested_at_us, WriterCommitCondition::None)
            .await
    }

    pub(crate) async fn confirm_procedure_return(
        &self,
        original_request: evertrace_domain::ids::RequestId,
        acknowledgement: evertrace_domain::ids::RequestId,
        returned: Vec<evertrace_domain::revision::RevisionId>,
        effective_config_hash: [u8; 32],
        stable_min_outcome_supported: u32,
    ) -> Result<(), WriterActorError> {
        let (reply, response) = oneshot::channel();
        self.sender
            .send(WriterRequest::ConfirmProcedureReturn {
                original_request,
                acknowledgement,
                returned,
                effective_config_hash,
                stable_min_outcome_supported,
                reply,
            })
            .await
            .map_err(|_| WriterActorError::Stopped)?;
        response.await.map_err(|_| WriterActorError::Stopped)?
    }

    pub(crate) async fn queued_gc_jobs(&self) -> Result<Vec<DurableJob>, WriterActorError> {
        self.readers()
            .await?
            .queued_gc_jobs()
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn procedure_restoration(
        &self,
        trigger: evertrace_store::projections::ProcedureRestorationTrigger,
        frontier: u64,
    ) -> Result<Option<(evertrace_store::JournalPayload, Option<&'static str>)>, WriterActorError>
    {
        self.readers()
            .await?
            .procedure_restoration(trigger, frontier)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn idle_checkpoint_current_context(
        &self,
        episodes: std::collections::BTreeSet<evertrace_domain::ids::WorkEpisodeId>,
    ) -> Result<Option<evertrace_store::SegmentationReadContext>, WriterActorError> {
        self.readers()
            .await?
            .idle_checkpoint_current_context(episodes)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn phase_refinement_current_context(
        &self,
        episode: evertrace_domain::ids::WorkEpisodeId,
    ) -> Result<Option<evertrace_store::SegmentationReadContext>, WriterActorError> {
        self.readers()
            .await?
            .phase_refinement_current_context(episode)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn segmentation_current_context(
        &self,
        after: u64,
    ) -> Result<Option<evertrace_store::SegmentationReadContext>, WriterActorError> {
        self.readers()
            .await?
            .segmentation_current_context(after)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn scope_current_context(
        &self,
        request: evertrace_store::ScopeCurrentRequest,
    ) -> Result<evertrace_store::ScopeCurrentContext, WriterActorError> {
        self.readers()
            .await?
            .scope_current_context(request)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn normal_search_current_context(
        &self,
        request: evertrace_store::ScopeCurrentRequest,
    ) -> Result<evertrace_store::NormalSearchReadContext, WriterActorError> {
        self.readers()
            .await?
            .normal_search_current_context(request)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn passive_source_current_context(
        &self,
        selection: evertrace_store::PassiveSourceSelection,
    ) -> Result<evertrace_store::PassiveSourceCurrentContext, WriterActorError> {
        self.readers()
            .await?
            .passive_source_current_context(selection)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn inbox_current_context(
        &self,
        after: Option<String>,
        limit: usize,
        include_negative_proofs: bool,
    ) -> Result<evertrace_store::projections::InboxCurrentContext, WriterActorError> {
        let proof_limit = if include_negative_proofs {
            crate::procedure::negative_review_proof_limit()
        } else {
            0
        };
        self.readers()
            .await?
            .inbox_current_context(after, limit, proof_limit)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn current_negative_review_facts(
        &self,
        id: ProcedureNegativeEvidenceId,
        expected_frontier: u64,
    ) -> Result<Option<NegativeReviewFacts>, WriterActorError> {
        self.readers()
            .await?
            .current_negative_review_facts(
                id,
                expected_frontier,
                crate::procedure::negative_review_proof_limit(),
            )
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn competing_selection_current(
        &self,
        revision: RevisionId,
        expected_frontier: u64,
    ) -> Result<CompetingSelectionCurrentView, WriterActorError> {
        self.readers()
            .await?
            .competing_selection_current(revision, expected_frontier)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn mark_new_attempt_current(
        &self,
        revision: RevisionId,
    ) -> Result<Option<MarkNewAttemptCurrentView>, WriterActorError> {
        self.readers()
            .await?
            .mark_new_attempt_current(revision)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn compiled_directory_context(
        &self,
        query: &evertrace_domain::query::CompiledProjectionQuery,
        after: Option<String>,
        limit: usize,
    ) -> Result<evertrace_store::projections::CompiledDirectoryContext, WriterActorError> {
        self.readers()
            .await?
            .compiled_directory_context(query.clone(), after, limit)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn compiled_entries_context(
        &self,
        query: &evertrace_domain::query::CompiledProjectionQuery,
        offset: u64,
        limit: usize,
    ) -> Result<evertrace_store::projections::CompiledEntriesContext, WriterActorError> {
        self.readers()
            .await?
            .compiled_entries_context(query.clone(), offset, limit)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn read_jobs(
        &self,
        query: Box<evertrace_domain::query::JobsReadQuery>,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ObjectReadJobs>,
        WriterActorError,
    > {
        self.readers()
            .await?
            .read_jobs(query, cancelled, config_hash)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn read_stored_pair_context(
        &self,
        query: Box<evertrace_domain::query::RevisionCompareQuery>,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<
            Vec<evertrace_store::projections::StoredFieldsContext>,
        >,
        WriterActorError,
    > {
        self.readers()
            .await?
            .stored_fields_pair_context(query, cancelled, deadline, config_hash)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn read_stored_fields_context(
        &self,
        query: Box<evertrace_domain::query::ExactReadQuery>,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<
            evertrace_store::projections::StoredFieldsContext,
        >,
        WriterActorError,
    > {
        self.readers()
            .await?
            .stored_fields_context(query, cancelled, deadline, config_hash)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn read_reference_metadata_context(
        &self,
        reference: &evertrace_domain::query::ExactRecordRef,
        after: Option<&str>,
        limit: u16,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: std::time::Instant,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<
            evertrace_store::projections::ReferenceReadContext,
        >,
        WriterActorError,
    > {
        self.readers()
            .await?
            .read_reference_metadata_context(
                reference.clone(),
                after.map(str::to_owned),
                limit,
                cancelled,
                deadline,
                config_hash,
            )
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn read_archive_metadata_context(
        &self,
        query: &evertrace_domain::source::SourceArchiveQuery,
        after: Option<&evertrace_domain::source::SourceArchivePosition>,
        limit: u16,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: std::time::Instant,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<(
            evertrace_domain::query::ObjectReadState,
            evertrace_store::projections::SourceArchiveMetadataContext,
        )>,
        WriterActorError,
    > {
        self.readers()
            .await?
            .read_archive_metadata_context(
                query.clone(),
                after.cloned(),
                limit,
                cancelled,
                deadline,
                config_hash,
            )
            .await
            .map_err(map_store_error)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn read_session_episodes_metadata_context(
        &self,
        session_id: &str,
        source_instance_id: Option<&str>,
        after: Option<&str>,
        limit: u16,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: std::time::Instant,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<(
            evertrace_domain::query::ObjectReadState,
            evertrace_store::projections::SessionEpisodesReadContext,
        )>,
        WriterActorError,
    > {
        self.readers()
            .await?
            .read_session_episodes_metadata_context(
                session_id.to_owned(),
                source_instance_id.map(str::to_owned),
                after.map(str::to_owned),
                limit,
                cancelled,
                deadline,
                config_hash,
            )
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn read_scope_metadata_context(
        &self,
        query: &evertrace_domain::query::ScopeDirectoryQuery,
        after: Option<&str>,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: std::time::Instant,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<(
            evertrace_domain::query::ObjectReadState,
            evertrace_store::projections::ScopeDirectoryReadContext,
        )>,
        WriterActorError,
    > {
        self.readers()
            .await?
            .read_scope_metadata_context(
                query.clone(),
                after.map(str::to_owned),
                cancelled,
                deadline,
                config_hash,
            )
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn read_metadata_batch(
        &self,
        query: Box<evertrace_domain::query::MetadataBatchQuery>,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        config_hash: [u8; 32],
        deadline: std::time::Instant,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ObjectReadBatch>,
        WriterActorError,
    > {
        self.readers()
            .await?
            .read_metadata_batch(query, cancelled, config_hash, deadline)
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn project_objects(&self) -> Result<ProjectionSnapshot, WriterActorError> {
        self.readers()
            .await?
            .project()
            .await
            .map_err(map_store_error)
    }

    pub async fn project(&self) -> Result<ProjectionSnapshot, WriterActorError> {
        self.readers()
            .await?
            .project()
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn project_current(
        &self,
        _indexes: bool,
    ) -> Result<evertrace_store::projections::CurrentFacts, WriterActorError> {
        self.readers()
            .await?
            .project_current()
            .await
            .map_err(map_store_error)
    }

    /// Complete the projection barrier without transferring a full snapshot.
    pub async fn sync_frontier(&self) -> Result<u64, WriterActorError> {
        self.readers()
            .await?
            .sync_frontier()
            .await
            .map_err(map_store_error)
    }

    pub(crate) async fn capture_purge_context(
        &self,
        candidates: CapturePurgeScope,
    ) -> Result<CapturePurgeScope, WriterActorError> {
        let purged = self
            .readers
            .purged_repositories(candidates.repositories)
            .await
            .map_err(map_store_error)?;
        Ok(CapturePurgeScope {
            repositories: purged,
        })
    }

    pub async fn committed_command(
        &self,
        command_id: evertrace_domain::ids::CommandId,
    ) -> Result<Option<CommittedCommand>, WriterActorError> {
        self.readers()
            .await?
            .committed_command(command_id)
            .await
            .map_err(map_store_error)
    }

    pub async fn committed_commands(
        &self,
        command_ids: Vec<evertrace_domain::ids::CommandId>,
    ) -> Result<
        std::collections::BTreeMap<evertrace_domain::ids::CommandId, CommittedCommand>,
        WriterActorError,
    > {
        self.readers()
            .await?
            .committed_commands(command_ids)
            .await
            .map_err(map_store_error)
    }

    pub async fn reconciliation_frontier(
        &self,
        limit: usize,
    ) -> Result<ReconciliationFrontier, WriterActorError> {
        self.readers()
            .await?
            .reconciliation_frontier(limit)
            .await
            .map_err(map_store_error)
    }

    pub async fn reconciliation_artifact_context(
        &self,
        descriptors: Vec<ReconciliationArtifactDescriptor>,
        limit: usize,
    ) -> Result<ReconciliationArtifactFrontier, WriterActorError> {
        self.readers()
            .await?
            .reconciliation_artifact_context(descriptors, limit)
            .await
            .map_err(map_store_error)
    }

    pub async fn commit_if_frontier(
        &self,
        command: JournalCommand,
        ingested_at_us: i64,
        expected_frontier: u64,
    ) -> Result<CommitOutcome, WriterActorError> {
        self.commit_with_condition(
            command,
            ingested_at_us,
            WriterCommitCondition::Frontier(expected_frontier),
        )
        .await
    }

    pub async fn commit_source_observation(
        &self,
        command: JournalCommand,
        ingested_at_us: i64,
        guard: SourceObservationGuard,
    ) -> Result<CommitOutcome, WriterActorError> {
        self.commit_with_condition(
            command,
            ingested_at_us,
            WriterCommitCondition::SourceObservation(Box::new(guard)),
        )
        .await
    }

    async fn commit_with_condition(
        &self,
        command: JournalCommand,
        ingested_at_us: i64,
        condition: WriterCommitCondition,
    ) -> Result<CommitOutcome, WriterActorError> {
        let (reply, response) = oneshot::channel();
        self.sender
            .send(WriterRequest::Commit {
                command,
                ingested_at_us,
                condition,
                reply,
            })
            .await
            .map_err(|_| WriterActorError::Stopped)?;
        response.await.map_err(|_| WriterActorError::Stopped)?
    }

    pub async fn shutdown(self) -> Result<(), WriterActorError> {
        let (reply, response) = oneshot::channel();
        self.sender
            .send(WriterRequest::Shutdown { reply })
            .await
            .map_err(|_| WriterActorError::Stopped)?;
        response.await.map_err(|_| WriterActorError::Stopped)
    }

    pub async fn create_backup(
        &self,
        backup_job_id: evertrace_domain::ids::JobId,
        config_path: PathBuf,
        runtime: evertrace_capture::RuntimeSnapshot,
    ) -> Result<Result<BackupSummary, BackupError>, WriterActorError> {
        let (reply, response) = oneshot::channel();
        self.sender
            .send(WriterRequest::CreateBackup {
                backup_job_id,
                config_path,
                runtime: Box::new(runtime),
                reply,
            })
            .await
            .map_err(|_| WriterActorError::Stopped)?;
        response.await.map_err(|_| WriterActorError::Stopped)?
    }

    pub async fn upsert_vectors(
        &self,
        expected_frontier: u64,
        model: String,
        dimension: u32,
        entries: Vec<evertrace_store::vector_index::VectorUpsertEntry>,
    ) -> Result<usize, WriterActorError> {
        let (reply, response) = oneshot::channel();
        self.sender
            .send(WriterRequest::UpsertVectors {
                expected_frontier,
                model,
                dimension,
                entries,
                reply,
            })
            .await
            .map_err(|_| WriterActorError::Stopped)?;
        response.await.map_err(|_| WriterActorError::Stopped)?
    }

    pub async fn delete_vectors(
        &self,
        row_ids: Vec<String>,
        optimize: bool,
    ) -> Result<(), WriterActorError> {
        let (reply, response) = oneshot::channel();
        self.sender
            .send(WriterRequest::DeleteVectors {
                row_ids,
                optimize,
                reply,
            })
            .await
            .map_err(|_| WriterActorError::Stopped)?;
        response.await.map_err(|_| WriterActorError::Stopped)?
    }

    pub async fn existing_vector_hashes(
        &self,
        row_ids: Vec<String>,
    ) -> Result<std::collections::BTreeMap<String, String>, WriterActorError> {
        self.readers()
            .await?
            .existing_vector_hashes(row_ids)
            .await
            .map_err(map_store_error)
    }

    pub async fn existing_vector_hashes_for_model(
        &self,
        model: String,
        dimension: u32,
        row_ids: Vec<String>,
    ) -> Result<std::collections::BTreeMap<String, String>, WriterActorError> {
        self.readers()
            .await?
            .existing_vector_hashes_for_model(model, dimension, row_ids)
            .await
            .map_err(map_store_error)
    }

    async fn project_at_frontier(
        &self,
        frontier: u64,
    ) -> Result<ProjectionSnapshot, WriterActorError> {
        self.readers()
            .await?
            .project_at_frontier(frontier)
            .await
            .map_err(map_store_error)
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum WriterActorError {
    #[error("writer actor input is invalid")]
    InvalidInput,
    #[error("writer actor stopped")]
    Stopped,
    #[error("journal command conflicts with an existing command")]
    IdempotencyConflict,
    #[error("journal frontier changed before command append")]
    StaleFrontier,
    #[error("writer actor detected corrupt store state")]
    StoreCorrupt,
    #[error("writer actor store operation failed")]
    Store,
}

pub async fn open_writer(data_dir: &Path) -> Result<JournalWriter, StoreError> {
    JournalWriter::open(data_dir).await
}

pub fn spawn_writer(
    writer: JournalWriter,
    capacity: usize,
) -> Result<(WriterHandle, WriterTask), WriterActorError> {
    if capacity == 0 {
        return Err(WriterActorError::InvalidInput);
    }
    let frontier = writer.frontier();
    let readers = writer.read_handle();
    let (sender, receiver) = mpsc::channel(capacity);
    let (recall_frontier, _) = watch::channel(frontier);
    let (background_frontier, _) = watch::channel(frontier);
    // Out-of-band stop, deliberately independent of the bounded request queue:
    // a full queue must never prevent shutdown.
    let (stop, stop_rx) = watch::channel(false);
    let (startup_ready_tx, startup_ready) = watch::channel(false);
    let (completion, completed) = oneshot::channel();
    let runtime = tokio::runtime::Handle::current();
    let task_recall = recall_frontier.clone();
    let task_background = background_frontier.clone();
    let join = std::thread::Builder::new()
        .name("evertrace-writer".to_owned())
        .spawn(move || {
            let result = runtime.block_on(run_writer(
                writer,
                receiver,
                stop_rx,
                startup_ready_tx,
                task_recall,
                task_background,
            ));
            let _ = completion.send(result);
        })
        .map_err(|_| WriterActorError::Store)?;
    Ok((
        WriterHandle {
            interactive_llm: Arc::new(std::sync::Mutex::new(InteractiveLlmDailyState::load(
                readers.data_dir(),
            ))),
            llm_concurrency: crate::provider::ProviderConcurrency::new(
                evertrace_domain::config::LlmConfig::default().max_concurrency,
            ),
            llm_admission: Arc::new(tokio::sync::Mutex::new(())),
            sender,
            readers,
            startup_ready,
            recall_frontier,
            background_frontier,
        },
        WriterTask {
            stop: Some(stop),
            completion: completed,
            join: Some(join),
            finished: false,
            result: None,
        },
    ))
}

pub struct WriterTask {
    stop: Option<watch::Sender<bool>>,
    completion: oneshot::Receiver<Result<(), WriterActorError>>,
    join: Option<std::thread::JoinHandle<()>>,
    finished: bool,
    result: Option<Result<(), WriterActorError>>,
}

impl WriterTask {
    fn signal_stop(&mut self) {
        if let Some(stop) = self.stop.as_ref() {
            let _ = stop.send(true);
        }
    }

    /// Actively signal stop, wait for the actor to finish the executing
    /// command and drain every accepted request, then join the writer thread
    /// exactly once through a bounded blocking-pool task. Never joins on the
    /// async executor thread.
    pub async fn shutdown_and_join(mut self) -> Result<(), WriterActorError> {
        self.signal_stop();
        let result = match self.result.take() {
            Some(result) => result,
            None => (&mut self.completion)
                .await
                .unwrap_or(Err(WriterActorError::Stopped)),
        };
        let joined = if let Some(join) = self.join.take() {
            tokio::task::spawn_blocking(move || join.join())
                .await
                .map_err(|_| WriterActorError::Stopped)
                .and_then(|result| result.map_err(|_| WriterActorError::Stopped))
        } else {
            Ok(())
        };
        self.finished = true;
        result.and(joined)
    }
}

impl Future for WriterTask {
    type Output = Result<Result<(), WriterActorError>, WriterActorError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        if !self.finished {
            match std::pin::Pin::new(&mut self.completion).poll(context) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(result) => {
                    self.finished = true;
                    self.result = Some(match &result {
                        Ok(result) => *result,
                        Err(_) => Err(WriterActorError::Stopped),
                    });
                    return std::task::Poll::Ready(match result {
                        Ok(result) => Ok(result),
                        Err(_) => Err(WriterActorError::Stopped),
                    });
                }
            }
        }
        std::task::Poll::Ready(Err(WriterActorError::Stopped))
    }
}

impl Drop for WriterTask {
    fn drop(&mut self) {
        self.signal_stop();
        // A cancelled owner must not block the executor. Detaching permits
        // the signalled thread to exit; normal teardown uses the explicit join.
        drop(self.join.take());
    }
}

async fn run_writer(
    writer: JournalWriter,
    mut receiver: mpsc::Receiver<WriterRequest>,
    mut stop: watch::Receiver<bool>,
    startup_ready: watch::Sender<bool>,
    recall_frontier: watch::Sender<u64>,
    background_frontier: watch::Sender<u64>,
) -> Result<(), WriterActorError> {
    let mut writer = Some(writer);
    let mut shutdown_replies = Vec::new();
    let result = async {
        if let Some(frontier) = Box::pin(reconcile_object_deletions(
            writer.as_mut().ok_or(WriterActorError::Stopped)?,
        ))
        .await?
        {
            recall_frontier.send_replace(frontier);
            background_frontier.send_replace(frontier);
        }
        startup_ready.send_replace(true);
        let mut stopped = false;
        loop {
            let request = tokio::select! {
                request = receiver.recv() => {
                    let Some(request) = request else { break };
                    request
                }
                changed = stop.changed(), if !stopped => {
                    let _ = changed;
                    stopped = true;
                    receiver.close();
                    continue;
                }
            };
            match request {
                WriterRequest::ConfirmProcedureReturn {
                    original_request,
                    acknowledgement,
                    returned,
                    effective_config_hash,
                    stable_min_outcome_supported,
                    reply,
                } => {
                    let result = confirm_procedure_return(
                        writer.as_mut().ok_or(WriterActorError::Stopped)?,
                        original_request,
                        acknowledgement,
                        &returned,
                        effective_config_hash,
                        stable_min_outcome_supported,
                    )
                    .await;
                    let fatal = result.as_ref().err().copied().filter(|error| {
                        matches!(
                            error,
                            WriterActorError::Store | WriterActorError::StoreCorrupt
                        )
                    });
                    if let Ok(Some((command, frontier))) = &result {
                        if recall_relevant(command) {
                            recall_frontier.send_replace(*frontier);
                        }
                        if background_relevant(command) {
                            background_frontier.send_replace(*frontier);
                        }
                    }
                    let _ = reply.send(result.map(|_| ()));
                    if let Some(error) = fatal {
                        return Err(error);
                    }
                }
                WriterRequest::Commit {
                    command,
                    ingested_at_us,
                    condition,
                    reply,
                } => {
                    let writer = writer.as_mut().ok_or(WriterActorError::Stopped)?;
                    let result = match condition {
                        WriterCommitCondition::None => {
                            writer.commit(&command, ingested_at_us).await
                        }
                        WriterCommitCondition::Frontier(frontier) => {
                            writer
                                .commit_if_frontier(&command, ingested_at_us, frontier)
                                .await
                        }
                        WriterCommitCondition::SourceObservation(guard) => {
                            writer
                                .commit_source_observation(&command, ingested_at_us, *guard)
                                .await
                        }
                    }
                    .map_err(map_store_error);
                    let notify = result
                        .as_ref()
                        .ok()
                        .filter(|_| recall_relevant(&command))
                        .map(|outcome| outcome.last_seq);
                    let background_notify = result
                        .as_ref()
                        .ok()
                        .filter(|outcome| !outcome.replayed && background_relevant(&command))
                        .map(|outcome| outcome.last_seq);
                    let fatal = result.as_ref().err().copied().filter(|error| {
                        matches!(
                            error,
                            WriterActorError::Store | WriterActorError::StoreCorrupt
                        )
                    });
                    let reconcile = result.is_ok() && object_deletion_relevant(&command);
                    let mut reconciled_frontier = None;
                    if reconcile {
                        match Box::pin(reconcile_object_deletions(writer)).await {
                            Ok(frontier) => reconciled_frontier = frontier,
                            Err(error) => {
                                let _ = reply.send(Err(error));
                                return Err(error);
                            }
                        }
                    }
                    let _ = reply.send(result);
                    if let Some(frontier) = reconciled_frontier.or(notify) {
                        recall_frontier.send_replace(frontier);
                    }
                    if let Some(frontier) = reconciled_frontier.or(background_notify) {
                        background_frontier.send_replace(frontier);
                    }
                    if let Some(error) = fatal {
                        return Err(error);
                    }
                }
                WriterRequest::CreateBackup {
                    backup_job_id,
                    config_path,
                    runtime,
                    reply,
                } => {
                    let result =
                        create_quiesced_backup(&mut writer, backup_job_id, config_path, *runtime)
                            .await;
                    let fatal = result.as_ref().err().copied();
                    let _ = reply.send(result);
                    if let Some(error) = fatal {
                        return Err(error);
                    }
                }
                WriterRequest::UpsertVectors {
                    expected_frontier,
                    model,
                    dimension,
                    entries,
                    reply,
                } => {
                    let result = writer
                        .as_mut()
                        .ok_or(WriterActorError::Stopped)?
                        .upsert_vectors(expected_frontier, &model, dimension, &entries)
                        .map_err(map_store_error);
                    let _ = reply.send(result);
                }
                WriterRequest::DeleteVectors {
                    row_ids,
                    optimize,
                    reply,
                } => {
                    let result = writer
                        .as_mut()
                        .ok_or(WriterActorError::Stopped)?
                        .delete_vectors(&row_ids, optimize)
                        .map_err(map_store_error);
                    let _ = reply.send(result);
                }
                WriterRequest::Shutdown { reply } => {
                    receiver.close();
                    shutdown_replies.push(reply);
                }
                WriterRequest::MarkGc {
                    runtime,
                    cursor,
                    reply,
                } => {
                    let result = writer
                        .as_ref()
                        .ok_or(WriterActorError::Stopped)?
                        .mark_gc_page(&runtime, cursor)
                        .await
                        .map_err(map_store_error);
                    let _ = reply.send(result);
                }
                WriterRequest::SweepGc {
                    runtime,
                    job_id,
                    round,
                    reply,
                } => {
                    let result = writer
                        .as_ref()
                        .ok_or(WriterActorError::Stopped)?
                        .sweep_gc(&runtime, job_id, &round)
                        .await
                        .map_err(map_store_error);
                    let _ = reply.send(result);
                }
            }
        }
        Ok::<(), WriterActorError>(())
    }
    .await;
    let mut failure = result.err();
    if let Some(writer) = writer.take()
        && let Err(error) = writer.shutdown().await
    {
        failure.get_or_insert_with(|| map_store_error(error));
    }
    for reply in shutdown_replies {
        let _ = reply.send(());
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

pub(crate) async fn create_quiesced_backup(
    writer: &mut Option<JournalWriter>,
    backup_job_id: evertrace_domain::ids::JobId,
    config_path: PathBuf,
    runtime: evertrace_capture::RuntimeSnapshot,
) -> Result<Result<BackupSummary, BackupError>, WriterActorError> {
    let data_dir = runtime
        .data_dir()
        .map_err(|_| WriterActorError::InvalidInput)?
        .to_owned();
    let published = data_dir
        .join("backups")
        .join(format!("backup-{backup_job_id}"));
    match std::fs::symlink_metadata(&published) {
        Ok(_) => {
            let prepared = tokio::task::spawn_blocking(move || {
                evertrace_store::backup::prepare_backup_verification(&data_dir, backup_job_id)
            })
            .await
            .map_err(|_| WriterActorError::Store)?;
            return Ok(match prepared {
                Ok(verification) => {
                    evertrace_store::backup::complete_backup_verification(verification).await
                }
                Err(error) => Err(error),
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Ok(Err(BackupError::Io)),
    }

    let current = writer.as_ref().ok_or(WriterActorError::Stopped)?;
    let snapshot = current.project().await.map_err(map_store_error)?;
    let table_states = current
        .backup_table_states()
        .await
        .map_err(map_store_error)?;
    let fence = evertrace_capture::MaintenanceFence::open(&data_dir)
        .map_err(|_| WriterActorError::Store)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let guard = loop {
        match fence.exclusive() {
            Ok(guard) => break guard,
            Err(evertrace_capture::CasError::LockBusy) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Err(evertrace_capture::CasError::LockBusy) => return Ok(Err(BackupError::Io)),
            Err(_) => return Ok(Err(BackupError::IdentityChanged)),
        }
    };
    let (mut spool, _) = evertrace_capture::DurableSpool::open(
        runtime.spool_dir.clone(),
        runtime
            .spool_limits()
            .map_err(|_| WriterActorError::InvalidInput)?,
    )
    .map_err(|_| WriterActorError::Store)?;
    let boundary = spool
        .freeze_backup_boundary(&guard, runtime.generation)
        .map_err(|_| WriterActorError::Store)?;
    drop(guard);
    drop(spool);
    let boundary = evertrace_store::backup::BackupFrozenBoundary { spool: boundary };

    let guard = match writer
        .as_mut()
        .ok_or(WriterActorError::Stopped)?
        .quiesce_for_backup()
        .await
    {
        Ok(Some(guard)) => guard,
        // A known SQLite-busy checkpoint is one ordinary failed backup: the
        // actor keeps the open writer and replies with the inner failure
        // instead of entering the fatal/reopen path.
        Ok(None) => return Ok(Err(BackupError::Io)),
        Err(error) => return Err(map_store_error(error)),
    };
    let closed = writer
        .take()
        .ok_or(WriterActorError::Stopped)?
        .close_for_backup(guard)
        .map_err(map_store_error)?;
    let (closed, staged) = tokio::task::spawn_blocking(move || {
        closed.stage_backup(
            config_path,
            runtime,
            backup_job_id,
            snapshot,
            table_states,
            boundary,
        )
    })
    .await
    .map_err(|_| WriterActorError::Store)?;
    let (closed, result) = match staged {
        Ok(staging) => match closed.verify_staged_backup(&staging).await {
            Ok(summary) => {
                tokio::task::spawn_blocking(move || closed.publish_staged_backup(staging, summary))
                    .await
                    .map_err(|_| WriterActorError::Store)?
            }
            Err(error) => tokio::task::spawn_blocking(move || {
                let cleanup = closed.discard_staged_backup(&staging);
                (closed, cleanup.err().map_or(Err(error), Err))
            })
            .await
            .map_err(|_| WriterActorError::Store)?,
        },
        Err(error) => (closed, Err(error)),
    };
    let reopened = closed.reopen().await.map_err(map_store_error)?;
    *writer = Some(reopened);
    Ok(result)
}

async fn reconcile_object_deletions(
    writer: &mut JournalWriter,
) -> Result<Option<u64>, WriterActorError> {
    let mut completed_frontier = None;
    loop {
        let snapshot = writer.project().await.map_err(map_store_error)?;
        let ledger =
            ObjectDeletionCurrentView::from_snapshot(&snapshot).map_err(map_store_error)?;
        let Some(pending) = ledger
            .events
            .values()
            .find(|event| event.phase == evertrace_domain::purge::ObjectDeletionPhase::Pending)
            .cloned()
        else {
            return Ok(completed_frontier);
        };
        let runtime = RuntimeSchedulerView::from_snapshot(&snapshot).map_err(map_store_error)?;
        let job = runtime
            .jobs
            .iter()
            .find(|job| job.job_id == pending.purge_job_id)
            .filter(|job| job.state == JobStatus::Queued)
            .ok_or(WriterActorError::StoreCorrupt)?;
        let occurred_at_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_micros()).ok())
            .ok_or(WriterActorError::Store)?;
        let command = crate::purge::complete_object_forget_command(
            evertrace_domain::ids::CommandId::new_v7(),
            &pending,
            job,
            occurred_at_us,
            job.config_hash,
        )
        .map_err(map_store_error)?;
        let outcome = writer
            .commit_if_frontier(&command, occurred_at_us, snapshot.frontier)
            .await
            .map_err(map_store_error)?;
        completed_frontier = Some(outcome.last_seq);
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct RepositoryPurgeBatchOutcome {
    pub committed: bool,
    pub retryable: bool,
}

pub(crate) async fn reconcile_repository_scope_purge_batch(
    writer: &WriterHandle,
    runtime: &evertrace_capture::RuntimeSnapshot,
    snapshot: ProjectionSnapshot,
    leased_job: &DurableJob,
    plans: &std::sync::Mutex<std::collections::BTreeMap<evertrace_domain::ids::JobId, Vec<String>>>,
) -> Result<RepositoryPurgeBatchOutcome, WriterActorError> {
    let started = Instant::now();
    if leased_job.state != JobStatus::Leased
        || leased_job.kind != evertrace_store::REPOSITORY_SCOPE_PURGE_JOB_KIND
    {
        return Err(WriterActorError::InvalidInput);
    }
    let deadline = started + Duration::from_millis(leased_job.budget.max_wall_time_ms.min(5_000));
    let progress = ScopePurgeCurrentView::from_snapshot(&snapshot)
        .map_err(map_store_error)?
        .events
        .into_values()
        .find(|progress| progress.purge_job_id == leased_job.job_id)
        .ok_or(WriterActorError::StoreCorrupt)?;
    if progress.stage == evertrace_domain::purge::ScopePurgeStage::Pending {
        let occurred_at_us = now_us()?;
        let command = crate::purge::advance_repository_purge_command(
            evertrace_domain::ids::CommandId::new_v7(),
            &progress,
            leased_job,
            evertrace_domain::purge::ScopePurgeStage::ProjectionClosed,
            0,
            occurred_at_us,
            leased_job.config_hash,
        )
        .map_err(map_store_error)?;
        return commit_purge_batch(writer, command, occurred_at_us, snapshot.frontier).await;
    }
    let needs_plan = {
        let plans = plans.lock().map_err(|_| WriterActorError::Store)?;
        !plans.contains_key(&leased_job.job_id)
    };
    if needs_plan {
        let confirmation = writer
            .project_at_frontier(progress.confirmation_frontier)
            .await?;
        let preview = evertrace_store::projections::accepted_repository_scope_purge_preview(
            &confirmation,
            &progress,
            leased_job,
        )
        .map_err(map_store_error)?;
        if preview.deletion_generation != progress.deletion_generation
            || preview.physical_item_count().map_err(map_store_error)?
                != leased_job.budget.max_items
        {
            return Err(WriterActorError::StoreCorrupt);
        }
        plans
            .lock()
            .map_err(|_| WriterActorError::Store)?
            .entry(leased_job.job_id)
            .or_insert(preview.exclusive_cas_refs);
    }
    let (next, batch_refs, plan_len) = {
        let plans = plans.lock().map_err(|_| WriterActorError::Store)?;
        let plan = plans
            .get(&leased_job.job_id)
            .ok_or(WriterActorError::StoreCorrupt)?;
        let next =
            usize::try_from(progress.next_ordinal).map_err(|_| WriterActorError::StoreCorrupt)?;
        if next > plan.len() {
            return Err(WriterActorError::StoreCorrupt);
        }
        let end = next
            .saturating_add(
                usize::try_from(evertrace_store::REPOSITORY_SCOPE_PURGE_BATCH_SIZE)
                    .map_err(|_| WriterActorError::StoreCorrupt)?,
            )
            .min(plan.len());
        (next, plan[next..end].to_vec(), plan.len())
    };
    if Instant::now() >= deadline {
        return Ok(RepositoryPurgeBatchOutcome {
            committed: false,
            retryable: true,
        });
    }
    let occurred_at_us = now_us()?;
    if next == plan_len {
        let command = crate::purge::complete_repository_purge_command(
            evertrace_domain::ids::CommandId::new_v7(),
            &progress,
            leased_job,
            occurred_at_us,
            leased_job.config_hash,
        )
        .map_err(map_store_error)?;
        let outcome =
            commit_purge_batch(writer, command, occurred_at_us, snapshot.frontier).await?;
        if outcome.committed {
            plans
                .lock()
                .map_err(|_| WriterActorError::Store)?
                .remove(&leased_job.job_id);
        }
        return Ok(outcome);
    }
    let batch = batch_refs
        .iter()
        .map(|value| evertrace_capture::CasStore::parse_digest(value))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| WriterActorError::StoreCorrupt)?;
    let candidate_refs = batch_refs.into_iter().collect::<BTreeSet<_>>();
    let fence = evertrace_capture::MaintenanceFence::open(
        runtime.data_dir().map_err(|_| WriterActorError::Store)?,
    )
    .map_err(|_| WriterActorError::Store)?;
    let maintenance = match fence.exclusive() {
        Ok(maintenance) => maintenance,
        Err(evertrace_capture::CasError::LockBusy) => {
            return Ok(RepositoryPurgeBatchOutcome {
                committed: false,
                retryable: true,
            });
        }
        Err(_) => return Err(WriterActorError::Store),
    };
    let fresh = writer.project().await?;
    let fresh_progress = ScopePurgeCurrentView::from_snapshot(&fresh)
        .map_err(map_store_error)?
        .events
        .into_values()
        .find(|value| value.purge_job_id == leased_job.job_id)
        .filter(|value| value == &progress)
        .ok_or(WriterActorError::StoreCorrupt)?;
    let current_job = RuntimeSchedulerView::from_snapshot(&fresh)
        .map_err(map_store_error)?
        .jobs
        .into_iter()
        .find(|job| job.job_id == leased_job.job_id)
        .filter(|job| job == leased_job)
        .ok_or(WriterActorError::StoreCorrupt)?;
    let pinned = current_cas_pins(&fresh, runtime, &candidate_refs)?;
    let delete = batch
        .iter()
        .filter(|digest| !pinned.contains(&digest.as_hex()))
        .copied()
        .collect::<Vec<_>>();
    match evertrace_capture::CasStore::delete_guarded_batch(&maintenance, &delete) {
        Ok(_) => {}
        Err(evertrace_capture::CasError::LockBusy) => {
            return Ok(RepositoryPurgeBatchOutcome {
                committed: false,
                retryable: true,
            });
        }
        Err(_) => return Err(WriterActorError::Store),
    }
    let next_ordinal = progress
        .next_ordinal
        .checked_add(u64::try_from(batch.len()).map_err(|_| WriterActorError::StoreCorrupt)?)
        .ok_or(WriterActorError::StoreCorrupt)?;
    let command = crate::purge::advance_repository_purge_command(
        evertrace_domain::ids::CommandId::new_v7(),
        &fresh_progress,
        &current_job,
        evertrace_domain::purge::ScopePurgeStage::PhysicalDeleting,
        next_ordinal,
        occurred_at_us,
        leased_job.config_hash,
    )
    .map_err(map_store_error)?;
    let outcome = commit_purge_batch(writer, command, occurred_at_us, fresh.frontier).await;
    drop(maintenance);
    outcome
}

async fn commit_purge_batch(
    writer: &WriterHandle,
    command: JournalCommand,
    occurred_at_us: i64,
    frontier: u64,
) -> Result<RepositoryPurgeBatchOutcome, WriterActorError> {
    match writer
        .commit_if_frontier(command, occurred_at_us, frontier)
        .await
    {
        Ok(outcome) => Ok(RepositoryPurgeBatchOutcome {
            committed: !outcome.replayed,
            retryable: false,
        }),
        Err(WriterActorError::StaleFrontier) => Ok(RepositoryPurgeBatchOutcome {
            committed: false,
            retryable: true,
        }),
        Err(error) => Err(error),
    }
}

fn current_cas_pins(
    snapshot: &ProjectionSnapshot,
    runtime: &evertrace_capture::RuntimeSnapshot,
    candidates: &BTreeSet<String>,
) -> Result<BTreeSet<String>, WriterActorError> {
    let mut refs = snapshot
        .live_cas_refs_intersect(candidates)
        .map_err(map_store_error)?;
    let limits = runtime
        .spool_limits()
        .map_err(|_| WriterActorError::Store)?;
    let spool = evertrace_capture::DurableSpool::open_read_only(runtime.spool_dir.clone(), limits)
        .map_err(|_| WriterActorError::Store)?;
    refs.extend(
        spool
            .durable_cas_refs_intersect(
                candidates,
                usize::try_from(limits.max_main_files).map_err(|_| WriterActorError::Store)?,
                limits.high_watermark_bytes,
            )
            .map_err(|_| WriterActorError::Store)?,
    );
    Ok(refs)
}

async fn confirm_procedure_return(
    writer: &mut JournalWriter,
    original_request: evertrace_domain::ids::RequestId,
    acknowledgement: evertrace_domain::ids::RequestId,
    returned: &[evertrace_domain::revision::RevisionId],
    effective_config_hash: [u8; 32],
    stable_min_outcome_supported: u32,
) -> Result<Option<(JournalCommand, u64)>, WriterActorError> {
    use evertrace_domain::ids::CommandId;
    let original_id = CommandId::from_uuid(original_request.as_uuid())
        .map_err(|_| WriterActorError::InvalidInput)?;
    let original = writer
        .committed_command(original_id)
        .await
        .map_err(map_store_error)?;
    let Some(original) = original else {
        return Ok(None);
    };
    let current = writer
        .project_current(true)
        .await
        .map_err(map_store_error)?;
    let view = crate::procedure::ProcedureUsageCurrentView::from_rows(
        current.frontier(),
        current.other_rows(),
    )
    .map_err(|_| WriterActorError::StoreCorrupt)?;
    let command_id = CommandId::from_uuid(acknowledgement.as_uuid())
        .map_err(|_| WriterActorError::InvalidInput)?;
    let now = now_us()?;
    let events = view
        .confirmed_return_events(
            crate::semantic::ProposalCommandContext {
                command_id,
                occurred_at_us: now,
                effective_config_hash,
                algorithm_revision: "s34-mcp-procedure-return-v1".into(),
            },
            &original.payloads,
            returned,
            stable_min_outcome_supported,
        )
        .map_err(|_| WriterActorError::InvalidInput)?;
    if events.is_empty() {
        return Ok(None);
    }
    let command = JournalCommand::new(command_id, events).map_err(map_store_error)?;
    let outcome = writer
        .commit_if_frontier(&command, now, current.frontier())
        .await;
    let frontier = match outcome {
        Ok(outcome) => outcome.last_seq,
        Err(StoreError::StoreCorrupt) => return Err(WriterActorError::StoreCorrupt),
        Err(error) => {
            let committed = writer
                .committed_command(command_id)
                .await
                .map_err(map_store_error)?;
            if committed.is_none_or(|committed| {
                !committed
                    .payloads
                    .iter()
                    .eq(command.events().iter().map(|event| &event.payload))
            }) {
                return Err(map_store_error(error));
            }
            writer.sync_frontier().await.map_err(map_store_error)?
        }
    };
    Ok(Some((command, frontier)))
}

fn now_us() -> Result<i64, WriterActorError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_micros()).ok())
        .ok_or(WriterActorError::Store)
}

fn recall_relevant(command: &JournalCommand) -> bool {
    command.events().iter().any(|event| {
        matches!(
            event.payload,
            evertrace_store::JournalPayload::TaskRecorded(_)
                | evertrace_store::JournalPayload::WorkstreamRecorded(_)
                | evertrace_store::JournalPayload::ExecutionLaneRecorded(_)
                | evertrace_store::JournalPayload::WorkBindingRecorded(_)
                | evertrace_store::JournalPayload::WorkEpisodeRecorded(_)
                | evertrace_store::JournalPayload::WorkCheckpointRecorded(_)
                | evertrace_store::JournalPayload::AtomRecorded(_)
                | evertrace_store::JournalPayload::CoreMembershipRecorded(_)
                | evertrace_store::JournalPayload::GlobalSupportValidationRecorded(_)
                | evertrace_store::JournalPayload::ObjectDeletionLedgerRecorded(_)
                | evertrace_store::JournalPayload::RecallLedgerRecorded(_)
                | evertrace_store::JournalPayload::RepositoryInstanceRecorded(_)
                | evertrace_store::JournalPayload::ScopePurgeProgressRecorded(_)
        )
    })
}

fn background_relevant(command: &JournalCommand) -> bool {
    command.events().iter().any(|event| {
        matches!(
            event.payload,
            evertrace_store::JournalPayload::DirtyTarget(_)
                | evertrace_store::JournalPayload::OutboxEnqueued(_)
                | evertrace_store::JournalPayload::JobState(_)
                | evertrace_store::JournalPayload::JobLease(_)
                | evertrace_store::JournalPayload::WorkEpisodeRecorded(_)
                | evertrace_store::JournalPayload::WorkCheckpointRecorded(_)
                | evertrace_store::JournalPayload::SessionImportEventRecorded(_)
                | evertrace_store::JournalPayload::SourceReceiptRecorded(_)
                | evertrace_store::JournalPayload::SourceObservationRecorded(_)
                | evertrace_store::JournalPayload::EvidenceSurfaceRecorded(_)
                | evertrace_store::JournalPayload::RevisionProposalRecorded(_)
                | evertrace_store::JournalPayload::ProcedureUsageRecorded(_)
                | evertrace_store::JournalPayload::ProcedureRevisionRecorded(_)
                | evertrace_store::JournalPayload::ProcedureStateRecorded(_)
                | evertrace_store::JournalPayload::ProcedureNegativeEvidenceRecorded(_)
                | evertrace_store::JournalPayload::ProcedureNegativeReviewRecorded(_)
                | evertrace_store::JournalPayload::GlobalSupportValidationRecorded(_)
                | evertrace_store::JournalPayload::ObjectDeletionLedgerRecorded(_)
                | evertrace_store::JournalPayload::TaskRecorded(_)
                | evertrace_store::JournalPayload::OperationDerived(_)
                | evertrace_store::JournalPayload::WorkBindingRecorded(_)
                | evertrace_store::JournalPayload::WorktreeSnapshotRecorded(_)
                | evertrace_store::JournalPayload::ConfigAudit(_)
        )
    })
}

fn object_deletion_relevant(command: &JournalCommand) -> bool {
    command.events().iter().any(|event| {
        matches!(
            &event.payload,
            evertrace_store::JournalPayload::ObjectDeletionLedgerRecorded(value)
                if value.phase == evertrace_domain::purge::ObjectDeletionPhase::Pending
        )
    })
}

fn map_store_error(error: StoreError) -> WriterActorError {
    match error {
        StoreError::InvalidInput => WriterActorError::InvalidInput,
        StoreError::ReconciliationDependencyOverflow => WriterActorError::InvalidInput,
        StoreError::IdempotencyConflict => WriterActorError::IdempotencyConflict,
        StoreError::StaleFrontier => WriterActorError::StaleFrontier,
        StoreError::StoreCorrupt => WriterActorError::StoreCorrupt,
        _ => WriterActorError::Store,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_budget_read_is_drained_before_backup_quiesce() {
        let root =
            std::env::temp_dir().join(format!("evertrace-writer-readers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("data");
        std::fs::create_dir_all(&data).unwrap();
        private_root(&data);
        let writer = crate::open_writer(&data).await.unwrap();
        let readers = writer.read_handle();
        let task = tokio::spawn({
            let readers = readers.clone();
            async move { readers.llm_budget_page(0, 0, 0, None).await }
        });
        task.abort();
        let _ = task.await;
        let guard = tokio::time::timeout(Duration::from_secs(5), readers.quiesce())
            .await
            .expect("quiesce drains cancelled readers");
        drop(guard);
        let (first, second) = tokio::join!(
            readers.llm_budget_page(0, 0, 0, None),
            readers.llm_budget_page(0, 0, 0, None)
        );
        first.unwrap();
        second.unwrap();
        drop(writer);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn zero_capacity_is_rejected_without_spawning() {
        assert_eq!(
            WriterActorError::InvalidInput.to_string(),
            "writer actor input is invalid"
        );
    }

    fn private_root(path: &std::path::Path) {
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
    }

    fn writer_test_root(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("evertrace-writer-{label}-{}", std::process::id()))
    }

    #[tokio::test]
    async fn out_of_band_stop_drains_a_full_queue_and_releases_the_sibling_lock() {
        let root = writer_test_root("stop");
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("data");
        std::fs::create_dir_all(&data).unwrap();
        private_root(&data);
        let writer = crate::open_writer(&data).await.unwrap();
        let (handle, task) = spawn_writer(writer, 1).unwrap();
        let mut senders = Vec::new();
        for idx in 0..8u64 {
            let handle = handle.clone();
            senders.push(tokio::spawn(async move {
                let command = JournalCommand::new(
                    evertrace_domain::ids::CommandId::new_v7(),
                    vec![evertrace_store::JournalEventDraft::runtime(
                        idx as i64 + 1,
                        [0x11; 32],
                        "writer-stop-queue-v1",
                        evertrace_store::JournalPayload::DirtyTarget(
                            evertrace_store::DirtyTarget {
                                target_kind: evertrace_store::DirtyTargetKind::ObjectsProjection,
                                target_id: format!("target-{idx}"),
                                algorithm_revision: "writer-stop-queue-v1".into(),
                                source_watermark: 0,
                            },
                        ),
                    )],
                )
                .unwrap();
                handle.commit(command, idx as i64 + 1).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        tokio::time::timeout(Duration::from_secs(10), task.shutdown_and_join())
            .await
            .expect("stop must not depend on a free queue slot")
            .unwrap();
        let reopened = crate::open_writer(&data).await.unwrap();
        drop(reopened);
        for sender in senders {
            let _ = sender.await;
        }
        drop(handle);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn startup_error_teardown_joins_the_writer_and_releases_the_lock() {
        let root = writer_test_root("startup");
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("data");
        std::fs::create_dir_all(&data).unwrap();
        private_root(&data);
        let writer = crate::open_writer(&data).await.unwrap();
        let (handle, mut task) = spawn_writer(writer, 8).unwrap();
        handle.shutdown().await.unwrap();
        (&mut task).await.unwrap().unwrap();
        task.shutdown_and_join().await.unwrap();
        let reopened = crate::open_writer(&data).await.unwrap();
        drop(reopened);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn shutdown_waits_for_a_started_reader_before_releasing_the_sibling_lock() {
        let root = writer_test_root("drain");
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("data");
        std::fs::create_dir_all(&data).unwrap();
        private_root(&data);
        let writer = crate::open_writer(&data).await.unwrap();
        let (handle, task) = spawn_writer(writer, 8).unwrap();
        let readers = handle.read_handle();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let read = tokio::spawn(async move {
            readers
                .read(move |_connection, _cancel| {
                    started_tx.send(()).unwrap();
                    let _ = release_rx.recv();
                    Ok(())
                })
                .await
        });
        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .expect("the blocking read must actually start")
            .unwrap();

        let join = tokio::spawn(async move { task.shutdown_and_join().await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !join.is_finished(),
            "shutdown must wait for the live reader"
        );
        assert!(crate::open_writer(&data).await.is_err());

        release_tx.send(()).unwrap();
        let _ = read.await;
        let joined = tokio::time::timeout(Duration::from_secs(5), join)
            .await
            .expect("the actor joins after the reader exits")
            .unwrap();
        assert!(joined.is_ok());
        assert!(handle.read_handle().journal_rows().await.is_err());
        let reopened = crate::open_writer(&data).await.unwrap();
        drop(reopened);
        drop(handle);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn work_episode_commit_wakes_background_scheduler() {
        let task_id = evertrace_domain::ids::TaskId::new_v7();
        let workstream = evertrace_domain::work::Workstream {
            workstream_id: evertrace_domain::ids::WorkstreamId::new_v7(),
            revision_id: evertrace_domain::revision::RevisionId::new_v7(),
            predecessor_revision_id: None,
            task_id,
            repository_instance_id: None,
            worktree_instance_ids: Vec::new(),
            active_worktree_instance_id: None,
            worktree_lineage_refs: Vec::new(),
            parent_workstream_id: None,
            dependency_workstream_ids: Vec::new(),
            status: evertrace_domain::work::WorkstreamStatus::Active,
            root_goal: "background synthesis wake".into(),
            workstream_goal: "record pending semantic delta".into(),
            target_family: "semantic digest".into(),
            hypothesis_or_failure_family: "missed background wake".into(),
            acceptance_boundary: "episode commit wakes scheduler".into(),
            phase_contract: evertrace_domain::work::PhaseContract {
                local_goal: "record pending delta".into(),
                phase_kind: evertrace_domain::work::PhaseKind::Analyze,
                phase_label: "analyze".into(),
                primary_targets: vec!["semantic digest".into()],
                entry_conditions: vec!["episode active".into()],
                acceptance_boundary: "background wake".into(),
                expected_state_transition: "synthesis queued".into(),
            },
            active_episode_id: None,
            execution_lane_ids: Vec::new(),
            source_watermark: 0,
        };
        let episode = crate::work::new_episode(&workstream, None, 1).unwrap();
        let command = JournalCommand::new(
            evertrace_domain::ids::CommandId::new_v7(),
            vec![evertrace_store::JournalEventDraft::runtime(
                1,
                [0x29; 32],
                "s29-work-episode-wake-v1",
                evertrace_store::JournalPayload::WorkEpisodeRecorded(Box::new(episode)),
            )],
        )
        .unwrap();
        assert!(background_relevant(&command));
    }

    #[test]
    fn normalization_and_binding_commits_wake_background_scheduler() {
        let operation_id = evertrace_domain::ids::OperationId::new_v7();
        let operation = evertrace_domain::evidence::Operation {
            source_local_pairing: None,
            operation_id,
            host_occurrence_id: evertrace_domain::ids::HostOccurrenceId::from_digest([0x2a; 32]),
            execution_lane_id: None,
            operation_kind: evertrace_domain::evidence::OperationKind::Observe,
            input_source_observation_refs: Vec::new(),
            result_source_observation_refs: Vec::new(),
            pairing_state: evertrace_domain::evidence::PairingState::NotApplicable,
            scope_effect_ids: Vec::new(),
            artifact_refs: Vec::new(),
            operation_resolver_version: 1,
            operation_revision: 1,
            previous_operation_revision: None,
        };
        let binding = evertrace_domain::work::WorkBindingRevision {
            work_binding_revision_id: evertrace_domain::ids::WorkBindingRevisionId::new_v7(),
            operation_id,
            revision_generation: 1,
            predecessor_revision_id: None,
            primary_binding: evertrace_domain::work::PrimaryWorkBinding::default(),
            secondary_bindings: Vec::new(),
            scope_effect_refs: Vec::new(),
            assignment_status: evertrace_domain::work::AssignmentStatus::Unresolved,
            evidence_refs: Vec::new(),
            resolver_version: 1,
        };
        for payload in [
            evertrace_store::JournalPayload::OperationDerived(Box::new(operation)),
            evertrace_store::JournalPayload::WorkBindingRecorded(Box::new(binding)),
        ] {
            let command = JournalCommand::new(
                evertrace_domain::ids::CommandId::new_v7(),
                vec![evertrace_store::JournalEventDraft::runtime(
                    1,
                    [0x2a; 32],
                    "s29-background-notify-v1",
                    payload,
                )],
            )
            .unwrap();
            assert!(background_relevant(&command));
        }
    }
}
