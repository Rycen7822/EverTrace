use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_capture::{
    CaptureRecordInput, CasStore, ConfinedEntryType, ConfinedFileIdentity, ConfinedRoot, DeviceKey,
    DeviceKeyStore, MaintenanceFence, RuntimeSnapshot, SpoolRecord,
    prepare_external_indexed_record,
};
use evertrace_codex::CodexCapabilities;
use evertrace_domain::{
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceByteRange,
        EvidenceSourceKind, HostCorrelationEvidence, IdentityStrength, ObservationRole,
        SourceRevision, SourceRevisionMode, SourceRole, UnsupportedRecordClassification,
    },
    ids::{CommandId, RequestId},
};
use evertrace_store::{
    BodyStateReason, DurableJob, EventScope, JobLease, JobStatus, JobTerminalAudit,
    JobTerminalOutcome, JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    MetadataState, SessionAccessDecision, SessionBodyState, SessionImportContext,
    SessionImportCurrent, SessionImportEvent, SessionImportEventKind, SourceIngestWatermark,
    SourceKind, WorkspaceResolutionKind,
};
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};

use crate::{
    EvidenceIngestor, WriterHandle,
    repository::SESSION_ROOT_PROBE_BUDGET,
    session_import::{
        AGY_SOURCE_FORMAT, ClosedFenceScanCache, MAX_RECORD_BYTES, PI_SOURCE_FORMAT,
        qualified_roots_for_kind, session_root_kind_for_format, session_source_fingerprint,
        source_ids_from_relative,
    },
};

const CHUNK_BYTES: usize = 16 * 1024;
const MAX_RECORDS: usize = 16;
const MAX_FORK_PARENT_SCAN_BYTES: usize = 8 * 1024 * 1024;
const MAX_FORK_PARENT_ENTRY_IDS: usize = 16_384;
const MAX_OVERSIZED_PI_RECORD_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EOF_OVERSIZED_SCANS: usize = 64;
const OVERSIZED_TAIL_ANCHOR_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionImportBudget {
    pub max_bytes: usize,
    pub max_records: usize,
    pub max_work_time: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionImportProgress {
    pub records: usize,
    pub bytes: usize,
    pub completed: bool,
}

struct ImportHandoffTarget {
    watermark: Option<SourceIngestWatermark>,
    body_state: SessionBodyState,
    reason: BodyStateReason,
    synced_frontier: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SessionImportError {
    #[error("session import authority is unavailable")]
    Unavailable,
    #[error("session import source changed")]
    Changed,
    #[error("session import record is unsupported")]
    Unsupported,
    #[error("session import budget is exhausted")]
    Budget,
    #[error("session import persistence failed")]
    Persistence,
}

#[derive(Clone)]
pub struct SessionImportWorker {
    writer: WriterHandle,
    runtime: RuntimeSnapshot,
    report: Arc<RwLock<Option<CodexCapabilities>>>,
    next_body: Arc<Mutex<BTreeMap<String, ImportRangeKind>>>,
    oversized_scans: Arc<Mutex<BTreeMap<(String, ImportRangeKind), OversizedScanState>>>,
    eof_oversized_scans: Arc<Mutex<BTreeMap<(String, ImportRangeKind), OversizedScanState>>>,
    closed_fence_scans: Arc<Mutex<ClosedFenceScanCache>>,
    next_session: Arc<Mutex<Option<String>>>,
    operation_config: Option<Arc<evertrace_domain::config::EffectiveConfig>>,
    config: Option<Arc<crate::ConfigReloadService>>,
    #[cfg(test)]
    terminal_handoff_pause: Option<Arc<tokio::sync::Notify>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OversizedScanState {
    source_instance_id: Option<String>,
    source_revision: SourceRevision,
    identity: ConfinedFileIdentity,
    line_start: u64,
    next_cursor: u64,
    scanned_bytes: u64,
    tail_anchor: Vec<u8>,
    touched_at: Instant,
}

enum CheckpointOutcome {
    Progress(SessionImportProgress),
    WaitingAtEof,
}

enum ResumedOversizedScan {
    None,
    Resume(OversizedScanState),
    WaitingAtEof,
}

enum ScanCapPolicy {
    RejectWhenFull,
    EvictOldestTouched,
}

#[derive(Clone)]
struct ClaimedImportLease {
    lease: JobLease,
    deadline: Instant,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ImportRangeKind {
    Whole,
    HistoricalPrefix,
    ProspectiveSuffix,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ImportRange {
    kind: ImportRangeKind,
    start: u64,
    end: u64,
    chain_start: u64,
}

fn default_body_turn(current: &SessionImportCurrent) -> ImportRangeKind {
    if current.metadata.prospective_origin.is_some() {
        ImportRangeKind::HistoricalPrefix
    } else {
        ImportRangeKind::Whole
    }
}

impl SessionImportWorker {
    pub(crate) fn with_config(mut self, config: Arc<crate::ConfigReloadService>) -> Self {
        self.config = Some(config);
        self
    }

    pub fn for_config(
        &self,
        config: Arc<evertrace_domain::config::EffectiveConfig>,
    ) -> Result<Self, SessionImportError> {
        let mut operation = self.clone();
        operation.runtime = crate::config_reload::operation_runtime(&self.runtime, &config)
            .map_err(|_| SessionImportError::Unavailable)?;
        operation.operation_config = Some(config);
        Ok(operation)
    }

    pub fn new(
        writer: WriterHandle,
        runtime: RuntimeSnapshot,
        report: Arc<RwLock<Option<CodexCapabilities>>>,
    ) -> Result<Self, SessionImportError> {
        runtime
            .validate()
            .map_err(|_| SessionImportError::Persistence)?;
        Ok(Self {
            writer,
            runtime,
            report,
            next_body: Arc::new(Mutex::new(BTreeMap::new())),
            oversized_scans: Arc::new(Mutex::new(BTreeMap::new())),
            eof_oversized_scans: Arc::new(Mutex::new(BTreeMap::new())),
            closed_fence_scans: Arc::new(Mutex::new(ClosedFenceScanCache::default())),
            #[cfg(test)]
            terminal_handoff_pause: None,
            next_session: Arc::new(Mutex::new(None)),
            operation_config: None,
            config: None,
        })
    }

    pub async fn process_checkpoint(
        &self,
        session_id: &str,
        budget: SessionImportBudget,
    ) -> Result<SessionImportProgress, SessionImportError> {
        match self
            .process_checkpoint_outcome(session_id, budget, None)
            .await?
        {
            CheckpointOutcome::Progress(progress) => Ok(progress),
            CheckpointOutcome::WaitingAtEof => Err(SessionImportError::Budget),
        }
    }

    async fn process_checkpoint_outcome(
        &self,
        session_id: &str,
        budget: SessionImportBudget,
        context: Option<SessionImportContext>,
    ) -> Result<CheckpointOutcome, SessionImportError> {
        if budget.max_bytes == 0
            || budget.max_records == 0
            || budget.max_records > MAX_RECORDS
            || budget.max_work_time.is_zero()
        {
            return Err(SessionImportError::Budget);
        }
        let budget = SessionImportBudget {
            max_work_time: budget.max_work_time.min(Duration::from_millis(250)),
            ..budget
        };
        let context = match context {
            Some(context) => context,
            None => self.context(session_id).await?,
        };
        let report = self
            .report
            .read()
            .await
            .clone()
            .ok_or(SessionImportError::Unavailable)?;
        let current = &context.current;
        if crate::session_import::preflight_import_context_with_fence_scans(
            &self.writer,
            &report,
            &context,
            self.runtime.effective_config_hash,
            Some(&self.closed_fence_scans),
        )
        .await
        .map_err(|_| SessionImportError::Unavailable)?
        {
            return Ok(CheckpointOutcome::Progress(SessionImportProgress {
                records: 0,
                bytes: 0,
                completed: false,
            }));
        }
        let pending_ranges = import_ranges(&context)?;
        let terminal = finished_import_state(&context)?;
        if pending_ranges.is_empty() && terminal.is_none() {
            return Ok(CheckpointOutcome::Progress(SessionImportProgress {
                records: 0,
                bytes: 0,
                completed: false,
            }));
        }
        let (root, relative, identity) = match self.authorized_source(
            &report,
            &context,
            Instant::now() + SESSION_ROOT_PROBE_BUDGET,
        ) {
            Ok(value) => value,
            Err(SessionImportError::Changed) => {
                self.advance(
                    current,
                    SessionBodyState::SourceReplaced,
                    BodyStateReason::SourceReplaced,
                )
                .await?;
                return Err(SessionImportError::Changed);
            }
            Err(error) => {
                self.next_body.lock().await.remove(session_id);
                self.clear_oversized_scans(session_id).await;
                self.clear_closed_fence_scan(session_id).await;
                return Err(error);
            }
        };
        let key = DeviceKeyStore::new(self.runtime.device_key_dir.clone())
            .load()
            .map_err(|_| SessionImportError::Persistence)?;
        let import_range = if pending_ranges.is_empty() {
            None
        } else {
            Some(self.choose_import_range(&context, &pending_ranges).await?)
        };
        let Some(import_range) = import_range else {
            let Some((body_state, reason)) = terminal else {
                return Ok(CheckpointOutcome::Progress(SessionImportProgress {
                    records: 0,
                    bytes: 0,
                    completed: false,
                }));
            };
            if context
                .job
                .as_ref()
                .is_none_or(|job| matches!(job.state, JobStatus::Succeeded | JobStatus::Failed))
            {
                return Ok(CheckpointOutcome::Progress(SessionImportProgress {
                    records: 0,
                    bytes: 0,
                    completed: true,
                }));
            }
            let lease = self.claim_job(&context).await?;
            if matches!(
                current.body_state,
                SessionBodyState::Queued | SessionBodyState::Partial
            ) {
                self.advance(
                    current,
                    SessionBodyState::Importing,
                    BodyStateReason::Started,
                )
                .await?;
            }
            self.finish_import_handoff(
                current,
                (&relative, identity),
                ImportHandoffTarget {
                    watermark: context.watermark.clone(),
                    body_state,
                    reason,
                    synced_frontier: None,
                },
                self.writer.subscribe_background_frontier(),
                &lease,
            )
            .await?;
            root.revalidate_file(&relative, identity)
                .map_err(map_source_read)?;
            return Ok(CheckpointOutcome::Progress(SessionImportProgress {
                records: 0,
                bytes: 0,
                completed: true,
            }));
        };
        let offset = import_range.start;
        let is_pi = current.metadata.source_format == PI_SOURCE_FORMAT;
        let allow_record_gaps = is_pi || current.metadata.source_format == AGY_SOURCE_FORMAT;
        let scan_key = (session_id.to_owned(), import_range.kind);
        let deadline = Instant::now() + budget.max_work_time;
        if allow_record_gaps {
            let eof_waiting = {
                let eof_scans = self.eof_oversized_scans.lock().await;
                eof_scans.get(&scan_key).is_some_and(|state| {
                    state.source_instance_id == current.source_instance_id
                        && state.source_revision == current.metadata.source_revision
                        && state.identity == identity
                        && state.line_start == offset
                        && state.next_cursor == import_range.end
                })
            };
            if eof_waiting {
                self.consume_body_turn(&context, import_range.kind, &pending_ranges)
                    .await;
                return Ok(CheckpointOutcome::WaitingAtEof);
            }
        }
        // O(1) boundary check when resuming after a previously committed JSONL
        // line: every committed record ended with `\n`, so a missing newline at
        // `offset - 1` proves an in-place rewrite shifted byte offsets.
        if offset > 0 {
            let boundary = root
                .read_range(&relative, identity, offset - 1, 1, deadline)
                .map_err(map_source_read)?;
            if boundary.bytes.as_slice() != b"\n" {
                self.mark_source_replaced(current, identity).await?;
                return Err(SessionImportError::Changed);
            }
        }
        let resumed_scan = if allow_record_gaps {
            match self
                .revalidate_resumed_oversized_scan(
                    &scan_key,
                    current,
                    &root,
                    &relative,
                    identity,
                    offset,
                    import_range.end,
                    deadline,
                )
                .await?
            {
                ResumedOversizedScan::None => None,
                ResumedOversizedScan::Resume(state) => Some(state),
                ResumedOversizedScan::WaitingAtEof => {
                    self.consume_body_turn(&context, import_range.kind, &pending_ranges)
                        .await;
                    return Ok(CheckpointOutcome::WaitingAtEof);
                }
            }
        } else {
            None
        };
        let lease = self.claim_job(&context).await?;
        let previous_revision = context.previous_revision.clone();
        if matches!(
            current.body_state,
            SessionBodyState::Queued | SessionBodyState::Partial
        ) {
            self.advance(
                current,
                SessionBodyState::Importing,
                BodyStateReason::Started,
            )
            .await?;
        }
        let mut ingestor = EvidenceIngestor::new(
            self.runtime.clone(),
            self.writer.clone(),
            self.runtime.effective_config_hash,
            "session_import_v1",
        )
        .map_err(|_| SessionImportError::Persistence)?;
        if let Some(config) = &self.operation_config {
            ingestor = ingestor.with_operation_config(Arc::clone(config));
        }
        let data_dir = self
            .runtime
            .data_dir()
            .map_err(|_| SessionImportError::Persistence)?;
        let fence =
            MaintenanceFence::open(data_dir).map_err(|_| SessionImportError::Persistence)?;
        CasStore::open(self.runtime.cas_dir.clone())
            .map_err(|_| SessionImportError::Persistence)?;
        let maintenance = fence
            .shared()
            .map_err(|_| SessionImportError::Persistence)?;
        let mut cursor = offset;
        let mut pending_start = offset;
        let mut pending = Vec::new();
        let mut consumed = 0_usize;
        let mut batch = ImportRecordBuilder {
            runtime: &self.runtime,
            key: &key,
            context: &context,
            previous_revision: previous_revision.as_ref(),
            max_records: budget.max_records,
            records: Vec::new(),
        };
        let mut eof = false;
        let mut pending_oversized_state: Option<OversizedScanState> = None;
        let mut eof_oversized_state: Option<OversizedScanState> = None;
        let mut fork_prefix = if is_pi {
            self.load_pi_fork_prefix_state(
                &report, &context, &root, &relative, identity, offset, deadline,
            )
            .await
        } else {
            None
        };
        let mut skipped_span: Option<(u64, u64, usize)> = None;
        let mut noise_span: Option<(u64, u64, usize)> = None;
        self.consume_body_turn(&context, import_range.kind, &pending_ranges)
            .await;
        let oversized_record_cap = is_pi.then_some(MAX_OVERSIZED_PI_RECORD_BYTES);
        #[allow(clippy::too_many_arguments)]
        let run_oversized_scan = |line_start: u64,
                                  buffered_len: u64,
                                  scan_cursor: u64,
                                  tail_anchor: Vec<u8>,
                                  batch: &mut ImportRecordBuilder<'_>,
                                  pending: &mut Vec<u8>,
                                  pending_start: &mut u64,
                                  cursor: &mut u64,
                                  consumed: &mut usize,
                                  pending_oversized_state: &mut Option<OversizedScanState>,
                                  eof_oversized_state: &mut Option<OversizedScanState>|
         -> Result<bool, SessionImportError> {
            match scan_oversized_pi_line_end(
                &root,
                &relative,
                identity,
                line_start,
                buffered_len,
                scan_cursor,
                import_range.end,
                oversized_record_cap,
                tail_anchor,
                consumed,
                budget.max_bytes,
                deadline,
            )? {
                OversizedLineScan::Found {
                    line_end,
                    leftover,
                    next_cursor,
                } => {
                    batch.push_record_gap(
                        line_start,
                        line_end,
                        "oversized_record",
                        UnsupportedRecordClassification::Binary,
                    )?;
                    *pending = leftover;
                    *pending_start = line_end;
                    *cursor = next_cursor;
                    Ok(true)
                }
                OversizedLineScan::Paused {
                    next_cursor,
                    scanned_bytes,
                    tail_anchor,
                } => {
                    *pending_oversized_state = Some(OversizedScanState {
                        source_instance_id: current.source_instance_id.clone(),
                        source_revision: current.metadata.source_revision.clone(),
                        identity,
                        line_start,
                        next_cursor,
                        scanned_bytes,
                        tail_anchor,
                        touched_at: Instant::now(),
                    });
                    Ok(false)
                }
                OversizedLineScan::IncompleteAtEof {
                    next_cursor,
                    scanned_bytes,
                    tail_anchor,
                } => {
                    *eof_oversized_state = Some(OversizedScanState {
                        source_instance_id: current.source_instance_id.clone(),
                        source_revision: current.metadata.source_revision.clone(),
                        identity,
                        line_start,
                        next_cursor,
                        scanned_bytes,
                        tail_anchor,
                        touched_at: Instant::now(),
                    });
                    Ok(false)
                }
            }
        };
        if let Some(saved) = resumed_scan {
            if let Some(prefix) = fork_prefix.as_mut() {
                prefix.in_prefix = false;
            }
            match run_oversized_scan(
                saved.line_start,
                saved.scanned_bytes,
                saved.next_cursor,
                saved.tail_anchor,
                &mut batch,
                &mut pending,
                &mut pending_start,
                &mut cursor,
                &mut consumed,
                &mut pending_oversized_state,
                &mut eof_oversized_state,
            ) {
                Ok(true) => {
                    eof = cursor == import_range.end && !pending.contains(&b'\n');
                }
                Ok(false) => {}
                Err(error) => {
                    if !matches!(
                        error,
                        SessionImportError::Budget
                            | SessionImportError::Unavailable
                            | SessionImportError::Persistence
                    ) {
                        self.remove_oversized_scan(&scan_key).await;
                    }
                    return Err(error);
                }
            }
        }
        while pending_oversized_state.is_none()
            && eof_oversized_state.is_none()
            && !batch.is_full()
            && ((consumed < budget.max_bytes && cursor < import_range.end)
                || pending.contains(&b'\n'))
        {
            if Instant::now() >= deadline {
                break;
            }
            if !pending.contains(&b'\n') {
                let remaining = budget.max_bytes - consumed;
                let chunk = root
                    .read_range(
                        &relative,
                        identity,
                        cursor,
                        CHUNK_BYTES.min(remaining).min(
                            usize::try_from(import_range.end - cursor)
                                .map_err(|_| SessionImportError::Budget)?,
                        ),
                        deadline,
                    )
                    .map_err(map_source_read)?;
                if chunk.bytes.is_empty() && !chunk.eof {
                    return Err(SessionImportError::Changed);
                }
                consumed += chunk.bytes.len();
                pending.extend_from_slice(&chunk.bytes);
                cursor = chunk.next_offset;
                if chunk.eof && cursor < import_range.end {
                    return Err(SessionImportError::Changed);
                }
            }
            let mut used = 0_usize;
            while !batch.is_full() {
                if Instant::now() >= deadline {
                    break;
                }
                let Some(relative_end) = pending[used..].iter().position(|byte| *byte == b'\n')
                else {
                    break;
                };
                let end = used + relative_end;
                let line_start = pending_start
                    .checked_add(u64::try_from(used).map_err(|_| SessionImportError::Budget)?)
                    .ok_or(SessionImportError::Budget)?;
                let line_end = line_start
                    .checked_add(
                        u64::try_from(end - used + 1).map_err(|_| SessionImportError::Budget)?,
                    )
                    .ok_or(SessionImportError::Budget)?;
                if end - used > MAX_RECORD_BYTES {
                    if !allow_record_gaps {
                        return Err(SessionImportError::Unsupported);
                    }
                    if let Some(prefix) = fork_prefix.as_mut() {
                        prefix.in_prefix = false;
                    }
                    if batch.flush_fork_skip(&mut skipped_span)?
                        || batch.flush_noise_span(&mut noise_span)?
                    {
                        break;
                    }
                    batch.push_record_gap(
                        line_start,
                        line_end,
                        "oversized_record",
                        UnsupportedRecordClassification::Binary,
                    )?;
                    used = end + 1;
                    continue;
                }
                let line = &pending[used..end];
                if line_start > 0
                    && let Some(prefix) = fork_prefix.as_mut()
                    && prefix.in_prefix
                {
                    if evertrace_pi::session_import::extract_entry_id(line)
                        .is_some_and(|id| prefix.parent_ids.contains(&id))
                    {
                        if batch.flush_noise_span(&mut noise_span)? {
                            break;
                        }
                        match &mut skipped_span {
                            Some((_, span_end, count)) => {
                                *span_end = line_end;
                                *count += 1;
                            }
                            None => {
                                skipped_span = Some((line_start, line_end, 1));
                            }
                        }
                        used = end + 1;
                        continue;
                    }
                    prefix.in_prefix = false;
                    if batch.flush_fork_skip(&mut skipped_span)? {
                        break;
                    }
                }
                match classify_record_for_format(&current.metadata.source_format, line) {
                    Ok(visibility)
                        if is_coalesceable_session_noise(
                            &current.metadata.source_format,
                            visibility,
                        ) =>
                    {
                        match &mut noise_span {
                            Some((_, span_end, count)) => {
                                *span_end = line_end;
                                *count += 1;
                            }
                            None => {
                                noise_span = Some((line_start, line_end, 1));
                            }
                        }
                    }
                    Ok(visibility) => {
                        if batch.flush_noise_span(&mut noise_span)? {
                            break;
                        }
                        batch.push_record(line, line_start, line_end, visibility)?;
                    }
                    Err(SessionImportError::Unsupported) if allow_record_gaps && line_start > 0 => {
                        if batch.flush_noise_span(&mut noise_span)? {
                            break;
                        }
                        batch.push_record_gap(
                            line_start,
                            line_end,
                            "corrupt_record",
                            UnsupportedRecordClassification::UnknownRecordType,
                        )?;
                    }
                    Err(error) => return Err(error),
                }
                used = end + 1;
            }
            pending.drain(..used);
            pending_start = pending_start
                .checked_add(u64::try_from(used).map_err(|_| SessionImportError::Budget)?)
                .ok_or(SessionImportError::Budget)?;
            if allow_record_gaps
                && batch.is_empty()
                && skipped_span.is_none()
                && noise_span.is_none()
                && pending.len() == MAX_RECORD_BYTES
                && consumed >= budget.max_bytes
                && cursor < import_range.end
                && Instant::now() < deadline
            {
                let probe = root
                    .read_range(&relative, identity, cursor, 1, deadline)
                    .map_err(map_source_read)?;
                if probe.bytes.is_empty() && !probe.eof {
                    return Err(SessionImportError::Changed);
                }
                consumed = consumed.saturating_add(probe.bytes.len());
                pending.extend_from_slice(&probe.bytes);
                cursor = probe.next_offset;
                if probe.bytes.as_slice() == b"\n" {
                    continue;
                }
            }
            if pending.len() > MAX_RECORD_BYTES {
                if !allow_record_gaps {
                    return Err(SessionImportError::Unsupported);
                }
                if let Some(prefix) = fork_prefix.as_mut() {
                    prefix.in_prefix = false;
                }
                if batch.flush_fork_skip(&mut skipped_span)?
                    || batch.flush_noise_span(&mut noise_span)?
                {
                    break;
                }
                let line_start = pending_start;
                let buffered_len =
                    u64::try_from(pending.len()).map_err(|_| SessionImportError::Budget)?;
                let initial_tail = tail_anchor_slice(&pending);
                pending.clear();
                if !run_oversized_scan(
                    line_start,
                    buffered_len,
                    cursor,
                    initial_tail,
                    &mut batch,
                    &mut pending,
                    &mut pending_start,
                    &mut cursor,
                    &mut consumed,
                    &mut pending_oversized_state,
                    &mut eof_oversized_state,
                )? {
                    break;
                }
            }
            eof = cursor == import_range.end && !pending.contains(&b'\n');
            if eof || batch.is_full() {
                break;
            }
        }
        let _ = batch.flush_fork_skip(&mut skipped_span)?;
        let _ = batch.flush_noise_span(&mut noise_span)?;
        let records = batch.records;
        if records.is_empty() {
            drop(maintenance);
            if let Some(scan_state) = pending_oversized_state {
                root.revalidate_file(&relative, identity)
                    .map_err(map_source_read)?;
                if !self.save_oversized_scan(scan_key, scan_state).await {
                    return Err(SessionImportError::Budget);
                }
                if consumed > 0 {
                    let confirmed = self.context(session_id).await?;
                    self.advance(
                        &confirmed.current,
                        SessionBodyState::Partial,
                        BodyStateReason::BudgetExhausted,
                    )
                    .await?;
                    return Ok(CheckpointOutcome::Progress(SessionImportProgress {
                        records: 0,
                        bytes: consumed,
                        completed: false,
                    }));
                }
                return Err(SessionImportError::Budget);
            }
            if let Some(eof_state) = eof_oversized_state {
                root.revalidate_file(&relative, identity)
                    .map_err(map_source_read)?;
                let _ = self.save_eof_oversized_scan(scan_key, eof_state).await;
                let confirmed = self.context(session_id).await?;
                if confirmed.current.body_state == SessionBodyState::Importing {
                    self.advance(
                        &confirmed.current,
                        SessionBodyState::Partial,
                        BodyStateReason::BudgetExhausted,
                    )
                    .await?;
                }
                return Ok(CheckpointOutcome::WaitingAtEof);
            }
            if eof && pending.is_empty() {
                let confirmed = self.context(session_id).await?;
                let terminal = finished_import_state(&confirmed)?;
                if let Some((body_state, reason)) = terminal {
                    self.finish_import_handoff(
                        current,
                        (&relative, identity),
                        ImportHandoffTarget {
                            watermark: confirmed.watermark.clone(),
                            body_state,
                            reason,
                            synced_frontier: None,
                        },
                        self.writer.subscribe_background_frontier(),
                        &lease,
                    )
                    .await?;
                } else {
                    self.advance(
                        &confirmed.current,
                        SessionBodyState::Partial,
                        BodyStateReason::BudgetExhausted,
                    )
                    .await?;
                }
                return Ok(CheckpointOutcome::Progress(SessionImportProgress {
                    records: 0,
                    bytes: consumed,
                    completed: terminal.is_some(),
                }));
            }
            return Err(SessionImportError::Budget);
        }
        let background = self.writer.subscribe_background_frontier();
        let progress = ingestor
            .ingest_direct_external_records(&records, &maintenance)
            .await
            .map_err(|_| SessionImportError::Persistence)?;
        drop(maintenance);
        let confirmed = self.context(session_id).await?;
        let (confirmed_end, confirmed_digest) = imported_range_progress(&confirmed, &import_range)?;
        if confirmed_end != pending_start || confirmed_digest.is_none() {
            return Err(SessionImportError::Persistence);
        }
        if allow_record_gaps {
            self.remove_oversized_scan(&scan_key).await;
        }
        root.revalidate_file(&relative, identity)
            .map_err(map_source_read)?;
        #[cfg(test)]
        if eof
            && pending.is_empty()
            && finished_import_state(&confirmed)?.is_some()
            && let Some(pause) = self.terminal_handoff_pause.as_ref()
        {
            pause.notify_one();
            std::future::pending::<()>().await;
        }
        let terminal = if eof && pending.is_empty() {
            finished_import_state(&confirmed)?
        } else {
            None
        };
        if let Some((body_state, reason)) = terminal {
            self.finish_import_handoff(
                current,
                (&relative, identity),
                ImportHandoffTarget {
                    watermark: confirmed.watermark.clone(),
                    body_state,
                    reason,
                    synced_frontier: progress.synced_frontier,
                },
                background,
                &lease,
            )
            .await?;
        } else {
            self.advance(
                &confirmed.current,
                SessionBodyState::Partial,
                BodyStateReason::BudgetExhausted,
            )
            .await?;
            root.revalidate_file(&relative, identity)
                .map_err(map_source_read)?;
            if let Some(scan_state) = pending_oversized_state {
                let _ = self.save_oversized_scan(scan_key, scan_state).await;
            } else if let Some(eof_state) = eof_oversized_state {
                let _ = self.save_eof_oversized_scan(scan_key, eof_state).await;
            }
        }
        Ok(CheckpointOutcome::Progress(SessionImportProgress {
            records: records.len(),
            bytes: consumed,
            completed: terminal.is_some(),
        }))
    }

    pub async fn process_queued_once(
        &self,
        limit: usize,
        budget: SessionImportBudget,
    ) -> Result<(usize, bool), SessionImportError> {
        if limit == 0 || limit > 32 {
            return Err(SessionImportError::Budget);
        }
        let scan_limit = if limit > 1 { limit - 1 } else { limit };
        let active_scan_ids: Vec<String> = {
            let scans = self.oversized_scans.lock().await;
            let mut ids = Vec::new();
            for (session_id, _) in scans.keys() {
                if !ids.contains(session_id) {
                    ids.push(session_id.clone());
                }
                if ids.len() >= scan_limit {
                    break;
                }
            }
            ids
        };
        let mut contexts = Vec::with_capacity(limit);
        let mut seen_sessions = HashSet::new();
        for sid in active_scan_ids {
            match self.writer.session_import_context(&sid).await {
                Ok(Some(ctx))
                    if matches!(
                        ctx.current.body_state,
                        SessionBodyState::Queued
                            | SessionBodyState::Importing
                            | SessionBodyState::Partial
                    ) =>
                {
                    seen_sessions.insert(sid);
                    contexts.push((ctx, false));
                }
                Ok(_) => {
                    self.clear_oversized_scans(&sid).await;
                    self.clear_closed_fence_scan(&sid).await;
                }
                Err(_) => return Err(SessionImportError::Persistence),
            }
        }
        if contexts.len() < scan_limit {
            let eof_candidates: Vec<(String, OversizedScanState)> = self
                .eof_oversized_scans
                .lock()
                .await
                .iter()
                .map(|((sid, _), state)| (sid.clone(), state.clone()))
                .collect();
            if !eof_candidates.is_empty() {
                let report = self.report.read().await.clone();
                for (sid, state) in eof_candidates {
                    if contexts.len() >= scan_limit {
                        break;
                    }
                    if seen_sessions.contains(&sid) {
                        continue;
                    }
                    match self.writer.session_import_context(&sid).await {
                        Ok(Some(ctx))
                            if matches!(
                                ctx.current.body_state,
                                SessionBodyState::Queued
                                    | SessionBodyState::Importing
                                    | SessionBodyState::Partial
                            ) =>
                        {
                            let changed = ctx.current.metadata.source_revision
                                != state.source_revision
                                || ctx.current.metadata.file_size != state.identity.size
                                || ctx.current.source_instance_id != state.source_instance_id
                                || report.as_ref().is_some_and(|rep| {
                                    self.authorized_source(
                                        rep,
                                        &ctx,
                                        Instant::now() + SESSION_ROOT_PROBE_BUDGET,
                                    )
                                    .is_ok_and(|(_, _, current_id)| current_id != state.identity)
                                });
                            if changed && seen_sessions.insert(sid) {
                                contexts.push((ctx, false));
                            }
                        }
                        Ok(_) => {
                            self.clear_oversized_scans(&sid).await;
                            self.clear_closed_fence_scan(&sid).await;
                        }
                        Err(_) => return Err(SessionImportError::Persistence),
                    }
                }
            }
        }
        let remaining_limit = limit.saturating_sub(contexts.len());
        let mut retryable = false;
        if remaining_limit > 0 {
            let cursor = self.next_session.lock().await.clone();
            let selected = self
                .writer
                .session_import_contexts(cursor, limit)
                .await
                .map_err(|_| SessionImportError::Persistence)?;
            retryable |= selected.has_more;
            let mut selected_iter = selected.contexts.into_iter();
            for ctx in selected_iter.by_ref() {
                if contexts.len() >= limit {
                    retryable = true;
                    break;
                }
                if seen_sessions.insert(ctx.current.source_key()) {
                    contexts.push((ctx, true));
                }
            }
            if selected_iter.next().is_some() {
                retryable = true;
            }
        } else {
            retryable = true;
        }
        let mut processed = 0;
        let mut remaining_bytes = self.operation_config.as_ref().map_or(usize::MAX, |config| {
            config.config().session_import.max_body_import_mib_per_run as usize * 1024 * 1024
        });
        let mut first = true;
        for (context, from_round_robin) in contexts {
            if budget.max_work_time.is_zero() || remaining_bytes == 0 {
                retryable = true;
                break;
            }
            let session_id = context.current.source_key();
            if from_round_robin {
                *self.next_session.lock().await = Some(session_id.clone());
            }
            let budget = SessionImportBudget {
                max_bytes: budget.max_bytes.min(remaining_bytes),
                ..budget
            };
            let initial_context = if std::mem::take(&mut first) {
                Some(context)
            } else {
                None
            };
            match self
                .process_checkpoint_outcome(&session_id, budget, initial_context)
                .await
            {
                Ok(CheckpointOutcome::Progress(progress)) => {
                    remaining_bytes = remaining_bytes.saturating_sub(progress.bytes);
                    processed += 1;
                    retryable |= !progress.completed;
                }
                Ok(CheckpointOutcome::WaitingAtEof) => {}
                Err(SessionImportError::Unsupported) => {
                    self.clear_oversized_scans(&session_id).await;
                    let current = self.current(&session_id).await?;
                    self.advance(
                        &current,
                        SessionBodyState::Failed,
                        BodyStateReason::ImportFailed,
                    )
                    .await?;
                    processed += 1;
                }
                Err(
                    SessionImportError::Budget
                    | SessionImportError::Unavailable
                    | SessionImportError::Persistence,
                ) => retryable = true,
                Err(SessionImportError::Changed) => {}
            }
        }
        if !self.oversized_scans.lock().await.is_empty() {
            retryable = true;
        }
        Ok((processed, retryable))
    }

    async fn current(&self, session_id: &str) -> Result<SessionImportCurrent, SessionImportError> {
        Ok(self.context(session_id).await?.current)
    }

    async fn context(&self, session_id: &str) -> Result<SessionImportContext, SessionImportError> {
        self.writer
            .session_import_context(session_id)
            .await
            .map_err(|_| SessionImportError::Persistence)?
            .ok_or(SessionImportError::Unavailable)
    }

    fn handoff_target_ready(
        context: &SessionImportContext,
        expected: &SessionImportCurrent,
        target_watermark: &Option<SourceIngestWatermark>,
        lease: &ClaimedImportLease,
    ) -> Result<bool, SessionImportError> {
        let current = &context.current;
        if current.source_instance_id != expected.source_instance_id
            || current.metadata.source_revision != expected.metadata.source_revision
        {
            return Err(SessionImportError::Changed);
        }
        if context.repository_purged
            || current.access_decision == Some(evertrace_store::SessionAccessDecision::Revoked)
            || current.body_state != SessionBodyState::Importing
        {
            return Err(SessionImportError::Unavailable);
        }
        let job = context
            .job
            .as_ref()
            .ok_or(SessionImportError::Unavailable)?;
        if job.job_id != lease.lease.job_id
            || job.target_generation != lease.lease.target_generation
            || job.attempt != lease.lease.attempt
            || job.lease_until_us != Some(lease.lease.lease_until_us)
            || job.state != JobStatus::Leased
        {
            return Err(SessionImportError::Unavailable);
        }
        if Instant::now() >= lease.deadline || now_us()? >= lease.lease.lease_until_us {
            return Err(SessionImportError::Budget);
        }
        if let Some(watermark) = &context.watermark
            && (watermark.source_instance_id.as_str() != current.source_instance()
                || watermark.source_revision != current.metadata.source_revision)
        {
            return Err(SessionImportError::Changed);
        }
        Ok(&context.watermark == target_watermark)
    }

    async fn finish_import_handoff(
        &self,
        expected: &SessionImportCurrent,
        source: (&std::path::Path, ConfinedFileIdentity),
        target: ImportHandoffTarget,
        mut background: tokio::sync::watch::Receiver<u64>,
        lease: &ClaimedImportLease,
    ) -> Result<(), SessionImportError> {
        let (frontier, watermark) = loop {
            let _ = *background.borrow_and_update();
            let context = self.context(&expected.source_key()).await?;
            let ready = Self::handoff_target_ready(&context, expected, &target.watermark, lease)?;
            if ready {
                break (context.frontier, context.watermark);
            }
            tokio::time::timeout_at(
                tokio::time::Instant::from_std(lease.deadline),
                background.changed(),
            )
            .await
            .map_err(|_| SessionImportError::Budget)?
            .map_err(|_| SessionImportError::Unavailable)?;
        };
        if target
            .synced_frontier
            .is_none_or(|synced| synced < frontier)
        {
            if Instant::now() >= lease.deadline {
                return Err(SessionImportError::Budget);
            }
            let synced = self
                .writer
                .sync_frontier()
                .await
                .map_err(|_| SessionImportError::Persistence)?;
            if synced < frontier {
                return Err(SessionImportError::Persistence);
            }
        }
        let report = self
            .report
            .read()
            .await
            .clone()
            .ok_or(SessionImportError::Unavailable)?;
        let checked = self.context(&expected.source_key()).await?;
        if !Self::handoff_target_ready(&checked, expected, &target.watermark, lease)?
            || checked.watermark != watermark
        {
            return Err(SessionImportError::Changed);
        }
        let (root, fresh_relative, fresh_identity) = self.authorized_source(
            &report,
            &checked,
            lease
                .deadline
                .min(Instant::now() + SESSION_ROOT_PROBE_BUDGET),
        )?;
        if fresh_relative != source.0 || fresh_identity != source.1 {
            return Err(SessionImportError::Changed);
        }
        root.revalidate_file(&fresh_relative, fresh_identity)
            .map_err(map_source_read)?;
        let occurred_at_us = now_us()?;
        let command = self.body_state_command(
            &checked.current,
            checked.job,
            target.body_state,
            target.reason,
            occurred_at_us,
        )?;
        if Instant::now() >= lease.deadline || occurred_at_us >= lease.lease.lease_until_us {
            return Err(SessionImportError::Budget);
        }
        self.writer
            .commit_if_frontier(command, occurred_at_us, checked.frontier)
            .await
            .map_err(|_| SessionImportError::Persistence)?;
        self.next_body.lock().await.remove(&expected.source_key());
        self.clear_oversized_scans(&expected.source_key()).await;
        self.clear_closed_fence_scan(&expected.source_key()).await;
        root.revalidate_file(&fresh_relative, fresh_identity)
            .map_err(map_source_read)?;
        Ok(())
    }

    async fn choose_import_range(
        &self,
        context: &SessionImportContext,
        pending: &[ImportRange],
    ) -> Result<ImportRange, SessionImportError> {
        let turn = self
            .next_body
            .lock()
            .await
            .get(&context.current.source_key())
            .copied()
            .unwrap_or_else(|| default_body_turn(&context.current));
        let preferred = pending
            .iter()
            .find(|range| range.kind == turn)
            .or_else(|| pending.first())
            .ok_or(SessionImportError::Unavailable)?;
        Ok(preferred.clone())
    }

    async fn consume_body_turn(
        &self,
        context: &SessionImportContext,
        selected: ImportRangeKind,
        pending: &[ImportRange],
    ) {
        let Some(other) = pending
            .iter()
            .find(|range| range.kind != selected)
            .map(|range| range.kind)
        else {
            return;
        };
        let mut turns = self.next_body.lock().await;
        if turns.len() >= crate::maintenance::PER_LANE_LIMIT
            && !turns.contains_key(&context.current.source_key())
        {
            turns.clear();
        }
        turns.insert(context.current.source_key(), other);
    }

    async fn claim_job(
        &self,
        context: &SessionImportContext,
    ) -> Result<ClaimedImportLease, SessionImportError> {
        let current = &context.current;
        if let Some(config) = &self.config {
            let current = config
                .admit()
                .await
                .map_err(|_| SessionImportError::Unavailable)?;
            if current.hash() != self.runtime.effective_config_hash {
                return Err(SessionImportError::Unavailable);
            }
        }
        let Some(job) = context.job.as_ref() else {
            return Err(SessionImportError::Unavailable);
        };
        let monotonic_started = Instant::now();
        let now = now_us()?;
        if job.state == JobStatus::Leased
            && job.lease_until_us.is_some_and(|deadline| deadline > now)
        {
            return Err(SessionImportError::Unavailable);
        }
        let attempt = job
            .attempt
            .checked_add(1)
            .ok_or(SessionImportError::Persistence)?;
        let lease_until_us = now
            .checked_add(5_000_000)
            .ok_or(SessionImportError::Persistence)?;
        let lease = JobLease {
            job_id: job.job_id,
            target_generation: job.target_generation,
            attempt,
            lease_until_us,
        };
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft {
                occurred_at_us: now,
                source_kind: SourceKind::System,
                scope: EventScope {
                    session_id: Some(current.session_id.clone()),
                    ..EventScope::default()
                },
                causation_id: None,
                correlation_id: None,
                effective_config_hash: self.runtime.effective_config_hash,
                algorithm_revision: "session_import_v1".into(),
                payload: JournalPayload::JobLease(lease.clone()),
            }],
        )
        .map_err(|_| SessionImportError::Persistence)?;
        self.writer
            .commit_if_frontier(command, now, context.frontier)
            .await
            .map_err(|_| SessionImportError::Persistence)?;
        Ok(ClaimedImportLease {
            lease,
            deadline: monotonic_started + Duration::from_secs(5),
        })
    }

    async fn mark_source_replaced(
        &self,
        current: &SessionImportCurrent,
        identity: ConfinedFileIdentity,
    ) -> Result<(), SessionImportError> {
        let occurred_at_us = now_us()?;
        let mut metadata = current.metadata.clone();
        metadata.source_fingerprint = session_source_fingerprint(identity).to_string();
        metadata.source_revision = SourceRevision::parse(metadata.source_fingerprint.clone())
            .map_err(|_| SessionImportError::Persistence)?;
        metadata.file_size = identity.size;
        metadata.file_mtime_us = identity
            .mtime_seconds
            .checked_mul(1_000_000)
            .and_then(|value| {
                value.checked_add(i64::try_from(identity.mtime_nanoseconds / 1_000).ok()?)
            })
            .ok_or(SessionImportError::Persistence)?;
        if metadata.source_revision != current.metadata.source_revision {
            metadata.prospective_origin = None;
        } else if let Some(origin) = metadata.prospective_origin.as_mut() {
            origin.closed = true;
        }
        let mut payloads = vec![
            JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
                source_instance_id: current.source_instance_id.clone(),
                session_id: current.session_id.clone(),
                revision: current.revision + 1,
                predecessor_revision: Some(current.revision),
                occurred_at_us,
                event: SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::SourceReplaced,
                    reason: BodyStateReason::SourceReplaced,
                },
            })),
            JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
                source_instance_id: current.source_instance_id.clone(),
                session_id: current.session_id.clone(),
                revision: current.revision + 2,
                predecessor_revision: Some(current.revision + 1),
                occurred_at_us,
                event: SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata),
                },
            })),
        ];
        if let Some(mut job) = self.context(&current.source_key()).await?.job {
            job.state = JobStatus::Failed;
            job.lease_until_us = None;
            job.terminal = Some(Box::new(terminal_audit(
                JobTerminalOutcome::Failed,
                JobTerminalReason::SourceReplaced,
                &current.source_key(),
            )));
            payloads.push(JournalPayload::JobState(job));
        }
        let events = payloads
            .into_iter()
            .map(|payload| JournalEventDraft {
                occurred_at_us,
                source_kind: SourceKind::System,
                scope: EventScope {
                    session_id: Some(current.session_id.clone()),
                    ..EventScope::default()
                },
                causation_id: None,
                correlation_id: None,
                effective_config_hash: self.runtime.effective_config_hash,
                algorithm_revision: "session_import_v1".into(),
                payload,
            })
            .collect();
        let command = JournalCommand::new(CommandId::new_v7(), events)
            .map_err(|_| SessionImportError::Persistence)?;
        self.writer
            .commit(command, occurred_at_us)
            .await
            .map_err(|_| SessionImportError::Persistence)?;
        self.next_body.lock().await.remove(&current.source_key());
        self.clear_oversized_scans(&current.source_key()).await;
        self.clear_closed_fence_scan(&current.source_key()).await;
        Ok(())
    }

    async fn clear_closed_fence_scan(&self, session_key: &str) {
        self.closed_fence_scans.lock().await.remove(session_key);
    }

    #[allow(clippy::too_many_arguments)]
    async fn revalidate_resumed_oversized_scan(
        &self,
        scan_key: &(String, ImportRangeKind),
        current: &SessionImportCurrent,
        root: &ConfinedRoot,
        relative: &Path,
        identity: ConfinedFileIdentity,
        offset: u64,
        range_end: u64,
        deadline: Instant,
    ) -> Result<ResumedOversizedScan, SessionImportError> {
        let matches_context = |state: &OversizedScanState| {
            state.source_instance_id == current.source_instance_id
                && state.source_revision == current.metadata.source_revision
                && state.line_start == offset
                && state.next_cursor > offset
                && state.next_cursor <= range_end
        };
        let paused_candidate = {
            let mut scans = self.oversized_scans.lock().await;
            match scans.get(scan_key).cloned() {
                Some(state) if matches_context(&state) => Some(state),
                Some(_) => {
                    scans.remove(scan_key);
                    None
                }
                None => None,
            }
        };
        let (mut state, from_eof) = if let Some(state) = paused_candidate {
            (state, false)
        } else {
            let mut eof_scans = self.eof_oversized_scans.lock().await;
            match eof_scans.get(scan_key).cloned() {
                Some(state) if matches_context(&state) => (state, true),
                Some(_) => {
                    eof_scans.remove(scan_key);
                    return Ok(ResumedOversizedScan::None);
                }
                None => return Ok(ResumedOversizedScan::None),
            }
        };
        if state.identity != identity {
            if state.identity.device != identity.device
                || state.identity.inode != identity.inode
                || identity.size < state.next_cursor
            {
                if from_eof {
                    self.eof_oversized_scans.lock().await.remove(scan_key);
                } else {
                    self.oversized_scans.lock().await.remove(scan_key);
                }
                return Ok(ResumedOversizedScan::None);
            }
            root.revalidate_file(relative, identity)
                .map_err(map_source_read)?;
            if !state.tail_anchor.is_empty() {
                let anchor_start = state
                    .next_cursor
                    .checked_sub(state.tail_anchor.len() as u64)
                    .ok_or(SessionImportError::Changed)?;
                let anchor = root
                    .read_range(
                        relative,
                        identity,
                        anchor_start,
                        state.tail_anchor.len(),
                        deadline,
                    )
                    .map_err(map_source_read)?;
                if anchor.bytes != state.tail_anchor {
                    self.mark_source_replaced(current, identity).await?;
                    return Err(SessionImportError::Changed);
                }
            }
            state.identity = identity;
            if from_eof && state.next_cursor == range_end {
                let _ = self.save_eof_oversized_scan(scan_key.clone(), state).await;
                return Ok(ResumedOversizedScan::WaitingAtEof);
            }
        }
        if state.next_cursor == range_end {
            let _ = self.save_eof_oversized_scan(scan_key.clone(), state).await;
            return Ok(ResumedOversizedScan::WaitingAtEof);
        }
        Ok(ResumedOversizedScan::Resume(state))
    }

    async fn save_oversized_scan(
        &self,
        key: (String, ImportRangeKind),
        state: OversizedScanState,
    ) -> bool {
        self.eof_oversized_scans.lock().await.remove(&key);
        let mut scans = self.oversized_scans.lock().await;
        insert_bounded_oversized_scan(
            &mut scans,
            key,
            state,
            crate::maintenance::PER_LANE_LIMIT,
            ScanCapPolicy::RejectWhenFull,
        )
    }

    async fn save_eof_oversized_scan(
        &self,
        key: (String, ImportRangeKind),
        state: OversizedScanState,
    ) -> bool {
        self.oversized_scans.lock().await.remove(&key);
        let mut scans = self.eof_oversized_scans.lock().await;
        insert_bounded_oversized_scan(
            &mut scans,
            key,
            state,
            MAX_EOF_OVERSIZED_SCANS,
            ScanCapPolicy::EvictOldestTouched,
        )
    }

    async fn remove_oversized_scan(&self, key: &(String, ImportRangeKind)) {
        self.oversized_scans.lock().await.remove(key);
        self.eof_oversized_scans.lock().await.remove(key);
    }

    async fn clear_oversized_scans(&self, session_key: &str) {
        self.oversized_scans
            .lock()
            .await
            .retain(|(key, _), _| key != session_key);
        self.eof_oversized_scans
            .lock()
            .await
            .retain(|(key, _), _| key != session_key);
    }

    async fn advance(
        &self,
        current: &SessionImportCurrent,
        body_state: SessionBodyState,
        reason: BodyStateReason,
    ) -> Result<(), SessionImportError> {
        let job = if body_state == SessionBodyState::Partial
            || matches!(
                body_state,
                SessionBodyState::Imported
                    | SessionBodyState::SourceReplaced
                    | SessionBodyState::Failed
                    | SessionBodyState::BlockedUnapproved
                    | SessionBodyState::BlockedUntrusted
                    | SessionBodyState::BlockedScopeUnresolved
            ) {
            self.context(&current.source_key()).await?.job
        } else {
            None
        };
        let occurred_at_us = now_us()?;
        let command = self.body_state_command(current, job, body_state, reason, occurred_at_us)?;
        self.writer
            .commit(command, occurred_at_us)
            .await
            .map_err(|_| SessionImportError::Persistence)?;
        if !matches!(
            body_state,
            SessionBodyState::Queued | SessionBodyState::Importing | SessionBodyState::Partial
        ) {
            self.next_body.lock().await.remove(&current.source_key());
            self.clear_oversized_scans(&current.source_key()).await;
            self.clear_closed_fence_scan(&current.source_key()).await;
        }
        Ok(())
    }

    fn body_state_command(
        &self,
        current: &SessionImportCurrent,
        job: Option<DurableJob>,
        body_state: SessionBodyState,
        reason: BodyStateReason,
        occurred_at_us: i64,
    ) -> Result<JournalCommand, SessionImportError> {
        let request_id = RequestId::new_v7();
        let event = SessionImportEvent {
            source_instance_id: current.source_instance_id.clone(),
            session_id: current.session_id.clone(),
            revision: current.revision + 1,
            predecessor_revision: Some(current.revision),
            occurred_at_us,
            event: SessionImportEventKind::BodyStateAdvanced { body_state, reason },
        };
        let mut payloads = vec![JournalPayload::SessionImportEventRecorded(Box::new(event))];
        let completed_partial = body_state == SessionBodyState::Partial
            && reason == BodyStateReason::ApprovalUnavailable;
        if completed_partial {
            if let Some(mut job) = job {
                job.state = JobStatus::Succeeded;
                job.lease_until_us = None;
                job.terminal = Some(Box::new(terminal_audit(
                    JobTerminalOutcome::Succeeded,
                    JobTerminalReason::Completed,
                    &current.source_key(),
                )));
                payloads.push(JournalPayload::JobState(job));
            }
        } else if body_state == SessionBodyState::Partial {
            if let Some(mut job) = job {
                job.state = JobStatus::Queued;
                job.lease_until_us = None;
                job.terminal = None;
                payloads.push(JournalPayload::JobState(job));
            }
        } else if matches!(
            body_state,
            SessionBodyState::Imported
                | SessionBodyState::SourceReplaced
                | SessionBodyState::Failed
                | SessionBodyState::BlockedUnapproved
                | SessionBodyState::BlockedUntrusted
                | SessionBodyState::BlockedScopeUnresolved
        ) && let Some(mut job) = job
        {
            job.state = if body_state == SessionBodyState::Imported {
                JobStatus::Succeeded
            } else {
                JobStatus::Failed
            };
            job.lease_until_us = None;
            job.terminal = Some(Box::new(terminal_audit(
                if body_state == SessionBodyState::Imported {
                    JobTerminalOutcome::Succeeded
                } else {
                    JobTerminalOutcome::Failed
                },
                match reason {
                    BodyStateReason::Completed => JobTerminalReason::Completed,
                    BodyStateReason::BudgetExhausted => JobTerminalReason::BudgetExhausted,
                    BodyStateReason::SourceReplaced => JobTerminalReason::SourceReplaced,
                    BodyStateReason::ApprovalUnavailable => JobTerminalReason::Revoked,
                    BodyStateReason::ImportFailed => JobTerminalReason::IntegrityFailure,
                    BodyStateReason::TrustUnavailable | BodyStateReason::ScopeUnresolved => {
                        JobTerminalReason::SourceUnavailable
                    }
                    BodyStateReason::Requested | BodyStateReason::Started => {
                        JobTerminalReason::IntegrityFailure
                    }
                },
                &current.source_key(),
            )));
            payloads.push(JournalPayload::JobState(job));
        }
        let events = payloads
            .into_iter()
            .map(|payload| JournalEventDraft {
                occurred_at_us,
                source_kind: SourceKind::System,
                scope: EventScope {
                    session_id: Some(current.session_id.clone()),
                    ..EventScope::default()
                },
                causation_id: None,
                correlation_id: None,
                effective_config_hash: self.runtime.effective_config_hash,
                algorithm_revision: "session_import_v1".into(),
                payload,
            })
            .collect();
        let command = JournalCommand::new(
            CommandId::from_uuid(request_id.as_uuid())
                .map_err(|_| SessionImportError::Persistence)?,
            events,
        )
        .map_err(|_| SessionImportError::Persistence)?;
        Ok(command)
    }

    fn authorized_source(
        &self,
        report: &CodexCapabilities,
        context: &SessionImportContext,
        deadline: Instant,
    ) -> Result<(ConfinedRoot, PathBuf, ConfinedFileIdentity), SessionImportError> {
        let current = &context.current;
        if context.repository_purged
            || !matches!(
                current.body_state,
                SessionBodyState::Queued | SessionBodyState::Importing | SessionBodyState::Partial
            )
        {
            return Err(SessionImportError::Unavailable);
        }
        let root_kind = session_root_kind_for_format(&current.metadata.source_format)
            .ok_or(SessionImportError::Unavailable)?;
        let qualified_roots = qualified_roots_for_kind(report, root_kind);
        if qualified_roots.is_empty() {
            return Err(SessionImportError::Unavailable);
        }
        let relative = PathBuf::from(&current.metadata.source_path);
        let parent = relative.parent().filter(|dir| !dir.as_os_str().is_empty());
        let file_name = relative
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or(SessionImportError::Unsupported)?;
        let (thread, expected_source) = source_ids_from_relative(root_kind, &relative)
            .map_err(|_| SessionImportError::Unavailable)?;
        if thread != current.session_id
            || current
                .source_instance_id
                .as_ref()
                .is_some_and(|source| source != &expected_source)
        {
            return Err(SessionImportError::Unavailable);
        }
        let mut exact_matches = Vec::new();
        let mut saw_larger = false;
        let mut saw_other_error: Option<SessionImportError> = None;
        for qualified in qualified_roots {
            let root = match ConfinedRoot::open_external_source(qualified.path()) {
                Ok(root) => root,
                Err(_) => {
                    saw_other_error.get_or_insert(SessionImportError::Unavailable);
                    continue;
                }
            };
            match root.probe_regular_file(&relative, deadline) {
                Ok(None) => continue,
                Ok(Some(_)) => {}
                Err(error) => {
                    saw_other_error.get_or_insert_with(|| map_source_read(error));
                    continue;
                }
            }
            let entries = match root.list_directory(parent, 4096, deadline) {
                Ok(entries) => entries,
                Err(error) => {
                    saw_other_error.get_or_insert_with(|| map_source_read(error));
                    continue;
                }
            };
            let mut matches = entries.iter().filter(|entry| {
                entry.name == file_name && entry.entry_type == ConfinedEntryType::File
            });
            let Some(identity) = matches.next().map(|entry| entry.identity) else {
                continue;
            };
            if matches.next().is_some() {
                return Err(SessionImportError::Changed);
            }
            if identity.size == current.metadata.file_size
                && session_source_fingerprint(identity).to_string()
                    == current.metadata.source_fingerprint
            {
                exact_matches.push((root, identity));
            } else if identity.size > current.metadata.file_size {
                saw_larger = true;
            }
        }
        let (root, identity) = match exact_matches.len() {
            1 => exact_matches.pop().ok_or(SessionImportError::Changed)?,
            0 if saw_larger => return Err(SessionImportError::Unavailable),
            0 => return Err(saw_other_error.unwrap_or(SessionImportError::Changed)),
            _ => return Err(SessionImportError::Changed),
        };
        if !crate::session_import::source_ingest_read_allowed(report, context, deadline) {
            return Err(SessionImportError::Unavailable);
        }
        Ok((root, relative, identity))
    }

    #[allow(clippy::too_many_arguments)]
    async fn load_pi_fork_prefix_state(
        &self,
        report: &CodexCapabilities,
        context: &SessionImportContext,
        root: &ConfinedRoot,
        relative: &Path,
        identity: ConfinedFileIdentity,
        offset: u64,
        deadline: Instant,
    ) -> Option<PiForkPrefixState> {
        let file_name = relative.file_name()?.to_str()?;
        let mut header_budget = MAX_RECORD_BYTES + 1;
        let header_bytes = root
            .read_first_record(
                relative,
                identity,
                MAX_RECORD_BYTES,
                &mut header_budget,
                deadline,
            )
            .ok()?;
        let header =
            evertrace_pi::session_import::parse_session_header(file_name, &header_bytes).ok()?;
        let parent_session = header.parent_session.as_deref()?;
        let (parent_root_path, parent_rel) =
            evertrace_pi::session_import::pi_session_path(parent_session).ok()?;
        if parent_rel == relative {
            return None;
        }
        let parent_confined = ConfinedRoot::open_external_source(&parent_root_path).ok()?;
        if parent_confined.identity() != root.identity() {
            return None;
        }
        let parent_identity = root.probe_regular_file(&parent_rel, deadline).ok()??;
        if parent_identity.device == identity.device && parent_identity.inode == identity.inode {
            return None;
        }
        let parent_name = parent_rel.file_name()?.to_str()?;
        let mut parent_header_budget = MAX_RECORD_BYTES + 1;
        let parent_header_bytes = root
            .read_first_record(
                &parent_rel,
                parent_identity,
                MAX_RECORD_BYTES,
                &mut parent_header_budget,
                deadline,
            )
            .ok()?;
        let parent_header =
            evertrace_pi::session_import::parse_session_header(parent_name, &parent_header_bytes)
                .ok()?;
        if parent_header.cwd != header.cwd || parent_header.id == header.id {
            return None;
        }
        let parent_key = format!("session-pi:{}", parent_header.id);
        let parent_ctx = self
            .writer
            .session_import_context(&parent_key)
            .await
            .ok()
            .flatten()?;
        let fork_current = &context.current;
        let parent_current = &parent_ctx.current;
        if parent_ctx.repository_purged
            || parent_current.access_decision == Some(SessionAccessDecision::Revoked)
            || parent_current.metadata.source_format != PI_SOURCE_FORMAT
            || parent_current.metadata.metadata_state != MetadataState::Indexed
            || Path::new(&parent_current.metadata.source_path) != parent_rel.as_path()
            || parent_current.metadata.source_fingerprint
                != session_source_fingerprint(parent_identity).to_string()
            || parent_current.metadata.resolved_repository_instance_id
                != fork_current.metadata.resolved_repository_instance_id
            || parent_current.metadata.resolved_worktree_instance_id
                != fork_current.metadata.resolved_worktree_instance_id
            || (parent_current.metadata.workspace_resolution_kind
                != WorkspaceResolutionKind::Repository
                && parent_current.access_decision != Some(SessionAccessDecision::Approved))
            || !crate::session_import::source_read_allowed(report, &parent_ctx, deadline)
        {
            return None;
        }
        let imported_ranges = parent_durably_imported_ranges(&parent_ctx, parent_identity.size);
        if imported_ranges.is_empty() {
            return None;
        }
        let parent_ids = scan_pi_parent_entry_ids(
            root,
            &parent_rel,
            parent_identity,
            &imported_ranges,
            deadline,
        )?;
        if parent_ids.is_empty() {
            return None;
        }
        if offset > 0
            && !pi_prefix_matches_parent(root, relative, identity, offset, &parent_ids, deadline)
        {
            return None;
        }
        Some(PiForkPrefixState {
            parent_ids,
            in_prefix: true,
        })
    }
}

fn import_ranges(context: &SessionImportContext) -> Result<Vec<ImportRange>, SessionImportError> {
    let current = &context.current;
    let watermark = context.watermark.as_ref();
    if let Some(origin) = current.metadata.prospective_origin.as_ref() {
        let Some(fence) = origin.record_start else {
            return Ok(Vec::new());
        };
        if fence > current.metadata.file_size
            || origin.observed_end > fence
            || watermark.is_some_and(|value| {
                value
                    .earlier_prefix
                    .as_ref()
                    .is_none_or(|prefix| prefix.fence_byte != fence)
            })
        {
            return Err(SessionImportError::Changed);
        }
        let (suffix_end, prefix_end) = match watermark {
            Some(value) => {
                let prefix = value
                    .earlier_prefix
                    .as_ref()
                    .ok_or(SessionImportError::Changed)?;
                let suffix_end = if value.confirmed_prefix_digest.is_some() {
                    if value.source_sequence <= fence {
                        return Err(SessionImportError::Changed);
                    }
                    value.source_sequence
                } else {
                    if value.source_sequence != fence {
                        return Err(SessionImportError::Changed);
                    }
                    fence
                };
                (suffix_end, prefix.through_byte)
            }
            None => (fence, 0),
        };
        if suffix_end > current.metadata.file_size || prefix_end > fence {
            return Err(SessionImportError::Changed);
        }
        let mut ranges = Vec::new();
        let suffix_allowed = !origin.closed || closed_origin_manual_import_allowed(current);
        if suffix_end < current.metadata.file_size && suffix_allowed {
            ranges.push(ImportRange {
                kind: ImportRangeKind::ProspectiveSuffix,
                start: suffix_end,
                end: current.metadata.file_size,
                chain_start: fence,
            });
        }
        if prefix_end < fence && prefix_accessible(current, fence) {
            ranges.push(ImportRange {
                kind: ImportRangeKind::HistoricalPrefix,
                start: prefix_end,
                end: fence,
                chain_start: 0,
            });
        }
        return Ok(ranges);
    }
    if watermark.is_some_and(|value| value.earlier_prefix.is_some()) {
        return Err(SessionImportError::Changed);
    }
    let committed_end = watermark.map_or(0, |value| value.source_sequence);
    if committed_end > current.metadata.file_size {
        return Err(SessionImportError::Changed);
    }
    if committed_end == current.metadata.file_size {
        return Ok(Vec::new());
    }
    Ok(vec![ImportRange {
        kind: ImportRangeKind::Whole,
        start: committed_end,
        end: current.metadata.file_size,
        chain_start: 0,
    }])
}

fn closed_origin_manual_import_allowed(current: &SessionImportCurrent) -> bool {
    current.metadata.source_format == AGY_SOURCE_FORMAT
        && current.metadata.workspace_resolution_kind == WorkspaceResolutionKind::Repository
        && current.metadata.metadata_state == MetadataState::Indexed
        && current.access_decision == Some(SessionAccessDecision::Approved)
}

fn prefix_accessible(current: &SessionImportCurrent, fence: u64) -> bool {
    fence != 0
        && current
            .import_scope(&EvidenceByteRange { start: 0, end: 1 }, None, None)
            .is_ok()
}

fn import_scope_for_range(
    context: &SessionImportContext,
    range: &EvidenceByteRange,
) -> Result<(Option<String>, Option<String>), SessionImportError> {
    let current = &context.current;
    let origin = current.metadata.prospective_origin.as_ref();
    let snapshot = origin.and_then(|origin| {
        context
            .read_snapshots
            .iter()
            .find(|snapshot| snapshot.worktree_snapshot_id == origin.snapshot_ref)
    });
    let worktree = snapshot.and_then(|snapshot| {
        context
            .read_worktrees
            .iter()
            .find(|worktree| worktree.worktree_instance_id == snapshot.worktree_instance_id)
    });
    let (repository, worktree) = current
        .import_scope(range, snapshot, worktree)
        .map_err(|_| SessionImportError::Unavailable)?;
    Ok((
        repository.map(|value| value.to_string()),
        worktree.map(|value| value.to_string()),
    ))
}

fn imported_range_progress(
    context: &SessionImportContext,
    range: &ImportRange,
) -> Result<(u64, Option<String>), SessionImportError> {
    let Some(watermark) = context.watermark.as_ref() else {
        return Ok((0, None));
    };
    match range.kind {
        ImportRangeKind::Whole => Ok((
            watermark.source_sequence,
            watermark.confirmed_prefix_digest.clone(),
        )),
        ImportRangeKind::ProspectiveSuffix => {
            let prefix = watermark
                .earlier_prefix
                .as_ref()
                .filter(|prefix| prefix.fence_byte == range.chain_start)
                .ok_or(SessionImportError::Changed)?;
            if watermark.confirmed_prefix_digest.is_some() {
                Ok((
                    watermark.source_sequence,
                    watermark.confirmed_prefix_digest.clone(),
                ))
            } else if watermark.source_sequence == range.chain_start {
                Ok((range.chain_start, None))
            } else {
                let _ = prefix;
                Err(SessionImportError::Changed)
            }
        }
        ImportRangeKind::HistoricalPrefix => {
            let prefix = watermark
                .earlier_prefix
                .as_ref()
                .filter(|prefix| prefix.fence_byte == range.end)
                .ok_or(SessionImportError::Changed)?;
            Ok((prefix.through_byte, prefix.digest.clone()))
        }
    }
}

fn finished_import_state(
    context: &SessionImportContext,
) -> Result<Option<(SessionBodyState, BodyStateReason)>, SessionImportError> {
    let current = &context.current;
    let watermark = context.watermark.as_ref();
    let Some(origin) = current.metadata.prospective_origin.as_ref() else {
        let end = watermark.map_or(0, |value| value.source_sequence);
        return Ok((end == current.metadata.file_size)
            .then_some((SessionBodyState::Imported, BodyStateReason::Completed)));
    };
    let Some(fence) = origin.record_start else {
        return Ok(None);
    };
    let suffix_end = watermark.map_or(fence, |value| {
        if value.confirmed_prefix_digest.is_some() {
            value.source_sequence
        } else {
            fence
        }
    });
    let prefix_end = watermark
        .and_then(|value| value.earlier_prefix.as_ref())
        .map_or(0, |prefix| prefix.through_byte);
    let suffix_allowed = !origin.closed || closed_origin_manual_import_allowed(current);
    let suffix_complete = !suffix_allowed || suffix_end == current.metadata.file_size;
    let prefix_complete = prefix_end == fence;
    if suffix_complete && (prefix_complete || !prefix_accessible(current, fence)) {
        let imported =
            prefix_complete && suffix_allowed && suffix_end == current.metadata.file_size;
        return Ok(Some((
            if imported {
                SessionBodyState::Imported
            } else {
                SessionBodyState::Partial
            },
            if imported {
                BodyStateReason::Completed
            } else {
                BodyStateReason::ApprovalUnavailable
            },
        )));
    }
    Ok(None)
}

fn map_source_read(error: evertrace_capture::ConfinedReadError) -> SessionImportError {
    match error {
        evertrace_capture::ConfinedReadError::Changed => SessionImportError::Changed,
        evertrace_capture::ConfinedReadError::Deadline
        | evertrace_capture::ConfinedReadError::LimitExceeded { .. } => SessionImportError::Budget,
        _ => SessionImportError::Unavailable,
    }
}

fn terminal_audit(
    outcome: JobTerminalOutcome,
    reason: JobTerminalReason,
    session_id: &str,
) -> JobTerminalAudit {
    JobTerminalAudit {
        outcome,
        reason,
        result_ref: Some(format!("session_import:{session_id}")),
    }
}

#[derive(Clone, Copy)]
struct RecordVisibility {
    source_time: Option<evertrace_codex::source_time::ParsedSourceTimestamp>,
    role: ObservationRole,
    unsupported: Option<UnsupportedRecordClassification>,
    surface_eligible: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordKind {
    #[serde(rename = "ordinal")]
    _ordinal: Option<u64>,
    #[serde(rename = "type")]
    record_type: String,
    payload: serde_json::Value,
    timestamp: Option<String>,
    metadata: Option<ResponseMetadata>,
}

// Fixed history wire at 3d2ee51ca2d5db578f328aa75e20aa22c0197c9a:
// history/src/{lib,rollout_payload}.rs. These fields are archive metadata only;
// response items remain Other and cannot enter Message-only synthesis.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseMetadata {
    #[serde(default, rename = "client_authored")]
    _client_authored: bool,
    #[serde(rename = "fallback_token_limit_override")]
    _fallback_token_limit_override: Option<usize>,
    #[serde(rename = "retained_source")]
    _retained_source: Option<serde::de::IgnoredAny>,
    #[serde(rename = "user_input_order")]
    _user_input_order: Option<u64>,
    #[serde(rename = "mcp_attribution")]
    _mcp_attribution: Option<serde::de::IgnoredAny>,
}

// Closed source shapes from protocol/src/{protocol,items,user_input}.rs. Completed
// command records remain ImportedClaim evidence, not Host/Work or outcome authority.
// Unknown/complex content stays Other; no item becomes a message by resemblance.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletedItemEvent {
    #[serde(rename = "type")]
    _event_type: String,
    #[serde(rename = "thread_id")]
    _thread_id: String,
    #[serde(rename = "turn_id")]
    _turn_id: String,
    item: CompletedItem,
    #[serde(rename = "started_at_ms")]
    _started_at_ms: Option<i64>,
    #[serde(default, rename = "completed_at_ms")]
    _completed_at_ms: i64,
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum CompletedItem {
    UserMessage {
        #[serde(rename = "id")]
        _id: String,
        #[serde(rename = "client_id")]
        _client_id: Option<String>,
        content: Vec<UserText>,
    },
    AgentMessage {
        #[serde(rename = "id")]
        _id: String,
        content: Vec<AgentText>,
        #[serde(rename = "phase")]
        _phase: Option<MessagePhase>,
        #[serde(rename = "memory_citation")]
        _memory_citation: Option<MessageCitation>,
        #[serde(rename = "delivery")]
        _delivery: Option<MessageDelivery>,
        #[serde(rename = "questions")]
        _questions: Option<Vec<MessageQuestion>>,
    },
    CommandExecution {
        #[serde(rename = "id")]
        _id: String,
        #[serde(rename = "process_id")]
        _process_id: Option<String>,
        #[serde(rename = "command")]
        _command: Vec<String>,
        #[serde(rename = "cwd")]
        _cwd: String,
        #[serde(rename = "parsed_cmd")]
        _parsed_cmd: Vec<serde::de::IgnoredAny>,
        #[serde(rename = "source")]
        _source: CommandSource,
        #[serde(rename = "status")]
        _status: CommandStatus,
        #[serde(rename = "aggregated_output")]
        _aggregated_output: Option<String>,
        #[serde(rename = "exit_code")]
        _exit_code: Option<i32>,
        #[serde(rename = "duration")]
        _duration: Option<std::time::Duration>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum CommandSource {
    Agent,
    UserShell,
    UnifiedExecStartup,
    UnifiedExecInteraction,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum CommandStatus {
    Completed,
    Failed,
    Declined,
}

// Optional display fields are source content, never authority or adoption proof.
// Shapes follow the same fixed protocol/src/{items,memory_citation}.rs wire.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageCitation {
    #[serde(rename = "entries")]
    _entries: Vec<MessageCitationEntry>,
    #[serde(rename = "rolloutIds")]
    _rollout_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageCitationEntry {
    #[serde(rename = "path")]
    _path: String,
    #[serde(rename = "lineStart")]
    _line_start: u32,
    #[serde(rename = "lineEnd")]
    _line_end: u32,
    #[serde(rename = "note")]
    _note: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum MessageDelivery {
    Async,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageQuestion {
    #[serde(rename = "title")]
    _title: String,
    #[serde(rename = "options")]
    _options: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum MessagePhase {
    Commentary,
    FinalAnswer,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum UserText {
    Text {
        text: String,
        #[serde(default, rename = "text_elements")]
        _text_elements: Vec<TextElement>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextElement {
    #[serde(rename = "byte_range")]
    _byte_range: TextByteRange,
    #[serde(rename = "placeholder")]
    _placeholder: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextByteRange {
    #[serde(rename = "start")]
    _start: usize,
    #[serde(rename = "end")]
    _end: usize,
}

#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum AgentText {
    Text { text: String },
}

fn completed_item_visibility(payload: &serde_json::Value) -> RecordVisibility {
    let role = CompletedItemEvent::deserialize(payload)
        .ok()
        .and_then(|event| match event.item {
            CompletedItem::UserMessage { content, .. } => content
                .iter()
                .any(|UserText::Text { text, .. }| !text.trim().is_empty())
                .then_some(ObservationRole::Message),
            CompletedItem::AgentMessage { content, .. } => content
                .iter()
                .any(|AgentText::Text { text }| !text.trim().is_empty())
                .then_some(ObservationRole::Message),
            CompletedItem::CommandExecution { .. } => Some(ObservationRole::Result),
        });
    let supported = role.is_some();
    RecordVisibility {
        source_time: None,
        role: role.unwrap_or(ObservationRole::Other),
        unsupported: (!supported).then_some(
            if payload["item"]["type"].as_str() == Some("Reasoning") {
                UnsupportedRecordClassification::Reasoning
            } else {
                UnsupportedRecordClassification::UnknownRecordType
            },
        ),
        surface_eligible: supported,
    }
}

struct PiForkPrefixState {
    parent_ids: HashSet<String>,
    in_prefix: bool,
}

fn insert_bounded_oversized_scan(
    scans: &mut BTreeMap<(String, ImportRangeKind), OversizedScanState>,
    key: (String, ImportRangeKind),
    state: OversizedScanState,
    capacity: usize,
    policy: ScanCapPolicy,
) -> bool {
    if !scans.contains_key(&key) && scans.len() >= capacity {
        match policy {
            ScanCapPolicy::RejectWhenFull => return false,
            ScanCapPolicy::EvictOldestTouched => {
                if let Some(oldest_key) = scans
                    .iter()
                    .min_by_key(|(_, entry)| entry.touched_at)
                    .map(|(k, _)| k.clone())
                {
                    scans.remove(&oldest_key);
                }
            }
        }
    }
    scans.insert(key, state);
    true
}

fn tail_anchor_slice(bytes: &[u8]) -> Vec<u8> {
    let start = bytes.len().saturating_sub(OVERSIZED_TAIL_ANCHOR_BYTES);
    bytes[start..].to_vec()
}

fn update_tail_anchor(tail_anchor: &mut Vec<u8>, chunk: &[u8]) {
    if chunk.len() >= OVERSIZED_TAIL_ANCHOR_BYTES {
        *tail_anchor = tail_anchor_slice(chunk);
        return;
    }
    let combined = tail_anchor.len() + chunk.len();
    if combined > OVERSIZED_TAIL_ANCHOR_BYTES {
        tail_anchor.drain(..combined - OVERSIZED_TAIL_ANCHOR_BYTES);
    }
    tail_anchor.extend_from_slice(chunk);
}

enum OversizedLineScan {
    Found {
        line_end: u64,
        leftover: Vec<u8>,
        next_cursor: u64,
    },
    Paused {
        next_cursor: u64,
        scanned_bytes: u64,
        tail_anchor: Vec<u8>,
    },
    IncompleteAtEof {
        next_cursor: u64,
        scanned_bytes: u64,
        tail_anchor: Vec<u8>,
    },
}

#[allow(clippy::too_many_arguments)]
fn scan_oversized_pi_line_end(
    root: &ConfinedRoot,
    relative: &Path,
    identity: ConfinedFileIdentity,
    line_start: u64,
    buffered_len: u64,
    mut cursor: u64,
    range_end: u64,
    max_record_bytes: Option<u64>,
    mut tail_anchor: Vec<u8>,
    consumed: &mut usize,
    max_bytes: usize,
    deadline: Instant,
) -> Result<OversizedLineScan, SessionImportError> {
    let mut total_len = buffered_len;
    if max_record_bytes.is_some_and(|limit| total_len > limit) {
        return Err(SessionImportError::Unsupported);
    }
    while cursor < range_end {
        if Instant::now() >= deadline || *consumed >= max_bytes {
            return Ok(OversizedLineScan::Paused {
                next_cursor: cursor,
                scanned_bytes: total_len,
                tail_anchor,
            });
        }
        let budget_remaining = max_bytes - *consumed;
        let max_len = CHUNK_BYTES
            .min(budget_remaining)
            .min(usize::try_from(range_end - cursor).map_err(|_| SessionImportError::Budget)?);
        let chunk_start = cursor;
        let chunk = match root.read_range(relative, identity, cursor, max_len, deadline) {
            Ok(chunk) => chunk,
            Err(evertrace_capture::ConfinedReadError::Deadline) => {
                return Ok(OversizedLineScan::Paused {
                    next_cursor: cursor,
                    scanned_bytes: total_len,
                    tail_anchor,
                });
            }
            Err(error) => return Err(map_source_read(error)),
        };
        if chunk.bytes.is_empty() && !chunk.eof {
            return Err(SessionImportError::Changed);
        }
        *consumed = consumed.saturating_add(chunk.bytes.len());
        if let Some(pos) = chunk.bytes.iter().position(|byte| *byte == b'\n') {
            let line_end = chunk_start
                .checked_add(u64::try_from(pos + 1).map_err(|_| SessionImportError::Budget)?)
                .ok_or(SessionImportError::Budget)?;
            if max_record_bytes.is_some_and(|limit| line_end.saturating_sub(line_start) > limit) {
                return Err(SessionImportError::Unsupported);
            }
            return Ok(OversizedLineScan::Found {
                line_end,
                leftover: chunk.bytes[pos + 1..].to_vec(),
                next_cursor: chunk.next_offset,
            });
        }
        update_tail_anchor(&mut tail_anchor, &chunk.bytes);
        total_len = total_len
            .checked_add(u64::try_from(chunk.bytes.len()).map_err(|_| SessionImportError::Budget)?)
            .ok_or(SessionImportError::Unsupported)?;
        if max_record_bytes.is_some_and(|limit| total_len > limit) {
            return Err(SessionImportError::Unsupported);
        }
        cursor = chunk.next_offset;
        if chunk.eof && cursor < range_end {
            return Err(SessionImportError::Changed);
        }
    }
    Ok(OversizedLineScan::IncompleteAtEof {
        next_cursor: cursor,
        scanned_bytes: total_len,
        tail_anchor,
    })
}

fn parent_durably_imported_ranges(
    parent_ctx: &SessionImportContext,
    file_size: u64,
) -> Vec<(u64, u64)> {
    let current = &parent_ctx.current;
    if !matches!(
        current.body_state,
        SessionBodyState::Imported | SessionBodyState::Partial | SessionBodyState::Importing
    ) {
        return Vec::new();
    }
    let Some(wm) = parent_ctx.watermark.as_ref() else {
        return Vec::new();
    };
    if wm.source_revision != current.metadata.source_revision {
        return Vec::new();
    }
    if let Some(origin) = current.metadata.prospective_origin.as_ref() {
        let Some(fence) = origin.record_start else {
            return Vec::new();
        };
        let Some(prefix) = wm.earlier_prefix.as_ref() else {
            return Vec::new();
        };
        if prefix.fence_byte != fence {
            return Vec::new();
        }
        let mut ranges = Vec::new();
        let prefix_end = prefix.through_byte.min(fence).min(file_size);
        if prefix_end > 0 {
            ranges.push((0, prefix_end));
        }
        if wm.confirmed_prefix_digest.is_some() && wm.source_sequence > fence {
            let suffix_end = wm.source_sequence.min(file_size);
            if suffix_end > fence {
                ranges.push((fence, suffix_end));
            }
        }
        return ranges;
    }
    if wm.earlier_prefix.is_some() {
        return Vec::new();
    }
    let end = wm.source_sequence.min(file_size);
    if end > 0 { vec![(0, end)] } else { Vec::new() }
}

fn scan_pi_body_lines(
    root: &ConfinedRoot,
    rel: &Path,
    identity: ConfinedFileIdentity,
    limit_offset: u64,
    deadline: Instant,
    mut on_body_line: impl FnMut(u64, u64, &[u8]) -> bool,
) -> Option<bool> {
    let mut cursor = 0_u64;
    let mut pending_start = 0_u64;
    let mut pending = Vec::new();
    let mut seen_header = false;
    let mut skipping_oversized = false;
    let mut oversized_start = 0_u64;
    let mut read_total = 0_usize;
    while cursor < limit_offset {
        if Instant::now() >= deadline || read_total >= MAX_FORK_PARENT_SCAN_BYTES {
            return None;
        }
        let max_len = CHUNK_BYTES
            .min(MAX_FORK_PARENT_SCAN_BYTES - read_total)
            .min(usize::try_from(limit_offset - cursor).ok()?);
        let chunk_start = cursor;
        let chunk = root
            .read_range(rel, identity, cursor, max_len, deadline)
            .ok()?;
        if chunk.bytes.is_empty() {
            return None;
        }
        read_total += chunk.bytes.len();
        cursor = chunk.next_offset;
        if skipping_oversized {
            if let Some(pos) = chunk.bytes.iter().position(|byte| *byte == b'\n') {
                let line_end = chunk_start.checked_add(u64::try_from(pos + 1).ok()?)?;
                skipping_oversized = false;
                if seen_header && !on_body_line(oversized_start, line_end, b"") {
                    return None;
                }
                pending.extend_from_slice(&chunk.bytes[pos + 1..]);
                pending_start = line_end;
            } else {
                continue;
            }
        } else {
            pending.extend_from_slice(&chunk.bytes);
        }
        let mut used = 0_usize;
        while let Some(pos) = pending[used..].iter().position(|byte| *byte == b'\n') {
            let end = used + pos;
            let line_start = pending_start.checked_add(u64::try_from(used).ok()?)?;
            let line_end = line_start.checked_add(u64::try_from(end - used + 1).ok()?)?;
            if !seen_header {
                if end - used > MAX_RECORD_BYTES {
                    return None;
                }
                seen_header = true;
            } else if end - used > MAX_RECORD_BYTES {
                if !on_body_line(line_start, line_end, b"") {
                    return None;
                }
            } else if !on_body_line(line_start, line_end, &pending[used..end]) {
                return None;
            }
            used = end + 1;
        }
        pending.drain(..used);
        pending_start = pending_start.checked_add(u64::try_from(used).ok()?)?;
        if pending.len() > MAX_RECORD_BYTES {
            if !seen_header {
                return None;
            }
            oversized_start = pending_start;
            pending.clear();
            skipping_oversized = true;
        }
    }
    Some(seen_header && pending.is_empty() && !skipping_oversized)
}

fn scan_pi_parent_entry_ids(
    root: &ConfinedRoot,
    parent_rel: &Path,
    parent_identity: ConfinedFileIdentity,
    imported_ranges: &[(u64, u64)],
    deadline: Instant,
) -> Option<HashSet<String>> {
    let limit_offset = imported_ranges
        .iter()
        .map(|&(_, end)| end)
        .max()
        .unwrap_or(0)
        .min(parent_identity.size);
    if limit_offset == 0 {
        return None;
    }
    let mut ids = HashSet::new();
    scan_pi_body_lines(
        root,
        parent_rel,
        parent_identity,
        limit_offset,
        deadline,
        |line_start, line_end, line| {
            if imported_ranges
                .iter()
                .any(|&(start, end)| line_start >= start && line_end <= end)
                && let Some(entry_id) = evertrace_pi::session_import::extract_entry_id(line)
            {
                ids.insert(entry_id);
                if ids.len() > MAX_FORK_PARENT_ENTRY_IDS {
                    return false;
                }
            }
            true
        },
    )?;
    root.revalidate_file(parent_rel, parent_identity).ok()?;
    Some(ids)
}

fn pi_prefix_matches_parent(
    root: &ConfinedRoot,
    relative: &Path,
    identity: ConfinedFileIdentity,
    offset: u64,
    parent_ids: &HashSet<String>,
    deadline: Instant,
) -> bool {
    scan_pi_body_lines(root, relative, identity, offset, deadline, |_, _, line| {
        evertrace_pi::session_import::extract_entry_id(line)
            .is_some_and(|id| parent_ids.contains(&id))
    })
    .unwrap_or(false)
}

struct ImportRecordBuilder<'a> {
    runtime: &'a RuntimeSnapshot,
    key: &'a DeviceKey,
    context: &'a SessionImportContext,
    previous_revision: Option<&'a SourceRevision>,
    max_records: usize,
    records: Vec<(SpoolRecord, Vec<u8>)>,
}

fn is_coalesceable_session_noise(source_format: &str, visibility: RecordVisibility) -> bool {
    if source_format == AGY_SOURCE_FORMAT && visibility.surface_eligible {
        return false;
    }
    visibility.unsupported.is_none()
        && matches!(
            visibility.role,
            ObservationRole::StateProbe | ObservationRole::Intent | ObservationRole::Result
        )
}

impl ImportRecordBuilder<'_> {
    fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    fn is_full(&self) -> bool {
        self.records.len() >= self.max_records
    }

    fn push_record(
        &mut self,
        line: &[u8],
        line_start: u64,
        line_end: u64,
        visibility: RecordVisibility,
    ) -> Result<(), SessionImportError> {
        let mode = if self.context.watermark.is_none()
            && self.records.is_empty()
            && self.previous_revision.is_some()
        {
            SourceRevisionMode::Replacement
        } else {
            SourceRevisionMode::Append
        };
        let byte_range = EvidenceByteRange {
            start: line_start,
            end: line_end,
        };
        let (repository_instance_id, worktree_instance_id) =
            import_scope_for_range(self.context, &byte_range)?;
        let mut input = capture_input(
            &self.context.current,
            line,
            line_start,
            line_end,
            mode,
            self.previous_revision,
            visibility,
        );
        input.repository_instance_id = repository_instance_id;
        input.worktree_instance_id = worktree_instance_id;
        let record =
            prepare_external_indexed_record(self.runtime, self.key, input, CommandId::new_v7())
                .map_err(|_| SessionImportError::Persistence)?;
        self.records.push(record);
        Ok(())
    }

    fn push_record_gap(
        &mut self,
        start: u64,
        end: u64,
        gap_kind: &str,
        classification: UnsupportedRecordClassification,
    ) -> Result<(), SessionImportError> {
        let byte_length = end.saturating_sub(start);
        let payload = format!(
            concat!(
                "{{\"type\":\"{gap_kind}\",\"source_format\":\"{fmt}\",",
                "\"byte_length\":{byte_length},\"start_byte\":{start},\"end_byte\":{end}}}"
            ),
            gap_kind = gap_kind,
            fmt = self.context.current.metadata.source_format,
            byte_length = byte_length,
            start = start,
            end = end,
        );
        self.push_record(
            payload.as_bytes(),
            start,
            end,
            RecordVisibility {
                source_time: None,
                role: ObservationRole::Other,
                unsupported: Some(classification),
                surface_eligible: false,
            },
        )
    }

    fn flush_fork_skip(
        &mut self,
        skipped_span: &mut Option<(u64, u64, usize)>,
    ) -> Result<bool, SessionImportError> {
        if let Some((start, end, skipped_entries)) = skipped_span.take() {
            let payload = format!(
                "{{\"type\":\"fork_prefix_dedup\",\"skipped_entries\":{skipped_entries},\"start_byte\":{start},\"end_byte\":{end}}}"
            );
            self.push_record(
                payload.as_bytes(),
                start,
                end,
                RecordVisibility {
                    source_time: None,
                    role: ObservationRole::StateProbe,
                    unsupported: None,
                    surface_eligible: false,
                },
            )?;
        }
        Ok(self.is_full())
    }

    fn flush_noise_span(
        &mut self,
        noise_span: &mut Option<(u64, u64, usize)>,
    ) -> Result<bool, SessionImportError> {
        if let Some((start, end, skipped_entries)) = noise_span.take() {
            let payload = format!(
                "{{\"type\":\"indexed_noise_span\",\"skipped_entries\":{skipped_entries},\"start_byte\":{start},\"end_byte\":{end}}}"
            );
            self.push_record(
                payload.as_bytes(),
                start,
                end,
                RecordVisibility {
                    source_time: None,
                    role: ObservationRole::StateProbe,
                    unsupported: None,
                    surface_eligible: false,
                },
            )?;
        }
        Ok(self.is_full())
    }
}

fn classify_record_for_format(
    source_format: &str,
    bytes: &[u8],
) -> Result<RecordVisibility, SessionImportError> {
    if source_format == PI_SOURCE_FORMAT {
        classify_pi_record(bytes)
    } else if source_format == AGY_SOURCE_FORMAT {
        classify_agy_record(bytes)
    } else {
        classify_record(bytes)
    }
}

fn classify_agy_record(bytes: &[u8]) -> Result<RecordVisibility, SessionImportError> {
    let classified = evertrace_agy::session_import::classify_agy_record(bytes)
        .map_err(|_| SessionImportError::Unsupported)?;
    Ok(RecordVisibility {
        source_time: classified.source_time,
        role: classified.role,
        unsupported: classified.unsupported,
        surface_eligible: classified.surface_eligible,
    })
}

fn pi_content_has_non_empty_text(content: &serde_json::Value) -> bool {
    if let Some(text) = content.as_str() {
        return !text.trim().is_empty();
    }
    content.as_array().is_some_and(|blocks| {
        blocks.iter().any(|block| {
            block.get("type").and_then(serde_json::Value::as_str) == Some("text")
                && block
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|text| !text.trim().is_empty())
        })
    })
}

fn classify_pi_record(bytes: &[u8]) -> Result<RecordVisibility, SessionImportError> {
    let record: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| SessionImportError::Unsupported)?;
    let record_type = record
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or(SessionImportError::Unsupported)?;
    let source_time = crate::capture::pi_record_source_timestamp(bytes);
    let mut visibility = match record_type {
        "session"
        | "model_change"
        | "thinking_level_change"
        | "usage"
        | "label"
        | "session_info"
        | "compaction"
        | "context_edit"
        | "custom"
        | "system" => RecordVisibility {
            source_time: None,
            role: ObservationRole::StateProbe,
            unsupported: None,
            surface_eligible: false,
        },
        "branch_summary" => RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: None,
            surface_eligible: record
                .get("summary")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|text| !text.trim().is_empty()),
        },
        "custom_message" => RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: None,
            surface_eligible: record
                .get("content")
                .is_some_and(pi_content_has_non_empty_text),
        },
        "message" => classify_pi_message(record.get("message")),
        _ => RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(UnsupportedRecordClassification::UnknownRecordType),
            surface_eligible: false,
        },
    };
    visibility.source_time = source_time;
    Ok(visibility)
}

fn classify_pi_message(message: Option<&serde_json::Value>) -> RecordVisibility {
    let Some(message) = message.and_then(serde_json::Value::as_object) else {
        return RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(UnsupportedRecordClassification::UnknownRecordType),
            surface_eligible: false,
        };
    };
    match message.get("role").and_then(serde_json::Value::as_str) {
        Some("user") => RecordVisibility {
            source_time: None,
            role: ObservationRole::Message,
            unsupported: None,
            surface_eligible: message
                .get("content")
                .is_some_and(pi_content_has_non_empty_text),
        },
        Some("assistant") => classify_pi_assistant_content(message.get("content")),
        Some("toolResult") => RecordVisibility {
            source_time: None,
            role: ObservationRole::Result,
            unsupported: None,
            surface_eligible: true,
        },
        Some("bashExecution") => {
            let excluded = message
                .get("excludeFromContext")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            RecordVisibility {
                source_time: None,
                role: ObservationRole::Result,
                unsupported: None,
                surface_eligible: !excluded,
            }
        }
        Some("branchSummary") => RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: None,
            surface_eligible: message
                .get("summary")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|text| !text.trim().is_empty()),
        },
        Some("custom") => RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: None,
            surface_eligible: message
                .get("content")
                .is_some_and(pi_content_has_non_empty_text),
        },
        Some("compactionSummary" | "system") => RecordVisibility {
            source_time: None,
            role: ObservationRole::StateProbe,
            unsupported: None,
            surface_eligible: false,
        },
        _ => RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(UnsupportedRecordClassification::UnknownRecordType),
            surface_eligible: false,
        },
    }
}

fn classify_pi_assistant_content(content: Option<&serde_json::Value>) -> RecordVisibility {
    let Some(content) = content else {
        return RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(UnsupportedRecordClassification::UnknownRecordType),
            surface_eligible: false,
        };
    };
    if let Some(text) = content.as_str() {
        return if !text.trim().is_empty() {
            RecordVisibility {
                source_time: None,
                role: ObservationRole::Message,
                unsupported: None,
                surface_eligible: true,
            }
        } else {
            RecordVisibility {
                source_time: None,
                role: ObservationRole::Other,
                unsupported: Some(UnsupportedRecordClassification::UnknownRecordType),
                surface_eligible: false,
            }
        };
    }
    let Some(blocks) = content.as_array() else {
        return RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(UnsupportedRecordClassification::UnknownRecordType),
            surface_eligible: false,
        };
    };
    let mut has_text = false;
    let mut has_tool_call = false;
    let mut has_thinking = false;
    for block in blocks {
        match block.get("type").and_then(serde_json::Value::as_str) {
            Some("text")
                if block
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|text| !text.trim().is_empty()) =>
            {
                has_text = true;
            }
            Some("toolCall") => has_tool_call = true,
            Some("thinking") => has_thinking = true,
            _ => {}
        }
    }
    if has_text {
        RecordVisibility {
            source_time: None,
            role: ObservationRole::Message,
            unsupported: None,
            surface_eligible: true,
        }
    } else if has_tool_call {
        RecordVisibility {
            source_time: None,
            role: ObservationRole::Intent,
            unsupported: None,
            surface_eligible: true,
        }
    } else if has_thinking {
        RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(UnsupportedRecordClassification::Reasoning),
            surface_eligible: false,
        }
    } else {
        RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(UnsupportedRecordClassification::UnknownRecordType),
            surface_eligible: false,
        }
    }
}

fn classify_record(bytes: &[u8]) -> Result<RecordVisibility, SessionImportError> {
    let record: RecordKind =
        serde_json::from_slice(bytes).map_err(|_| SessionImportError::Unsupported)?;
    let source_time = record
        .timestamp
        .as_deref()
        .and_then(evertrace_codex::source_time::parse_source_timestamp);
    if record.metadata.is_some() && record.record_type != "response_item" {
        return Err(SessionImportError::Unsupported);
    }
    let mut visibility = match record.record_type.as_str() {
        "session_meta" | "turn_context" => RecordVisibility {
            source_time: None,
            role: ObservationRole::StateProbe,
            unsupported: None,
            surface_eligible: false,
        },
        "event_msg"
            if matches!(
                record.payload.get("type").and_then(|value| value.as_str()),
                Some("user_message" | "agent_message")
            ) =>
        {
            RecordVisibility {
                source_time: None,
                role: ObservationRole::Message,
                unsupported: None,
                surface_eligible: true,
            }
        }
        "event_msg" if record.payload["type"].as_str() == Some("item_completed") => {
            completed_item_visibility(&record.payload)
        }
        "event_msg" => RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(UnsupportedRecordClassification::UnknownRecordType),
            surface_eligible: false,
        },
        "response_item"
            if record.payload.get("type").and_then(|value| value.as_str()) == Some("reasoning") =>
        {
            RecordVisibility {
                source_time: None,
                role: ObservationRole::Other,
                unsupported: Some(UnsupportedRecordClassification::Reasoning),
                surface_eligible: false,
            }
        }
        "response_item"
            if record.payload.get("type").and_then(|value| value.as_str()) == Some("message") =>
        {
            RecordVisibility {
                source_time: None,
                role: ObservationRole::Other,
                unsupported: None,
                surface_eligible: true,
            }
        }
        "response_item"
            if record.payload.get("type").and_then(|value| value.as_str())
                == Some("function_call") =>
        {
            RecordVisibility {
                source_time: None,
                role: ObservationRole::Intent,
                unsupported: None,
                surface_eligible: false,
            }
        }
        "response_item"
            if record.payload.get("type").and_then(|value| value.as_str())
                == Some("function_call_output") =>
        {
            RecordVisibility {
                source_time: None,
                role: ObservationRole::Result,
                unsupported: None,
                surface_eligible: false,
            }
        }
        "response_item" => RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(UnsupportedRecordClassification::UnknownRecordType),
            surface_eligible: false,
        },
        _ => RecordVisibility {
            source_time: None,
            role: ObservationRole::Other,
            unsupported: Some(UnsupportedRecordClassification::UnknownRecordType),
            surface_eligible: false,
        },
    };
    visibility.source_time = source_time;
    Ok(visibility)
}

fn import_record_id(current: &SessionImportCurrent, start: u64, end: u64) -> String {
    if current.source_instance_id.is_some() {
        format!(
            "session-import-{}-{}-{start}-{end}",
            current.source_instance(),
            current.metadata.source_revision.as_str()
        )
    } else {
        format!("session-import-{}-{start}-{end}", current.session_id)
    }
}

fn capture_input(
    current: &SessionImportCurrent,
    line: &[u8],
    start: u64,
    end: u64,
    mode: SourceRevisionMode,
    previous: Option<&SourceRevision>,
    visibility: RecordVisibility,
) -> CaptureRecordInput {
    let (source_kind, identity_domain, adapter_manifest_ref, eligible_event_manifest_ref) =
        if current.metadata.source_format == PI_SOURCE_FORMAT {
            (
                EvidenceSourceKind::PiSessionJsonl,
                evertrace_pi::PI_IDENTITY_DOMAIN,
                "pi-session-import-v1",
                "pi-session-import-events-v1",
            )
        } else if current.metadata.source_format == AGY_SOURCE_FORMAT {
            (
                EvidenceSourceKind::AgySessionJsonl,
                evertrace_agy::AGY_IDENTITY_DOMAIN,
                "agy-session-import-v1",
                "agy-session-import-events-v1",
            )
        } else {
            (
                EvidenceSourceKind::CodexSessionJsonl,
                "codex-session-jsonl-v1",
                "codex-session-import-v1",
                "codex-session-import-events-v1",
            )
        };
    CaptureRecordInput {
        source_local_evidence: None,
        spool_record_id: Some(import_record_id(current, start, end)),
        source_observation_id_hint: None,
        source_instance_id: current.source_instance(),
        source_revision: current.metadata.source_revision.as_str().to_owned(),
        source_record_identity: Some(format!("bytes:{start}-{end}")),
        identity_strength: Some(IdentityStrength::StableSourceSequence),
        source_kind,
        identity_domain: identity_domain.into(),
        source_ref: format!("session:{}", current.session_id),
        session_ref: current.session_id.clone(),
        turn_ref: None,
        tool_ref: None,
        source_sequence: end,
        source_sequence_origin: Some(0),
        task_id: None,
        repository_instance_id: current
            .metadata
            .resolved_repository_instance_id
            .map(|id| id.to_string()),
        worktree_instance_id: current
            .metadata
            .resolved_worktree_instance_id
            .map(|id| id.to_string()),
        source_byte_range: Some(EvidenceByteRange { start, end }),
        source_revision_mode: mode,
        previous_source_revision: if mode == SourceRevisionMode::Replacement {
            previous.map(|value| value.as_str().to_owned())
        } else {
            None
        },
        close_watermark: None,
        observation_role: visibility.role,
        correlation: HostCorrelationEvidence {
            occurrence_schema_version: 1,
            host_instance_id: None,
            host_trace_lineage_id: None,
            host_lane_key: None,
            canonical_event_family: None,
            native_request_id: None,
            physical_execution_ordinal: None,
            pairing_role: visibility.role,
            field_provenance: Vec::new(),
            adapter_manifest_ref: adapter_manifest_ref.into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
        lifecycle: None,
        unsupported_record_classification: visibility.unsupported,
        source_role: SourceRole::Imported,
        content_trust: ContentTrust::ImportedClaim,
        capture_completeness: if visibility.unsupported.is_some() {
            CaptureCompleteness::Partial
        } else {
            CaptureCompleteness::Complete
        },
        surface_eligible: visibility.surface_eligible,
        adapter_revision: 1,
        adapter_manifest_ref: adapter_manifest_ref.into(),
        eligible_event_manifest_ref: eligible_event_manifest_ref.into(),
        parser_revision: 2,
        canonicalization_revision: 1,
        event_time_us: visibility.source_time.map(|time| time.timestamp_us),
        event_time_provenance: visibility.source_time.map(|time| time.provenance),
        raw_payload: line.to_vec(),
    }
}

fn now_us() -> Result<i64, SessionImportError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_micros()).ok())
        .ok_or(SessionImportError::Persistence)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_runtime(root: &std::path::Path) -> RuntimeSnapshot {
        RuntimeSnapshot {
            snapshot_version: evertrace_capture::RUNTIME_SNAPSHOT_VERSION,
            generation: 1,
            device_key_dir: root.join("keys"),
            cas_dir: root.join("cas"),
            spool_dir: root.join("spool"),
            main_high_watermark_bytes: 2 << 20,
            main_low_watermark_bytes: 64 << 10,
            max_main_files: 16,
            emergency_slots: 2,
            effective_config_hash: [28; 32],
            recovery_gate: evertrace_capture::RecoveryGateMode::Disabled,
            recovery_socket_path: root.join("runtime/evertraced-v1.sock"),
            recovery_preflight_timeout_ms: 250,
            recovery_adapter_manifest_id: None,
            recovery_classifier_revision: 1,
            recovery_max_bundle_bytes: 4 << 20,
            recovery_max_untracked_file_bytes: 1 << 20,
            recovery_max_untracked_total_bytes: 2 << 20,
            recall_cue_gate: evertrace_capture::RecallCueGateMode::Disabled,
            recall_cue_adapter_manifest_id: None,
            recall_cues: Vec::new(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn durable_last_receipt_recovers_terminal_after_cancel_without_duplicate_commit() {
        use crate::session_import::{
            SessionCatalogService, SessionImportAdminAction, SessionImportAdminService,
        };
        use std::{fs, os::unix::fs::PermissionsExt, time::SystemTime};

        let root =
            std::env::temp_dir().join(format!("evertrace-import-terminal-{}", RequestId::new_v7()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let adapter = root.join("adapter");
        let dated = adapter.join("sessions/2026/08/30");
        fs::create_dir_all(&dated).unwrap();
        fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
        let session = "019d0000-0000-7000-8000-00000000002a";
        let source = format!("session-rollout:{session}:{session}");
        let transcript = dated.join(format!("rollout-2026-08-30T00-00-00-{session}.jsonl"));
        let header = serde_json::json!({
            "timestamp":"2026-08-30T00:00:00Z",
            "type":"session_meta",
            "payload":{"id":session,"session_id":session,"originator":"codex_cli_rs","model_provider":"openai","cwd":"/non-repository","git":null}
        });
        let message = |id: &str| {
            serde_json::json!({
                "timestamp":"2026-08-30T00:00:01Z",
                "type":"event_msg",
                "payload":{"type":"item_completed","thread_id":session,"turn_id":id,
                    "item":{"type":"UserMessage","id":id,
                        "content":[{"type":"text","text":format!("terminal handoff recovery {id}")}]}}
            })
        };
        let content = format!("{}\n{}\n{}\n", header, message("last-1"), message("last-2"));
        fs::write(&transcript, &content).unwrap();
        let report = crate::repository::observe_session_catalog_report(
            transcript.to_str(),
            session,
            "terminal-recovery-test",
            None,
        )
        .unwrap();
        let (writer, actor) =
            crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
        let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
        catalog.refresh(&report).await.unwrap();
        let report = Arc::new(RwLock::new(Some(report)));
        let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        admin
            .handle(
                RequestId::new_v7(),
                session,
                SessionImportAdminAction::QueueImport,
                now,
            )
            .await
            .unwrap();
        DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();

        let reached = Arc::new(tokio::sync::Notify::new());
        let mut worker =
            SessionImportWorker::new(writer.clone(), test_runtime(&root), Arc::clone(&report))
                .unwrap();
        worker.terminal_handoff_pause = Some(Arc::clone(&reached));
        let running_worker = worker.clone();
        let budget = SessionImportBudget {
            max_bytes: 64 * 1024,
            max_records: 8,
            max_work_time: Duration::from_millis(250),
        };
        let running =
            tokio::spawn(async move { running_worker.process_checkpoint(&source, budget).await });
        tokio::time::timeout(Duration::from_secs(10), reached.notified())
            .await
            .expect("worker did not stop after its final durable receipt");
        assert!(
            !running.is_finished(),
            "terminal handoff pause must be in flight"
        );
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());

        let interrupted = writer
            .session_import_context(&format!("session-rollout:{session}:{session}"))
            .await
            .unwrap()
            .unwrap();
        let committed_watermark = interrupted.watermark.clone().unwrap();
        assert_eq!(committed_watermark.source_sequence, content.len() as u64);
        assert_eq!(interrupted.current.body_state, SessionBodyState::Importing);
        let leased = interrupted.job.as_ref().unwrap();
        assert_eq!(leased.state, JobStatus::Leased);
        assert!(leased.terminal.is_none());
        let interrupted_job_id = leased.job_id;
        let interrupted_attempt = leased.attempt;
        let lease_until_us = leased.lease_until_us.unwrap();
        let durable_payloads = writer
            .project()
            .await
            .unwrap()
            .data_rows()
            .filter_map(|row| {
                match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                    JournalPayload::SourceReceiptRecorded(receipt)
                        if receipt.source_instance_id.as_str()
                            == format!("session-rollout:{session}:{session}") =>
                    {
                        Some(serde_json::to_string(&receipt).unwrap())
                    }
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(durable_payloads.len(), 3);
        let synced_frontier = writer.sync_frontier().await.unwrap();
        assert!(synced_frontier >= interrupted.frontier);
        drop(admin);
        drop(catalog);
        drop(worker);
        writer.shutdown().await.unwrap();
        actor.await.unwrap().unwrap();

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        if lease_until_us > now {
            tokio::time::sleep(Duration::from_micros(
                (lease_until_us - now) as u64 + 100_000,
            ))
            .await;
        }
        let (writer, actor) =
            crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
        let recovery_runtime = test_runtime(&root);
        evertrace_capture::DurableSpool::open(
            recovery_runtime.spool_dir.clone(),
            recovery_runtime.spool_limits().unwrap(),
        )
        .unwrap();
        let resumed_worker = SessionImportWorker::new(
            writer.clone(),
            recovery_runtime.clone(),
            Arc::clone(&report),
        )
        .unwrap();
        let recovery_catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
        let recovery_scheduler = crate::BackgroundScheduler::new(
            writer.clone(),
            recovery_catalog,
            resumed_worker.clone(),
            Arc::clone(&report),
            recovery_runtime,
            crate::SynthesisPlanner::new(evertrace_domain::config::LlmConfig {
                enabled: false,
                ..evertrace_domain::config::LlmConfig::default()
            }),
            evertrace_domain::config::DreamingConfig::default(),
        );
        let mut completed = false;
        for _ in 0..32 {
            recovery_scheduler.run_once().await.unwrap();
            let context = writer
                .session_import_context(&format!("session-rollout:{session}:{session}"))
                .await
                .unwrap()
                .unwrap();
            if context.current.body_state == SessionBodyState::Imported {
                completed = true;
                break;
            }
        }
        assert!(
            completed,
            "restart must finish the durable terminal handoff"
        );
        let recovered = writer
            .session_import_context(&format!("session-rollout:{session}:{session}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.watermark, Some(committed_watermark));
        assert_eq!(recovered.current.body_state, SessionBodyState::Imported);
        let terminal = writer
            .project()
            .await
            .unwrap()
            .data_rows()
            .filter_map(|row| row.payload_json.as_deref())
            .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
            .filter_map(|payload| match payload {
                JournalPayload::JobState(job) if job.job_id == interrupted_job_id => Some(job),
                _ => None,
            })
            .last()
            .expect("terminal job state is durable in the journal");
        assert_eq!(terminal.job_id, interrupted_job_id);
        assert!(terminal.attempt > interrupted_attempt);
        assert_eq!(terminal.state, JobStatus::Succeeded);
        assert!(terminal.lease_until_us.is_none());
        assert!(terminal.terminal.is_some());
        let recovered_project = writer.project().await.unwrap();
        let recovered_payloads = recovered_project
            .data_rows()
            .filter_map(|row| {
                match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                    JournalPayload::SourceReceiptRecorded(receipt)
                        if receipt.source_instance_id.as_str()
                            == format!("session-rollout:{session}:{session}") =>
                    {
                        Some(serde_json::to_string(&receipt).unwrap())
                    }
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(recovered_payloads, durable_payloads);
        let completed_frontier = recovered.frontier;
        let successful_job_events = recovered_project
            .data_rows()
            .filter_map(|row| row.payload_json.as_deref())
            .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
            .filter(|payload| {
                matches!(payload, JournalPayload::JobState(job)
                    if job.job_id == interrupted_job_id && job.state == JobStatus::Succeeded)
            })
            .count();
        assert_eq!(successful_job_events, 1);
        recovery_scheduler.run_once().await.unwrap();
        let idempotent_project = writer.project().await.unwrap();
        assert_eq!(idempotent_project.frontier, completed_frontier);
        assert_eq!(
            idempotent_project
                .data_rows()
                .filter_map(|row| row.payload_json.as_deref())
                .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
                .filter(|payload| {
                    matches!(payload, JournalPayload::JobState(job)
                        if job.job_id == interrupted_job_id && job.state == JobStatus::Succeeded)
                })
                .count(),
            successful_job_events
        );
        writer.shutdown().await.unwrap();
        actor.await.unwrap().unwrap();
        fs::remove_dir_all(&root).unwrap();
        fs::remove_file(root.with_extension("maintenance.lock")).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_partial_last_receipt_recovers_terminal_after_cancel_without_duplicate_commit() {
        use crate::repository::{
            HostTrustDecision, ProbeLimits, RepositoryResolveInput, ResolutionKind,
            probe_repository, resolve_repository, resolve_repository_source_start,
        };
        use crate::session_import::SessionCatalogService;
        use evertrace_store::repository::RepositoryCurrentView;
        use std::{
            fs, io::Write as _, os::unix::fs::PermissionsExt, process::Command, time::SystemTime,
        };

        fn git(dir: &std::path::Path, args: &[&str]) -> String {
            let output = Command::new("git")
                .arg("-C")
                .arg(dir)
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                ])
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap().trim().to_owned()
        }

        let root =
            std::env::temp_dir().join(format!("evertrace-split-terminal-{}", RequestId::new_v7()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let workspace = root.join("workspace");
        fs::create_dir(&workspace).unwrap();
        git(&workspace, &["init", "-q", "-b", "main"]);
        git(
            &workspace,
            &["commit", "--allow-empty", "-qm", "split terminal"],
        );
        let workspace = fs::canonicalize(workspace).unwrap();
        let head = git(&workspace, &["rev-parse", "HEAD"]);
        let adapter = root.join("adapter");
        let dated = adapter.join("sessions/2026/10/06");
        fs::create_dir_all(&dated).unwrap();
        fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&dated, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            adapter.join("config.toml"),
            format!(
                "[projects.{}]\ntrust_level = \"trusted\"\n",
                serde_json::to_string(workspace.to_str().unwrap()).unwrap()
            ),
        )
        .unwrap();

        let session = "019d0000-0000-7000-8000-00000000002c";
        let source = format!("session-rollout:{session}:{session}");
        let transcript = dated.join(format!("rollout-2026-10-06T00-00-01-{session}.jsonl"));
        let header = serde_json::json!({
            "timestamp":"2026-10-06T00:01:01Z",
            "type":"session_meta",
            "payload":{"id":session,"session_id":session,"cwd":workspace,"git":{"commit_hash":head}}
        });
        fs::write(&transcript, format!("{header}\n")).unwrap();

        let at = 1_791_244_801_000_000;
        let (writer, actor) =
            crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
        let registration_evidence = probe_repository(
            &workspace,
            HostTrustDecision::Trusted,
            &["register:split-terminal-recovery".into()],
            at - 1_000_000,
            &ProbeLimits::default(),
            &[],
            &[],
        )
        .unwrap();
        let registration = resolve_repository(&RepositoryResolveInput {
            view: &RepositoryCurrentView::default(),
            evidence: &registration_evidence,
            derived_from_hint: None,
        })
        .unwrap();
        assert_eq!(registration.kind, Some(ResolutionKind::Create));
        writer
            .commit(
                registration
                    .journal_command(at - 1_000_000, [28; 32], "split-terminal-registration")
                    .unwrap()
                    .unwrap(),
                at - 1_000_000,
            )
            .await
            .unwrap();
        let repository_view =
            RepositoryCurrentView::from_snapshot(&writer.project().await.unwrap()).unwrap();
        let source_evidence = probe_repository(
            &workspace,
            HostTrustDecision::Trusted,
            std::slice::from_ref(&source),
            at,
            &ProbeLimits::default(),
            &repository_view.known_admin_paths(),
            &[],
        )
        .unwrap();
        let source_start = resolve_repository_source_start(
            &RepositoryResolveInput {
                view: &repository_view,
                evidence: &source_evidence,
                derived_from_hint: None,
            },
            &source,
        )
        .unwrap();
        assert_eq!(source_start.kind, Some(ResolutionKind::Successor));
        writer
            .commit_if_frontier(
                source_start
                    .journal_command(at, [28; 32], "split-terminal-source-start")
                    .unwrap()
                    .unwrap(),
                at,
                repository_view.frontier,
            )
            .await
            .unwrap();

        let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
        let catalog_report = crate::repository::observe_session_catalog_report(
            transcript.to_str(),
            session,
            "split-terminal-catalog",
            None,
        )
        .unwrap();
        catalog.refresh(&catalog_report).await.unwrap();
        let observation_request = RequestId::new_v7();
        let observation_ref = format!("native_session_source_observation:{observation_request}");
        let observation_deadline = Instant::now() + Duration::from_secs(2);
        let source_report = crate::repository::observe_session_source_report(
            transcript.to_str().unwrap(),
            session,
            None,
            &observation_ref,
            observation_deadline,
        )
        .unwrap();
        assert!(
            catalog
                .observe_native_session_source(
                    observation_request,
                    &source_report,
                    session,
                    transcript.to_str().unwrap(),
                    &observation_ref,
                    observation_deadline,
                )
                .await
                .unwrap()
        );
        let report = Arc::new(RwLock::new(Some(source_report.clone())));
        let started = writer
            .session_import_context(&source)
            .await
            .unwrap()
            .unwrap();
        let origin = started
            .current
            .metadata
            .prospective_origin
            .as_ref()
            .unwrap();
        let fence = origin.record_start.unwrap();
        assert!(!origin.closed);
        assert_eq!(origin.observed_end, fence);
        assert_eq!(started.current.access_decision, None);
        assert_eq!(
            started.current.metadata.workspace_resolution_kind,
            evertrace_store::WorkspaceResolutionKind::Ambiguous
        );
        assert_eq!(started.watermark, None);

        let suffix = ["split-last-1", "split-last-2"]
            .map(|id| {
                serde_json::json!({
                    "timestamp":"2026-10-06T00:01:02Z",
                    "type":"event_msg",
                    "payload":{"type":"item_completed","thread_id":session,"turn_id":id,
                        "item":{"type":"UserMessage","id":id,"content":[{"type":"text","text":format!("split recovery {id}")}]},
                        "completed_at_ms":1_791_244_862_000_i64}
                })
                .to_string()
            })
            .join("\n");
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&transcript)
            .unwrap();
        writeln!(file, "{suffix}").unwrap();
        drop(file);
        let end = fs::metadata(&transcript).unwrap().len();
        assert!(catalog.refresh_active(&source_report).await.unwrap() > 0);
        let queued = writer
            .session_import_context(&source)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queued.current.access_decision, None);
        assert_eq!(queued.job.as_ref().unwrap().state, JobStatus::Queued);
        assert_eq!(queued.current.body_state, SessionBodyState::Queued);

        DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();
        let reached = Arc::new(tokio::sync::Notify::new());
        let mut worker =
            SessionImportWorker::new(writer.clone(), test_runtime(&root), Arc::clone(&report))
                .unwrap();
        worker.terminal_handoff_pause = Some(Arc::clone(&reached));
        let running_worker = worker.clone();
        let budget = SessionImportBudget {
            max_bytes: 64 * 1024,
            max_records: 8,
            max_work_time: Duration::from_millis(250),
        };
        let running_source = source.clone();
        let running = tokio::spawn(async move {
            for _ in 0..16 {
                let progress = running_worker
                    .process_checkpoint(&running_source, budget)
                    .await?;
                if progress.completed {
                    return Ok(progress);
                }
                tokio::task::yield_now().await;
            }
            Err(SessionImportError::Budget)
        });
        if tokio::time::timeout(Duration::from_secs(10), reached.notified())
            .await
            .is_err()
        {
            let context = writer
                .session_import_context(&source)
                .await
                .unwrap()
                .unwrap();
            let result = if running.is_finished() {
                Some(format!("{:?}", running.await))
            } else {
                None
            };
            panic!(
                "split terminal pause missing: worker={result:?} body={:?} job={:?} watermark={:?} origin={:?}",
                context.current.body_state,
                context.job,
                context.watermark,
                context.current.metadata.prospective_origin
            );
        }
        assert!(!running.is_finished(), "terminal handoff must be paused");
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());

        let interrupted = writer
            .session_import_context(&source)
            .await
            .unwrap()
            .unwrap();
        let committed_watermark = interrupted.watermark.clone().unwrap();
        assert_eq!(committed_watermark.source_sequence, end);
        assert_eq!(
            committed_watermark
                .earlier_prefix
                .as_ref()
                .map(|prefix| prefix.through_byte),
            Some(0)
        );
        assert_eq!(interrupted.current.body_state, SessionBodyState::Importing);
        assert_eq!(interrupted.current.access_decision, None);
        let leased = interrupted.job.as_ref().unwrap();
        assert_eq!(leased.state, JobStatus::Leased);
        assert!(leased.terminal.is_none());
        let interrupted_job_id = leased.job_id;
        let interrupted_attempt = leased.attempt;
        let lease_until_us = leased.lease_until_us.unwrap();
        let durable_payloads = writer
            .project()
            .await
            .unwrap()
            .data_rows()
            .filter_map(|row| {
                match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                    JournalPayload::SourceReceiptRecorded(receipt)
                        if receipt.source_instance_id.as_str() == source =>
                    {
                        Some(serde_json::to_string(&receipt).unwrap())
                    }
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(
            durable_payloads.len(),
            2,
            "only the two suffix records commit"
        );
        let synced_frontier = writer.sync_frontier().await.unwrap();
        assert!(synced_frontier >= interrupted.frontier);
        drop(catalog);
        drop(worker);
        writer.shutdown().await.unwrap();
        actor.await.unwrap().unwrap();

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        if lease_until_us > now {
            tokio::time::sleep(Duration::from_micros(
                (lease_until_us - now) as u64 + 100_000,
            ))
            .await;
        }
        let (writer, actor) =
            crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
        let recovery_runtime = test_runtime(&root);
        evertrace_capture::DurableSpool::open(
            recovery_runtime.spool_dir.clone(),
            recovery_runtime.spool_limits().unwrap(),
        )
        .unwrap();
        let resumed_worker = SessionImportWorker::new(
            writer.clone(),
            recovery_runtime.clone(),
            Arc::clone(&report),
        )
        .unwrap();
        let recovery_catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
        let recovery_scheduler = crate::BackgroundScheduler::new(
            writer.clone(),
            recovery_catalog,
            resumed_worker,
            Arc::clone(&report),
            recovery_runtime,
            crate::SynthesisPlanner::new(evertrace_domain::config::LlmConfig {
                enabled: false,
                ..evertrace_domain::config::LlmConfig::default()
            }),
            evertrace_domain::config::DreamingConfig::default(),
        );
        let mut recovered_partial = false;
        for _ in 0..4 {
            recovery_scheduler.run_once().await.unwrap();
            let context = writer
                .session_import_context(&source)
                .await
                .unwrap()
                .unwrap();
            if context.current.body_state == SessionBodyState::Partial
                && context
                    .job
                    .as_ref()
                    .is_none_or(|job| job.state == JobStatus::Succeeded)
            {
                recovered_partial = true;
                break;
            }
        }
        assert!(
            recovered_partial,
            "restart must finish the split Partial handoff: {:?}",
            writer.session_import_context(&source).await.unwrap()
        );
        let recovered = writer
            .session_import_context(&source)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.watermark, Some(committed_watermark));
        assert_eq!(recovered.current.body_state, SessionBodyState::Partial);
        assert_eq!(recovered.current.access_decision, None);
        let terminal = writer
            .project()
            .await
            .unwrap()
            .data_rows()
            .filter_map(|row| row.payload_json.as_deref())
            .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
            .filter_map(|payload| match payload {
                JournalPayload::JobState(job) if job.job_id == interrupted_job_id => Some(job),
                _ => None,
            })
            .last()
            .expect("split source terminal state is durable");
        assert!(terminal.attempt > interrupted_attempt);
        assert_eq!(terminal.state, JobStatus::Succeeded);
        assert!(terminal.lease_until_us.is_none());
        assert_eq!(
            terminal.terminal.as_ref().unwrap().reason,
            JobTerminalReason::Completed
        );
        let recovered_project = writer.project().await.unwrap();
        let recovered_payloads = recovered_project
            .data_rows()
            .filter_map(|row| {
                match serde_json::from_str::<JournalPayload>(row.payload_json.as_deref()?).ok()? {
                    JournalPayload::SourceReceiptRecorded(receipt)
                        if receipt.source_instance_id.as_str() == source =>
                    {
                        Some(serde_json::to_string(&receipt).unwrap())
                    }
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(recovered_payloads, durable_payloads);
        assert!(writer.sync_frontier().await.unwrap() >= recovered.frontier);
        let completed_frontier = recovered.frontier;
        let succeeded_events = recovered_project
            .data_rows()
            .filter_map(|row| row.payload_json.as_deref())
            .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
            .filter(|payload| {
                matches!(payload, JournalPayload::JobState(job)
                    if job.job_id == interrupted_job_id && job.state == JobStatus::Succeeded)
            })
            .count();
        assert_eq!(succeeded_events, 1);
        recovery_scheduler.run_once().await.unwrap();
        let idempotent_project = writer.project().await.unwrap();
        assert_eq!(idempotent_project.frontier, completed_frontier);
        assert_eq!(
            idempotent_project
                .data_rows()
                .filter_map(|row| row.payload_json.as_deref())
                .filter_map(|json| serde_json::from_str::<JournalPayload>(json).ok())
                .filter(|payload| {
                    matches!(payload, JournalPayload::JobState(job)
                        if job.job_id == interrupted_job_id && job.state == JobStatus::Succeeded)
                })
                .count(),
            succeeded_events
        );
        writer.shutdown().await.unwrap();
        actor.await.unwrap().unwrap();
        fs::remove_dir_all(&root).unwrap();
        fs::remove_file(root.with_extension("maintenance.lock")).unwrap();
    }

    #[test]
    fn legacy_unsupported_frame_is_narrowed_without_rewriting_input() {
        use evertrace_capture::{
            CaptureRuntime, CasStore, DeviceKeyStore, DurableSpool, SealedFrame,
        };
        use evertrace_domain::evidence::{
            CaptureCompleteness, SourceRevisionMode, UnsupportedRecordClassification,
        };
        use std::{fs, os::unix::fs::PermissionsExt};
        let root = std::env::temp_dir().join(format!(
            "evertrace-import-frame-{}",
            evertrace_domain::ids::RequestId::new_v7()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = test_runtime(&root);
        DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();
        let current = serde_json::from_value(serde_json::json!({
            "session_id":"019d0000-0000-7000-8000-000000000028",
            "source_instance_id":"session-rollout:019d0000-0000-7000-8000-000000000028:019d0000-0000-7000-8000-000000000028",
            "revision":1,
            "access_decision":null, "body_state":"not_imported", "source_event_seq":1,
            "metadata": {
                "source_path":"2026/08/30/rollout-2026-08-30T00-00-00-019d0000-0000-7000-8000-000000000028.jsonl",
                "source_format":"codex_rollout_jsonl_v1", "started_at_us":null, "ended_at_us":null,
                "host":null, "model_profile":null, "workspace_hint":null, "repository_hint":null,
                "worktree_hint":null, "workspace_resolution_kind":"non_repository",
                "resolved_repository_instance_id":null, "resolved_worktree_instance_id":null,
                "file_size":100, "file_mtime_us":1, "source_fingerprint":"a".repeat(64),
                "source_revision":"a".repeat(64), "parser_version":1, "metadata_state":"indexed"
            }
        })).unwrap();
        for (raw, classification) in [
            (
                br#"{"type":"event_msg","payload":{"type":"unrecognized_history_event"}}"#
                    .as_slice(),
                UnsupportedRecordClassification::UnknownRecordType,
            ),
            (
                br#"{"type":"response_item","payload":{"type":"reasoning","summary":[]}}"#
                    .as_slice(),
                UnsupportedRecordClassification::Reasoning,
            ),
        ] {
            let mut input = super::capture_input(
                &current,
                raw,
                0,
                raw.len() as u64 + 1,
                SourceRevisionMode::Append,
                None,
                super::classify_record(raw).unwrap(),
            );
            assert_eq!(input.capture_completeness, CaptureCompleteness::Partial);
            assert_eq!(
                input.unsupported_record_classification,
                Some(classification)
            );
            input.parser_revision = 1;
            input.capture_completeness = CaptureCompleteness::Complete;
            assert!(matches!(
                CaptureRuntime::open(runtime.clone())
                    .unwrap()
                    .capture(input)
                    .unwrap(),
                evertrace_capture::CaptureOutcome::Durable { .. }
            ));
            let spool = DurableSpool::open_read_only(
                runtime.spool_dir.clone(),
                runtime.spool_limits().unwrap(),
            )
            .unwrap();
            let decoded = spool.read_active().unwrap().pop().unwrap();
            let mut frame = SealedFrame {
                record: decoded.record,
                byte_start: 0,
                byte_end: decoded.frame_length,
            };
            let original = frame.record.record_body.clone();
            let cas = CasStore::open(runtime.cas_dir.clone()).unwrap();
            let verified = crate::capture::verify_capture_record(&frame.record, &cas).unwrap();
            assert_eq!(
                verified.body.capture_completeness,
                CaptureCompleteness::Complete
            );
            assert_eq!(
                verified.receipt.capture_completeness,
                CaptureCompleteness::Partial
            );
            assert_eq!(
                verified.observation.capture_completeness,
                CaptureCompleteness::Partial
            );
            assert!(verified.surface.is_none());
            assert_eq!(
                verified.receipt.unsupported_record_classification,
                Some(classification)
            );
            assert_eq!(frame.record.record_body, original);
            let mut other_profile = verified.body.clone();
            other_profile.parser_revision = 2;
            frame.record.record_body =
                evertrace_capture::encode_record_body(&other_profile).unwrap();
            assert!(matches!(
                crate::capture::verify_capture_record(&frame.record, &cas),
                Err(crate::ingest::IngestError::InvalidRecord)
            ));
            let mut other_classification = verified.body.clone();
            other_classification.unsupported_record_classification =
                Some(UnsupportedRecordClassification::Binary);
            frame.record.record_body =
                evertrace_capture::encode_record_body(&other_classification).unwrap();
            assert!(matches!(
                crate::capture::verify_capture_record(&frame.record, &cas),
                Err(crate::ingest::IngestError::InvalidRecord)
            ));
            let mut surface_claim = verified.body;
            surface_claim.surface_eligible = true;
            frame.record.record_body = serde_json::to_vec(&surface_claim).unwrap();
            assert!(crate::capture::verify_capture_record(&frame.record, &cas).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn record_ordinal_is_optional_typed_metadata_only() {
        let mut record = serde_json::json!({"type":"event_msg", "payload":{"type":"user_message", "message":"bounded"}});
        assert!(
            super::classify_record(&serde_json::to_vec(&record).unwrap())
                .unwrap()
                .surface_eligible
        );
        record["ordinal"] = 1.into();
        assert!(
            super::classify_record(&serde_json::to_vec(&record).unwrap())
                .unwrap()
                .surface_eligible
        );
        record["ordinal"] = "1".into();
        assert!(super::classify_record(&serde_json::to_vec(&record).unwrap()).is_err());
    }

    #[test]
    fn response_metadata_is_closed_typed_and_never_a_message() {
        let mut record = serde_json::json!({"type":"response_item","payload":{"type":"message","role":"assistant","content":[]}});
        for metadata in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!({"client_authored":true,"fallback_token_limit_override":4096}),
            serde_json::json!({
                "client_authored": false,
                "retained_source": {
                    "id": {"message_id": "native-message", "turn_id": "native-turn", "role": "user"},
                    "revision": "native-retained-revision", "complete": true
                },
                "user_input_order": 6,
                "mcp_attribution": {"status": "none"}
            }),
        ] {
            record["metadata"] = metadata;
            let visibility = classify_record(&serde_json::to_vec(&record).unwrap()).unwrap();
            assert_eq!(visibility.role, ObservationRole::Other);
            assert!(visibility.surface_eligible && visibility.unsupported.is_none());
        }
        for metadata in [
            serde_json::json!({"client_authored":"true"}),
            serde_json::json!({"fallback_token_limit_override":-1}),
            serde_json::json!({"fallback_token_limit_override":"4096"}),
            serde_json::json!({"unknown":true}),
            serde_json::json!([]),
        ] {
            record["metadata"] = metadata;
            assert!(classify_record(&serde_json::to_vec(&record).unwrap()).is_err());
        }
        record["metadata"] = serde_json::Value::Null;
        record["unknown_outer"] = true.into();
        assert!(classify_record(&serde_json::to_vec(&record).unwrap()).is_err());
    }

    #[test]
    fn completed_display_messages_require_exact_text_variants() {
        let mut record = serde_json::json!({
            "type":"event_msg",
            "payload":{"type":"item_completed","thread_id":"019d0000-0000-7000-8000-000000000028","turn_id":"turn","item":null}
        });
        for item in [
            serde_json::json!({
                "type":"UserMessage","id":"u","client_id":"client",
                "content":[{"type":"text","text":"text",
                    "text_elements":[{"byte_range":{"start":0,"end":4},"placeholder":null}]}]
            }),
            serde_json::json!({"type":"AgentMessage","id":"a","phase":"commentary","content":[{"type":"Text","text":"text"}]}),
            serde_json::json!({
                "type":"AgentMessage","id":"a","content":[{"type":"Text","text":"text"}],
                "memory_citation":null,"delivery":null,"questions":null
            }),
            serde_json::json!({
                "type":"AgentMessage","id":"a","content":[{"type":"Text","text":"text"}],
                "memory_citation":{"entries":[{"path":"notes.md","lineStart":1,"lineEnd":2,"note":"source claim"}],
                    "rolloutIds":["prior-rollout"]},
                "delivery":"async","questions":[{"title":"Choose","options":["one","two"]},
                    {"title":"Explain","options":null},{"title":"Continue"}]
            }),
        ] {
            record["payload"]["item"] = item;
            let visibility = classify_record(&serde_json::to_vec(&record).unwrap()).unwrap();
            assert_eq!(visibility.role, ObservationRole::Message);
            assert!(visibility.surface_eligible && visibility.unsupported.is_none());
        }
        for item in [
            serde_json::json!({"type":"agent_message","id":"a","content":[{"type":"Text","text":"text"}]}),
            serde_json::json!({"type":"AgentMessage","id":"a","content":[{"type":"text","text":"text"}]}),
            serde_json::json!({"type":"AgentMessage","id":"a","content":[{"type":"Text","text":7}]}),
            serde_json::json!({"type":"AgentMessage","id":"a","content":[{"type":"Text","text":"text","encrypted_content":"opaque"}]}),
            serde_json::json!({
                "type":"UserMessage","id":"u",
                "content":[{"type":"text","text":"text"},{"type":"image","image_url":"data:image/png;base64,AA=="}]
            }),
            serde_json::json!({"type":"UserMessage","id":"u","content":[{"type":"text","text":"text","text_elements":"invalid"}]}),
            serde_json::json!({"type":"AgentMessage","id":"a","content":[]}),
            serde_json::json!({"type":"Reasoning","id":"r","summary_text":[],"raw_content":["not visible"]}),
            serde_json::json!({"type":"FunctionCallOutput","id":"f","name":"tool","output":"not a message"}),
        ] {
            record["payload"]["item"] = item;
            let visibility = classify_record(&serde_json::to_vec(&record).unwrap()).unwrap();
            assert_eq!(visibility.role, ObservationRole::Other);
            assert!(!visibility.surface_eligible && visibility.unsupported.is_some());
        }
        for fields in [
            serde_json::json!({"memory_citation":"opaque"}),
            serde_json::json!({"memory_citation":{"entries":[{"path":"notes.md","lineStart":-1,"lineEnd":2,"note":"claim"}],"rolloutIds":[]}}),
            serde_json::json!({"memory_citation":{"entries":[],"rolloutIds":[7]}}),
            serde_json::json!({"memory_citation":{"entries":[],"rolloutIds":[],"authority":"accepted"}}),
            serde_json::json!({"delivery":"Async"}),
            serde_json::json!({"questions":true}),
            serde_json::json!({"questions":[{"title":7}]}),
            serde_json::json!({"questions":[{"title":"Choose","options":[7]}]}),
            serde_json::json!({"questions":[{"title":"Choose","authority":"accepted"}]}),
            serde_json::json!({"unknown_field":true}),
        ] {
            let mut item = serde_json::json!({"type":"AgentMessage","id":"a","content":[{"type":"Text","text":"text"}]});
            item.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            record["payload"]["item"] = item;
            let visibility = classify_record(&serde_json::to_vec(&record).unwrap()).unwrap();
            assert_eq!(visibility.role, ObservationRole::Other, "{fields}");
            assert!(!visibility.surface_eligible);
            assert_eq!(
                visibility.unsupported,
                Some(UnsupportedRecordClassification::UnknownRecordType),
                "{fields}"
            );
        }
    }

    #[test]
    fn agy_classify_and_capture_input_map_roles_timestamps_and_byte_ranges() {
        let user = serde_json::json!({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:00Z",
            "content": "<USER_REQUEST>ship it</USER_REQUEST>"
        })
        .to_string();
        let user_vis = classify_record_for_format(AGY_SOURCE_FORMAT, user.as_bytes()).unwrap();
        assert_eq!(user_vis.role, ObservationRole::Message);
        assert!(user_vis.surface_eligible && user_vis.unsupported.is_none());
        assert!(user_vis.source_time.is_some());

        let thinking = serde_json::json!({
            "step_index": 1,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:01Z",
            "thinking": "private chain"
        })
        .to_string();
        let thinking_vis =
            classify_record_for_format(AGY_SOURCE_FORMAT, thinking.as_bytes()).unwrap();
        assert_eq!(thinking_vis.role, ObservationRole::Other);
        assert!(!thinking_vis.surface_eligible);
        assert_eq!(
            thinking_vis.unsupported,
            Some(UnsupportedRecordClassification::Reasoning)
        );

        let checkpoint = serde_json::json!({
            "step_index": 2,
            "source": "SYSTEM",
            "type": "CHECKPOINT",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:02Z",
            "content": "checkpoint"
        })
        .to_string();
        let cp_vis = classify_record_for_format(AGY_SOURCE_FORMAT, checkpoint.as_bytes()).unwrap();
        assert_eq!(cp_vis.role, ObservationRole::StateProbe);
        assert!(!cp_vis.surface_eligible);
        assert!(is_coalesceable_session_noise(AGY_SOURCE_FORMAT, cp_vis));

        // Surface-eligible AGY tool-only PLANNER_RESPONSE and GENERIC records must NOT coalesce into noise spans.
        let tool_planner = serde_json::json!({
            "step_index": 3,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:03Z",
            "tool_calls": [{"name": "read_file", "args": {"Path": "README.md"}}]
        })
        .to_string();
        let tool_vis =
            classify_record_for_format(AGY_SOURCE_FORMAT, tool_planner.as_bytes()).unwrap();
        assert_eq!(tool_vis.role, ObservationRole::Intent);
        assert!(tool_vis.surface_eligible);
        assert!(!is_coalesceable_session_noise(AGY_SOURCE_FORMAT, tool_vis));

        let generic = serde_json::json!({
            "step_index": 4,
            "source": "TOOL",
            "type": "GENERIC",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:04Z",
            "content": "README ok"
        })
        .to_string();
        let generic_vis =
            classify_record_for_format(AGY_SOURCE_FORMAT, generic.as_bytes()).unwrap();
        assert_eq!(generic_vis.role, ObservationRole::Result);
        assert!(generic_vis.surface_eligible);
        assert!(!is_coalesceable_session_noise(
            AGY_SOURCE_FORMAT,
            generic_vis
        ));

        let conv_id = "1ef42da6-2578-4c43-856c-b2f85c301c23";
        let current = SessionImportCurrent {
            source_instance_id: Some(format!("session-agy:{conv_id}")),
            session_id: conv_id.into(),
            revision: 1,
            body_state: SessionBodyState::Importing,
            access_decision: None,
            source_event_seq: 1,
            metadata: evertrace_store::SessionMetadata {
                source_path: format!("{conv_id}/.system_generated/logs/transcript.jsonl"),
                source_format: AGY_SOURCE_FORMAT.into(),
                started_at_us: Some(1_765_184_400_000_000),
                ended_at_us: None,
                host: Some("agy".into()),
                model_profile: None,
                workspace_hint: Some("/work/repo".into()),
                repository_hint: None,
                worktree_hint: None,
                workspace_resolution_kind: WorkspaceResolutionKind::Repository,
                resolved_repository_instance_id: None,
                resolved_worktree_instance_id: None,
                repository_read_restrictions: None,
                prospective_origin: None,
                file_size: 400,
                file_mtime_us: 1_765_184_400_000_000,
                source_fingerprint: "fp-agy-1".into(),
                source_revision: SourceRevision::parse("rev-agy-1").unwrap(),
                parser_version: 1,
                metadata_state: MetadataState::Indexed,
            },
        };
        let first = capture_input(
            &current,
            user.as_bytes(),
            0,
            120,
            SourceRevisionMode::Append,
            None,
            user_vis,
        );
        let rewound = capture_input(
            &current,
            user.as_bytes(),
            240,
            360,
            SourceRevisionMode::Append,
            None,
            user_vis,
        );
        assert_eq!(first.source_kind, EvidenceSourceKind::AgySessionJsonl);
        assert_eq!(first.identity_domain, evertrace_agy::AGY_IDENTITY_DOMAIN);
        assert_eq!(first.adapter_manifest_ref, "agy-session-import-v1");
        assert_eq!(
            first.eligible_event_manifest_ref,
            "agy-session-import-events-v1"
        );
        assert_eq!(first.source_record_identity.as_deref(), Some("bytes:0-120"));
        assert_eq!(
            rewound.source_record_identity.as_deref(),
            Some("bytes:240-360")
        );
        assert_ne!(first.spool_record_id, rewound.spool_record_id);

        // T6: AGY oversized scan (max_record_bytes = None) skips past >16 MiB lines cleanly,
        // while Pi (Some(MAX_OVERSIZED_PI_RECORD_BYTES)) still rejects them as Unsupported.
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("evertrace-agy-t6-{}", RequestId::new_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("huge.jsonl");
        let payload_len = (MAX_OVERSIZED_PI_RECORD_BYTES as usize) + 64;
        let mut huge = vec![b'a'; payload_len];
        huge.push(b'\n');
        huge.extend_from_slice(b"{\"type\":\"USER_INPUT\"}\n");
        std::fs::write(&file, &huge).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let root = ConfinedRoot::open_external_source(&dir).unwrap();
        let rel = Path::new("huge.jsonl");
        let deadline = Instant::now() + Duration::from_secs(5);
        let id = root.probe_regular_file(rel, deadline).unwrap().unwrap();
        let mut pi_consumed = 0usize;
        assert!(matches!(
            scan_oversized_pi_line_end(
                &root,
                rel,
                id,
                0,
                0,
                0,
                id.size,
                Some(MAX_OVERSIZED_PI_RECORD_BYTES),
                Vec::new(),
                &mut pi_consumed,
                payload_len + 128,
                deadline,
            ),
            Err(SessionImportError::Unsupported)
        ));
        let mut agy_consumed = 0usize;
        let found = scan_oversized_pi_line_end(
            &root,
            rel,
            id,
            0,
            0,
            0,
            id.size,
            None,
            Vec::new(),
            &mut agy_consumed,
            payload_len + 128,
            deadline,
        )
        .unwrap();
        assert!(matches!(
            found,
            OversizedLineScan::Found { line_end, .. } if line_end == (payload_len + 1) as u64
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversized_scan_save_failure_after_ingested_records_reports_committed_progress() {
        use crate::session_import::{
            SessionCatalogService, SessionImportAdminAction, SessionImportAdminService,
        };
        use std::{fs, os::unix::fs::PermissionsExt, time::SystemTime};

        let root = std::env::temp_dir().join(format!(
            "evertrace-import-oversized-save-full-{}",
            RequestId::new_v7()
        ));
        let sessions = root.join("sessions/--non-repository--");
        fs::create_dir_all(&sessions).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(root.join("sessions"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&sessions, fs::Permissions::from_mode(0o700)).unwrap();

        let session = "oversized-save-full-1";
        let source = format!("session-pi:{session}");
        let transcript = sessions.join(format!("2026-08-30T00-00-00-000Z_{session}.jsonl"));
        let header = serde_json::json!({
            "type": "session",
            "version": 3,
            "id": session,
            "timestamp": "2026-08-30T00:00:00Z",
            "cwd": "/non-repository"
        });
        let msg = serde_json::json!({
            "type": "message",
            "id": "m1",
            "timestamp": "2026-08-30T00:00:01Z",
            "message": {"role": "user", "content": "earlier record before oversized line"}
        });
        let oversized = "x".repeat(MAX_RECORD_BYTES + 32 * 1024);
        let content = format!("{header}\n{msg}\n{oversized}\n");
        fs::write(&transcript, &content).unwrap();
        fs::set_permissions(&transcript, fs::Permissions::from_mode(0o600)).unwrap();

        let report = crate::repository::observe_session_catalog_report(
            transcript.to_str(),
            session,
            "oversized-save-full-test",
            None,
        )
        .unwrap();
        let (writer, actor) =
            crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
        let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
        catalog.refresh(&report).await.unwrap();
        let report = Arc::new(RwLock::new(Some(report)));
        let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        admin
            .handle(
                RequestId::new_v7(),
                session,
                SessionImportAdminAction::QueueImport,
                now,
            )
            .await
            .unwrap();
        DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();

        let worker =
            SessionImportWorker::new(writer.clone(), test_runtime(&root), Arc::clone(&report))
                .unwrap();
        let dummy_id = ConfinedFileIdentity {
            device: 1,
            inode: 1,
            size: 1,
            mtime_seconds: 1,
            mtime_nanoseconds: 0,
            ctime_seconds: 1,
            ctime_nanoseconds: 0,
        };
        {
            let mut scans = worker.oversized_scans.lock().await;
            for idx in 0..crate::maintenance::PER_LANE_LIMIT {
                scans.insert(
                    (format!("session-pi:full-{idx}"), ImportRangeKind::Whole),
                    OversizedScanState {
                        source_instance_id: Some(format!("session-pi:full-{idx}")),
                        source_revision: SourceRevision::parse("rev-dummy").unwrap(),
                        identity: dummy_id,
                        line_start: 0,
                        next_cursor: 1,
                        scanned_bytes: 1,
                        tail_anchor: Vec::new(),
                        touched_at: Instant::now(),
                    },
                );
            }
        }

        let budget = SessionImportBudget {
            max_bytes: MAX_RECORD_BYTES + 8 * 1024,
            max_records: 16,
            max_work_time: Duration::from_millis(250),
        };
        let progress = worker.process_checkpoint(&source, budget).await.unwrap();
        assert!(!progress.completed);
        assert!(progress.records > 0);
        assert!(progress.bytes > 0);

        let after_err = writer
            .session_import_context(&source)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_err.current.body_state, SessionBodyState::Partial);
        let prefix_end = format!("{header}\n{msg}\n").len() as u64;
        assert_eq!(
            after_err.watermark.as_ref().map(|wm| wm.source_sequence),
            Some(prefix_end)
        );
        assert!(
            !worker
                .oversized_scans
                .lock()
                .await
                .contains_key(&(source.clone(), ImportRangeKind::Whole))
        );

        worker.oversized_scans.lock().await.clear();
        let mut completed = false;
        for _ in 0..8 {
            if worker
                .process_checkpoint(&source, budget)
                .await
                .unwrap()
                .completed
            {
                completed = true;
                break;
            }
        }
        assert!(completed);
        assert_eq!(
            writer
                .session_import_context(&source)
                .await
                .unwrap()
                .unwrap()
                .current
                .body_state,
            SessionBodyState::Imported
        );

        writer.shutdown().await.unwrap();
        actor.await.unwrap().unwrap();
        fs::remove_dir_all(&root).unwrap();
        fs::remove_file(root.with_extension("maintenance.lock")).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn incomplete_at_eof_oversized_scans_evict_and_never_starve_ordinary_sessions() {
        use crate::session_import::{
            SessionCatalogService, SessionImportAdminAction, SessionImportAdminService,
        };
        use std::{fs, os::unix::fs::PermissionsExt, time::SystemTime};

        let root = std::env::temp_dir().join(format!(
            "evertrace-import-incomplete-evict-{}",
            RequestId::new_v7()
        ));
        let sessions = root.join("sessions/--non-repository--");
        fs::create_dir_all(&sessions).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(root.join("sessions"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&sessions, fs::Permissions::from_mode(0o700)).unwrap();

        let oversized_ids = [
            "oversized-01",
            "oversized-02",
            "oversized-03",
            "oversized-04",
            "oversized-06",
            "oversized-07",
            "oversized-08",
            "oversized-09",
        ];
        let ordinary_id = "oversized-05";
        let write_pi_file = |id: &str, body_line: &str| {
            let path = sessions.join(format!("2026-08-30T00-00-00-000Z_{id}.jsonl"));
            let header = serde_json::json!({
                "type": "session",
                "version": 3,
                "id": id,
                "timestamp": "2026-08-30T00:00:00Z",
                "cwd": "/non-repository"
            });
            fs::write(&path, format!("{header}\n{body_line}")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        };

        let incomplete_tail = "z".repeat(MAX_RECORD_BYTES + 16 * 1024);
        let mut first_tx = None;
        for id in oversized_ids {
            let tx = write_pi_file(id, &incomplete_tail);
            if first_tx.is_none() {
                first_tx = Some(tx);
            }
        }
        let first_tx = first_tx.unwrap();

        let report = crate::repository::observe_session_catalog_report(
            first_tx.to_str(),
            oversized_ids[0],
            "incomplete-eof-evict-test",
            None,
        )
        .unwrap();
        let (writer, actor) =
            crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
        let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
        catalog.refresh(&report).await.unwrap();
        let report = Arc::new(RwLock::new(Some(report)));
        let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        for id in oversized_ids {
            admin
                .handle(
                    RequestId::new_v7(),
                    id,
                    SessionImportAdminAction::QueueImport,
                    now,
                )
                .await
                .unwrap();
        }
        DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();

        let worker =
            SessionImportWorker::new(writer.clone(), test_runtime(&root), Arc::clone(&report))
                .unwrap();
        let budget = SessionImportBudget {
            max_bytes: MAX_RECORD_BYTES + 4 * 1024,
            max_records: 16,
            max_work_time: Duration::from_millis(250),
        };
        let (processed, retryable) = worker.process_queued_once(8, budget).await.unwrap();
        assert_eq!(processed, 8);
        assert!(retryable);
        assert_eq!(worker.oversized_scans.lock().await.len(), 8);

        let ordinary_msg = serde_json::json!({
            "type": "message",
            "id": "m-ord",
            "timestamp": "2026-08-30T00:00:01Z",
            "message": {"role": "user", "content": "ordinary queued session"}
        });
        write_pi_file(ordinary_id, &format!("{ordinary_msg}\n"));
        catalog
            .refresh(report.read().await.as_ref().unwrap())
            .await
            .unwrap();
        admin
            .handle(
                RequestId::new_v7(),
                ordinary_id,
                SessionImportAdminAction::QueueImport,
                now + 1,
            )
            .await
            .unwrap();

        let (_, _) = worker.process_queued_once(8, budget).await.unwrap();
        let ordinary_ctx = writer
            .session_import_context(&format!("session-pi:{ordinary_id}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ordinary_ctx.current.body_state,
            SessionBodyState::Imported,
            "ordinary session must not be starved even with 8 active oversized scans"
        );
        assert_eq!(
            worker.oversized_scans.lock().await.len(),
            1,
            "the 7 resumed IncompleteAtEof entries must be evicted from oversized_scans"
        );

        let (_, _) = worker.process_queued_once(8, budget).await.unwrap();
        assert!(
            worker.oversized_scans.lock().await.is_empty(),
            "all IncompleteAtEof entries must be evicted from oversized_scans"
        );
        assert_eq!(
            worker.eof_oversized_scans.lock().await.len(),
            8,
            "all 8 EOF cursors must remain preserved in eof_oversized_scans"
        );

        writer.shutdown().await.unwrap();
        actor.await.unwrap().unwrap();
        fs::remove_dir_all(&root).unwrap();
        fs::remove_file(root.with_extension("maintenance.lock")).unwrap();
    }

    fn test_git(path: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(path)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_agy_repo_session(
        writer: &WriterHandle,
        repo_ws: &Path,
        sid: &str,
        rel: &str,
        identity: ConfinedFileIdentity,
        existing_repo: Option<(
            evertrace_domain::ids::RepositoryId,
            evertrace_domain::ids::WorktreeId,
        )>,
        prospective_origin: Option<evertrace_store::ProspectiveSourceOrigin>,
        occurred_at_us: i64,
    ) -> (
        String,
        (
            evertrace_domain::ids::RepositoryId,
            evertrace_domain::ids::WorktreeId,
        ),
    ) {
        use evertrace_capture::CasDigest;
        use evertrace_domain::{
            ids::{RepositoryId, WorktreeId},
            repository::{
                GitObjectFormat, GitOperation, GitRegistrationState, PathObservation,
                RepositoryInstance, SnapshotCaptureStatus, WorktreeInstance, WorktreeKind,
                WorktreeLifecycle, WorktreeSnapshot,
            },
        };

        let deadline = Instant::now() + Duration::from_secs(2);
        let location = crate::repository::workspace_git_location(repo_ws, deadline)
            .unwrap()
            .unwrap();
        let ws_str = location.worktree_path.to_string_lossy().into_owned();
        let (repo_id, wt_id, emit_repo) = match existing_repo {
            Some((repo_id, wt_id)) => (repo_id, wt_id, false),
            None => (RepositoryId::new_v7(), WorktreeId::new_v7(), true),
        };
        let obs_path = |p: String| PathObservation {
            path: p,
            first_observed_at_us: occurred_at_us,
            last_observed_at_us: occurred_at_us,
            evidence_refs: vec!["agy:test".into()],
        };
        let mut payloads = Vec::new();
        if emit_repo {
            let repo_inst = RepositoryInstance {
                repository_id: repo_id,
                repository_revision: 1,
                predecessor_revision: None,
                current_path: ws_str.clone(),
                path_history: vec![obs_path(ws_str.clone())],
                git_common_dir_path: Some(location.common_dir.to_string_lossy().into_owned()),
                common_dir_filesystem: Some(location.common_dir_filesystem),
                object_format: Some(GitObjectFormat::Sha1),
                remote_fingerprints: Vec::new(),
                derived_from: None,
                identity_evidence_refs: vec!["agy:test".into()],
                recorded_at_us: occurred_at_us,
                user_disabled: false,
                capability_state: None,
            };
            let wt_inst = WorktreeInstance {
                worktree_instance_id: wt_id,
                worktree_revision: 1,
                predecessor_revision: None,
                repository_instance_id: repo_id,
                kind: WorktreeKind::Main,
                lifecycle: WorktreeLifecycle::Active,
                current_path: Some(ws_str.clone()),
                path_history: vec![obs_path(ws_str.clone())],
                git_admin_path_history: vec![obs_path(
                    location.git_dir.to_string_lossy().into_owned(),
                )],
                git_registration_state: GitRegistrationState::Registered,
                current_snapshot_id: prospective_origin
                    .as_ref()
                    .map(|origin| origin.snapshot_ref),
                created_event_ref: "agy:test".into(),
                terminal_event_ref: None,
                recreated_from_worktree_instance_id: None,
                recorded_at_us: occurred_at_us,
            };
            payloads.push(JournalPayload::RepositoryInstanceRecorded(Box::new(
                repo_inst,
            )));
            payloads.push(JournalPayload::WorktreeInstanceRecorded(Box::new(wt_inst)));
        }
        if let Some(origin) = prospective_origin.as_ref() {
            let snapshot = WorktreeSnapshot {
                worktree_snapshot_id: origin.snapshot_ref,
                worktree_instance_id: wt_id,
                head_oid: None,
                tree_oid: None,
                branch_ref: Some("refs/heads/main".into()),
                detached_head: false,
                tracked_diff_digest: None,
                index_digest: None,
                untracked_manifest_digest: None,
                relevant_anchor_digests: Vec::new(),
                dependency_fingerprints: Vec::new(),
                toolchain_fingerprint: None,
                git_operation: GitOperation::None,
                captured_at_us: occurred_at_us,
                evidence_refs: vec!["agy:test".into()],
                capture_status: SnapshotCaptureStatus::Complete,
                omission_reasons: Vec::new(),
            };
            payloads.push(JournalPayload::WorktreeSnapshotRecorded(Box::new(snapshot)));
        }
        let source_key = format!("session-agy:{sid}");
        let rev_str = CasDigest::for_protected_bytes(
            format!("{}:{}", identity.device, identity.inode).as_bytes(),
        )
        .to_string();
        let mtime_us = identity
            .mtime_seconds
            .checked_mul(1_000_000)
            .unwrap()
            .checked_add(i64::try_from(identity.mtime_nanoseconds / 1_000).unwrap())
            .unwrap();
        let metadata = evertrace_store::SessionMetadata {
            source_path: rel.to_owned(),
            source_format: AGY_SOURCE_FORMAT.into(),
            started_at_us: Some(1_765_184_400_000_000),
            ended_at_us: None,
            host: Some("agy".into()),
            model_profile: None,
            workspace_hint: Some(ws_str),
            repository_hint: None,
            worktree_hint: None,
            workspace_resolution_kind: WorkspaceResolutionKind::Repository,
            resolved_repository_instance_id: Some(repo_id),
            resolved_worktree_instance_id: Some(wt_id),
            repository_read_restrictions: Some(vec![repo_id]),
            prospective_origin,
            file_size: identity.size,
            file_mtime_us: mtime_us,
            source_fingerprint: session_source_fingerprint(identity).to_string(),
            source_revision: SourceRevision::parse(rev_str).unwrap(),
            parser_version: 1,
            metadata_state: MetadataState::Indexed,
        };
        payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
            SessionImportEvent {
                source_instance_id: Some(source_key.clone()),
                session_id: sid.to_owned(),
                revision: 1,
                predecessor_revision: None,
                occurred_at_us,
                event: SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata),
                },
            },
        )));
        let events = payloads
            .into_iter()
            .map(|payload| JournalEventDraft {
                occurred_at_us,
                source_kind: SourceKind::System,
                scope: EventScope {
                    session_id: Some(sid.to_owned()),
                    ..EventScope::default()
                },
                causation_id: None,
                correlation_id: None,
                effective_config_hash: [28; 32],
                algorithm_revision: "session_import_test".into(),
                payload,
            })
            .collect();
        let command = JournalCommand::new(CommandId::new_v7(), events).unwrap();
        writer.commit(command, occurred_at_us).await.unwrap();
        (source_key, (repo_id, wt_id))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn agy_eof_oversized_scan_waits_without_churn_and_resumes_from_tail_anchor() {
        use crate::session_import::{
            SessionCatalogService, SessionImportAdminAction, SessionImportAdminService,
        };
        use std::{
            fs,
            io::{Seek, SeekFrom, Write},
            os::unix::fs::PermissionsExt,
            time::SystemTime,
        };

        let root = std::env::temp_dir().join(format!(
            "evertrace-import-agy-eof-resume-{}",
            RequestId::new_v7()
        ));
        let repo_ws = root.join("repo");
        let gem_dir = root.join(".gemini");
        let app_dir = gem_dir.join("antigravity");
        let brain = app_dir.join("brain");
        let config_dir = gem_dir.join("config");
        let cli_dir = gem_dir.join("antigravity-cli");
        for dir in [
            &root,
            &repo_ws,
            &gem_dir,
            &app_dir,
            &brain,
            &config_dir,
            &cli_dir,
        ] {
            fs::create_dir_all(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        test_git(&repo_ws, &["init", "-q", "-b", "main"]);
        test_git(&repo_ws, &["commit", "--allow-empty", "-qm", "init"]);
        let deadline = Instant::now() + Duration::from_secs(2);
        let location = crate::repository::workspace_git_location(&repo_ws, deadline)
            .unwrap()
            .unwrap();
        let ws_str = location.worktree_path.to_string_lossy().into_owned();
        let settings = cli_dir.join("settings.json");
        fs::write(
            &settings,
            serde_json::to_vec(&serde_json::json!({ "trustedWorkspaces": [&ws_str] })).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).unwrap();

        let sid_a = "66666666-2578-4c43-856c-b2f85c301c23";
        let logs_a = brain.join(sid_a).join(".system_generated/logs");
        fs::create_dir_all(&logs_a).unwrap();
        fs::set_permissions(brain.join(sid_a), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            brain.join(sid_a).join(".system_generated"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(&logs_a, fs::Permissions::from_mode(0o700)).unwrap();
        let tx_a = logs_a.join("transcript.jsonl");
        let rel_a = format!("{sid_a}/.system_generated/logs/transcript.jsonl");

        let line0 = serde_json::json!({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:00Z",
            "content": "initial agy prompt"
        })
        .to_string();
        let incomplete_tail = format!(
            "{{\"step_index\":1,\"content\":\"{}TAIL_ANCHOR_MARKER_64",
            "x".repeat(MAX_RECORD_BYTES + 16 * 1024)
        );
        fs::write(&tx_a, format!("{line0}\n{incomplete_tail}")).unwrap();
        fs::set_permissions(&tx_a, fs::Permissions::from_mode(0o600)).unwrap();

        let mut report =
            crate::repository::observe_session_catalog_report(tx_a.to_str(), sid_a, "eof-a", None)
                .unwrap();
        report.merge_verified_agy_config_root(&config_dir).unwrap();
        let confined = ConfinedRoot::open_external_source(&brain).unwrap();
        let id_a0 = confined
            .probe_regular_file(Path::new(&rel_a), deadline)
            .unwrap()
            .unwrap();

        let (writer, actor) =
            crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
        let (source_a, repo_ids) =
            seed_agy_repo_session(&writer, &repo_ws, sid_a, &rel_a, id_a0, None, None, 1).await;
        let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
        let report = Arc::new(RwLock::new(Some(report)));
        let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        admin
            .handle(
                RequestId::new_v7(),
                sid_a,
                SessionImportAdminAction::QueueImport,
                now,
            )
            .await
            .unwrap();
        DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();
        let worker =
            SessionImportWorker::new(writer.clone(), test_runtime(&root), Arc::clone(&report))
                .unwrap();
        let budget = SessionImportBudget {
            max_bytes: id_a0.size as usize + 4096,
            max_records: 16,
            max_work_time: Duration::from_millis(250),
        };

        // 1. Checkpoint 1 commits line0 and hits EOF inside incomplete_tail.
        let p1 = worker.process_checkpoint(&source_a, budget).await.unwrap();
        assert_eq!(p1.records, 1);
        assert!(!p1.completed);
        assert!(worker.oversized_scans.lock().await.is_empty());
        {
            let eof_scans = worker.eof_oversized_scans.lock().await;
            let saved = eof_scans
                .get(&(source_a.clone(), ImportRangeKind::Whole))
                .expect("EOF scan cursor must be saved");
            assert_eq!(saved.next_cursor, id_a0.size);
            assert_eq!(saved.tail_anchor.len(), OVERSIZED_TAIL_ANCHOR_BYTES);
            assert!(saved.tail_anchor.ends_with(b"TAIL_ANCHOR_MARKER_64"));
        }

        // 2. Unchanged EOF: process_queued_once excludes from priority, retryable == false,
        //    0 journal writes; direct process_checkpoint returns Budget with 0 journal writes.
        let frontier_before = writer
            .session_import_context(&source_a)
            .await
            .unwrap()
            .unwrap()
            .frontier;
        let (processed, retryable) = worker.process_queued_once(8, budget).await.unwrap();
        assert_eq!(processed, 0);
        assert!(!retryable);
        assert_eq!(
            writer
                .session_import_context(&source_a)
                .await
                .unwrap()
                .unwrap()
                .frontier,
            frontier_before
        );
        let direct_err = worker
            .process_checkpoint(&source_a, budget)
            .await
            .unwrap_err();
        assert_eq!(direct_err, SessionImportError::Budget);
        assert_eq!(
            writer
                .session_import_context(&source_a)
                .await
                .unwrap()
                .unwrap()
                .frontier,
            frontier_before
        );

        // 3. Append '\n' + valid AGY record, refresh catalog, resume from next_cursor.
        let line2 = serde_json::json!({
            "step_index": 2,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:05Z",
            "content": "resumed after oversized eof"
        })
        .to_string();
        let appended_tail = format!("\n{line2}\n");
        {
            let mut f = fs::OpenOptions::new().append(true).open(&tx_a).unwrap();
            f.write_all(appended_tail.as_bytes()).unwrap();
            f.flush().unwrap();
        }
        catalog
            .refresh(report.read().await.as_ref().unwrap())
            .await
            .unwrap();
        let p2 = worker.process_checkpoint(&source_a, budget).await.unwrap();
        assert!(p2.completed);
        assert_eq!(p2.records, 2);
        assert_eq!(
            p2.bytes,
            appended_tail.len(),
            "checkpoint 2 must read only appended tail from next_cursor"
        );
        let ctx_a = writer
            .session_import_context(&source_a)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ctx_a.current.body_state, SessionBodyState::Imported);
        assert!(worker.oversized_scans.lock().await.is_empty());
        assert!(worker.eof_oversized_scans.lock().await.is_empty());

        // 4. Same-inode prefix rewrite inside tail_anchor marks SourceReplaced.
        let sid_b = "77777777-2578-4c43-856c-b2f85c301c23";
        let logs_b = brain.join(sid_b).join(".system_generated/logs");
        fs::create_dir_all(&logs_b).unwrap();
        fs::set_permissions(brain.join(sid_b), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            brain.join(sid_b).join(".system_generated"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(&logs_b, fs::Permissions::from_mode(0o700)).unwrap();
        let tx_b = logs_b.join("transcript.jsonl");
        let rel_b = format!("{sid_b}/.system_generated/logs/transcript.jsonl");
        fs::write(&tx_b, format!("{line0}\n{incomplete_tail}")).unwrap();
        fs::set_permissions(&tx_b, fs::Permissions::from_mode(0o600)).unwrap();
        let id_b0 = confined
            .probe_regular_file(Path::new(&rel_b), deadline)
            .unwrap()
            .unwrap();
        let (source_b, _) = seed_agy_repo_session(
            &writer,
            &repo_ws,
            sid_b,
            &rel_b,
            id_b0,
            Some(repo_ids),
            None,
            2,
        )
        .await;
        admin
            .handle(
                RequestId::new_v7(),
                sid_b,
                SessionImportAdminAction::QueueImport,
                now + 1,
            )
            .await
            .unwrap();
        let pb1 = worker.process_checkpoint(&source_b, budget).await.unwrap();
        assert_eq!(pb1.records, 1);
        assert!(
            worker
                .eof_oversized_scans
                .lock()
                .await
                .contains_key(&(source_b.clone(), ImportRangeKind::Whole))
        );
        {
            let mut f = fs::OpenOptions::new().write(true).open(&tx_b).unwrap();
            f.seek(SeekFrom::Start(id_b0.size - 16)).unwrap();
            f.write_all(b"REWRITTEN_PREFIX").unwrap();
            f.seek(SeekFrom::End(0)).unwrap();
            f.write_all(appended_tail.as_bytes()).unwrap();
            f.flush().unwrap();
        }
        catalog
            .refresh(report.read().await.as_ref().unwrap())
            .await
            .unwrap();
        let rewrite_err = worker
            .process_checkpoint(&source_b, budget)
            .await
            .unwrap_err();
        assert_eq!(rewrite_err, SessionImportError::Changed);
        let ctx_b = writer
            .session_import_context(&source_b)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ctx_b.current.body_state, SessionBodyState::SourceReplaced);

        // 5. Verify MAX_EOF_OVERSIZED_SCANS capacity bound evicts oldest touched_at.
        let now_inst = Instant::now();
        for idx in 0..=MAX_EOF_OVERSIZED_SCANS {
            let state = OversizedScanState {
                source_instance_id: Some(format!("session-agy:evict-{idx}")),
                source_revision: ctx_b.current.metadata.source_revision.clone(),
                identity: id_b0,
                line_start: 0,
                next_cursor: 10 + idx as u64,
                scanned_bytes: 10,
                tail_anchor: vec![b'a'; 8],
                touched_at: now_inst + Duration::from_millis(idx as u64),
            };
            assert!(
                worker
                    .save_eof_oversized_scan(
                        (format!("session-agy:evict-{idx}"), ImportRangeKind::Whole),
                        state,
                    )
                    .await
            );
        }
        let eof_scans = worker.eof_oversized_scans.lock().await;
        assert_eq!(eof_scans.len(), MAX_EOF_OVERSIZED_SCANS);
        assert!(!eof_scans.contains_key(&("session-agy:evict-0".into(), ImportRangeKind::Whole)));
        assert!(eof_scans.contains_key(&(
            format!("session-agy:evict-{MAX_EOF_OVERSIZED_SCANS}"),
            ImportRangeKind::Whole,
        )));
        drop(eof_scans);

        writer.shutdown().await.unwrap();
        actor.await.unwrap().unwrap();
        fs::remove_dir_all(&root).unwrap();
        fs::remove_file(root.with_extension("maintenance.lock")).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closed_origin_worker_resumes_fence_scan_across_checkpoints_and_preserves_closed_flag()
    {
        use crate::session_import::{
            SessionCatalogService, SessionImportAdminAction, SessionImportAdminService,
        };
        use evertrace_domain::ids::WorktreeSnapshotId;
        use evertrace_store::ProspectiveSourceOrigin;
        use std::{fs, io::Write, os::unix::fs::PermissionsExt, time::SystemTime};

        let root = std::env::temp_dir().join(format!(
            "evertrace-import-closed-fence-worker-{}",
            RequestId::new_v7()
        ));
        let repo_ws = root.join("repo");
        let gem_dir = root.join(".gemini");
        let app_dir = gem_dir.join("antigravity");
        let brain = app_dir.join("brain");
        let config_dir = gem_dir.join("config");
        let cli_dir = gem_dir.join("antigravity-cli");
        let sid = "88888888-2578-4c43-856c-b2f85c301c23";
        let logs = brain.join(sid).join(".system_generated/logs");
        for dir in [
            &root,
            &repo_ws,
            &gem_dir,
            &app_dir,
            &brain,
            &config_dir,
            &cli_dir,
            &brain.join(sid),
            &brain.join(sid).join(".system_generated"),
            &logs,
        ] {
            fs::create_dir_all(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        test_git(&repo_ws, &["init", "-q", "-b", "main"]);
        test_git(&repo_ws, &["commit", "--allow-empty", "-qm", "init"]);
        let deadline = Instant::now() + Duration::from_secs(2);
        let location = crate::repository::workspace_git_location(&repo_ws, deadline)
            .unwrap()
            .unwrap();
        let ws_str = location.worktree_path.to_string_lossy().into_owned();
        let settings = cli_dir.join("settings.json");
        fs::write(
            &settings,
            serde_json::to_vec(&serde_json::json!({ "trustedWorkspaces": [&ws_str] })).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&settings, fs::Permissions::from_mode(0o600)).unwrap();

        let tx = logs.join("transcript.jsonl");
        let rel = format!("{sid}/.system_generated/logs/transcript.jsonl");
        let line0 = serde_json::json!({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:00Z",
            "content": "prefix record"
        })
        .to_string();
        let partial_span_head = concat!(
            "{\"step_index\":1,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",",
            "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:00:01Z\",\"content\":\"head"
        );
        fs::write(&tx, format!("{line0}\n{partial_span_head}")).unwrap();
        fs::set_permissions(&tx, fs::Permissions::from_mode(0o600)).unwrap();

        let mut report =
            crate::repository::observe_session_catalog_report(tx.to_str(), sid, "fence-w", None)
                .unwrap();
        report.merge_verified_agy_config_root(&config_dir).unwrap();
        let confined = ConfinedRoot::open_external_source(&brain).unwrap();
        let id0 = confined
            .probe_regular_file(Path::new(&rel), deadline)
            .unwrap()
            .unwrap();
        let observed_end = id0.size;

        let (writer, actor) =
            crate::spawn_writer(crate::open_writer(&root.join("data")).await.unwrap(), 16).unwrap();
        let (source_key, _) = seed_agy_repo_session(
            &writer,
            &repo_ws,
            sid,
            &rel,
            id0,
            None,
            Some(ProspectiveSourceOrigin {
                snapshot_ref: WorktreeSnapshotId::new_v7(),
                observed_end,
                record_start: None,
                closed: true,
            }),
            1,
        )
        .await;
        let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
        let report = Arc::new(RwLock::new(Some(report)));
        let admin = SessionImportAdminService::new(writer.clone(), Arc::clone(&report), [28; 32]);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_micros() as i64;
        admin
            .handle(
                RequestId::new_v7(),
                sid,
                SessionImportAdminAction::QueueImport,
                now,
            )
            .await
            .unwrap();
        DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();
        let worker =
            SessionImportWorker::new(writer.clone(), test_runtime(&root), Arc::clone(&report))
                .unwrap();
        let budget = SessionImportBudget {
            max_bytes: 256 * 1024,
            max_records: 16,
            max_work_time: Duration::from_millis(250),
        };

        // Checkpoint 1: closed origin with no '\n' after observed_end caches fence progress.
        let p1 = worker
            .process_checkpoint(&source_key, budget)
            .await
            .unwrap();
        assert_eq!(
            p1,
            SessionImportProgress {
                records: 0,
                bytes: 0,
                completed: false,
            }
        );
        let ctx1 = writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .unwrap();
        let origin1 = ctx1.current.metadata.prospective_origin.unwrap();
        assert!(origin1.closed);
        assert_eq!(origin1.record_start, None);

        // Checkpoint 2: append more partial bytes without '\n', refresh catalog, still pending.
        {
            let mut f = fs::OpenOptions::new().append(true).open(&tx).unwrap();
            f.write_all(&vec![b'y'; 64 * 1024]).unwrap();
            f.flush().unwrap();
        }
        catalog
            .refresh(report.read().await.as_ref().unwrap())
            .await
            .unwrap();
        let p2 = worker
            .process_checkpoint(&source_key, budget)
            .await
            .unwrap();
        assert_eq!(
            p2,
            SessionImportProgress {
                records: 0,
                bytes: 0,
                completed: false,
            }
        );

        // Checkpoint 3: append closing quote/brace/newline + suffix record, resolving record_start.
        let line2 = serde_json::json!({
            "step_index": 2,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-08T09:00:05Z",
            "content": "suffix record after closed origin"
        })
        .to_string();
        {
            let mut f = fs::OpenOptions::new().append(true).open(&tx).unwrap();
            f.write_all(b"\"}\n").unwrap();
            f.flush().unwrap();
        }
        let expected_fence = confined
            .probe_regular_file(Path::new(&rel), deadline)
            .unwrap()
            .unwrap()
            .size;
        {
            let mut f = fs::OpenOptions::new().append(true).open(&tx).unwrap();
            f.write_all(format!("{line2}\n").as_bytes()).unwrap();
            f.flush().unwrap();
        }
        catalog
            .refresh(report.read().await.as_ref().unwrap())
            .await
            .unwrap();
        let p3 = worker
            .process_checkpoint(&source_key, budget)
            .await
            .unwrap();
        assert_eq!(
            p3,
            SessionImportProgress {
                records: 0,
                bytes: 0,
                completed: false,
            }
        );
        let ctx3 = writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .unwrap();
        let origin3 = ctx3.current.metadata.prospective_origin.unwrap();
        assert!(origin3.closed);
        assert_eq!(origin3.record_start, Some(expected_fence));

        // Subsequent checkpoints import both HistoricalPrefix and approved AGY ProspectiveSuffix.
        let mut completed = false;
        for _ in 0..8 {
            if worker
                .process_checkpoint(&source_key, budget)
                .await
                .unwrap()
                .completed
            {
                completed = true;
                break;
            }
        }
        assert!(completed);
        let final_ctx = writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(final_ctx.current.body_state, SessionBodyState::Imported);
        let final_origin = final_ctx.current.metadata.prospective_origin.unwrap();
        assert!(final_origin.closed);
        assert_eq!(final_origin.record_start, Some(expected_fence));

        writer.shutdown().await.unwrap();
        actor.await.unwrap().unwrap();
        fs::remove_dir_all(&root).unwrap();
        fs::remove_file(root.with_extension("maintenance.lock")).unwrap();
    }
}
