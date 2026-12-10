mod classify;
mod oversized;
mod pi_fork;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_capture::{
    CasStore, ConfinedFileIdentity, ConfinedReadError, ConfinedRoot, DeviceKey, DeviceKeyStore,
    MaintenanceFence, RuntimeSnapshot, SpoolRecord, confined_read::ConfinedRangeReader,
    prepare_external_indexed_record,
};
use evertrace_codex::CodexCapabilities;
use evertrace_domain::{
    evidence::{
        EvidenceByteRange, SourceRevision, SourceRevisionMode, UnsupportedRecordClassification,
    },
    ids::CommandId,
};
use evertrace_store::{
    BodyStateReason, DurableJob, EventScope, JobLease, JobStatus, JobTerminalAudit,
    JobTerminalOutcome, JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    MetadataState, SessionAccessDecision, SessionBodyState, SessionImportContext,
    SessionImportCurrent, SessionImportEvent, SessionImportEventKind, SourceIngestWatermark,
    SourceKind, WorkspaceResolutionKind,
};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};

use crate::{
    EvidenceIngestor, WriterHandle,
    repository::SESSION_ROOT_PROBE_BUDGET,
    session_import::{
        AGY_SOURCE_FORMAT, ClosedFenceScanCache, MAX_RECORD_BYTES, NormalizedSessionHeader,
        PI_SOURCE_FORMAT, ProspectiveWatermarkState, identity_mtime_us,
        preflight_import_context_with_fence_scans, qualified_roots_for_kind,
        session_root_kind_for_format, session_source_fingerprint,
        source_closed_handoff_allowed_with_header, source_header_current_in_root,
        source_ids_from_relative, source_ingest_read_allowed_with_header,
    },
};

use self::{
    classify::{
        RecordVisibility, capture_input, classify_record_for_format, is_coalesceable_session_noise,
    },
    oversized::{
        MAX_OVERSIZED_PI_RECORD_BYTES, OversizedLineScan, OversizedScanState, OversizedScanTracker,
        ResumedOversizedScan, scan_oversized_line_end, tail_anchor_slice,
    },
    pi_fork::{PiForkPrefixCache, PiForkPrefixState, load_pi_fork_prefix_state},
};

const CHUNK_BYTES: usize = 128 * 1024;
const MAX_RECORDS: usize = 256;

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
    oversized: Arc<Mutex<OversizedScanTracker>>,
    closed_fence_scans: Arc<Mutex<ClosedFenceScanCache>>,
    pi_fork_cache: Arc<Mutex<PiForkPrefixCache>>,
    next_session: Arc<Mutex<Option<String>>>,
    operation_config: Option<Arc<evertrace_domain::config::EffectiveConfig>>,
    config: Option<Arc<crate::ConfigReloadService>>,
    cached_device_key: Arc<std::sync::OnceLock<DeviceKey>>,
    cas_initialized: Arc<std::sync::OnceLock<()>>,
    #[cfg(test)]
    terminal_handoff_pause: Option<Arc<tokio::sync::Notify>>,
}

enum CheckpointOutcome {
    Progress(SessionImportProgress),
    WaitingAtEof,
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

struct CheckpointScanOutput {
    records: Vec<(SpoolRecord, Vec<u8>)>,
    pending_start: u64,
    pending_empty: bool,
    consumed: usize,
    eof: bool,
    pending_oversized: Option<OversizedScanState>,
    eof_oversized: Option<OversizedScanState>,
    fork_verified_until: Option<u64>,
    fork_exited_at: Option<u64>,
}

struct CheckpointScanner<'a> {
    range_reader: &'a ConfinedRangeReader<'a>,
    identity: ConfinedFileIdentity,
    current: &'a SessionImportCurrent,
    import_range_end: u64,
    allow_corrupt_record_gaps: bool,
    oversized_record_cap: Option<u64>,
    max_bytes: usize,
    deadline: Instant,
    cursor: u64,
    pending_start: u64,
    pending: Vec<u8>,
    consumed: usize,
    batch: ImportRecordBuilder<'a>,
    fork_prefix: Option<PiForkPrefixState>,
    skipped_span: Option<(u64, u64, usize)>,
    noise_span: Option<(u64, u64, usize)>,
    eof: bool,
    pending_oversized: Option<OversizedScanState>,
    eof_oversized: Option<OversizedScanState>,
}

impl CheckpointScanner<'_> {
    fn make_oversized_state(
        &self,
        line_start: u64,
        next_cursor: u64,
        scanned_bytes: u64,
        tail_anchor: Vec<u8>,
    ) -> OversizedScanState {
        OversizedScanState {
            source_instance_id: self.current.source_instance_id.clone(),
            source_revision: self.current.metadata.source_revision.clone(),
            identity: self.identity,
            line_start,
            next_cursor,
            scanned_bytes,
            tail_anchor,
            touched_at: Instant::now(),
            is_oversized: true,
        }
    }

    fn run_oversized_scan(
        &mut self,
        line_start: u64,
        buffered_len: u64,
        scan_cursor: u64,
        tail_anchor: Vec<u8>,
    ) -> Result<bool, SessionImportError> {
        match scan_oversized_line_end(
            self.range_reader,
            line_start,
            buffered_len,
            scan_cursor,
            self.import_range_end,
            self.oversized_record_cap,
            tail_anchor,
            &mut self.consumed,
            self.max_bytes,
            self.deadline,
        )? {
            OversizedLineScan::Found {
                line_end,
                leftover,
                next_cursor,
            } => {
                self.batch.push_record_gap(
                    line_start,
                    line_end,
                    "oversized_record",
                    UnsupportedRecordClassification::Binary,
                )?;
                self.pending = leftover;
                self.pending_start = line_end;
                self.cursor = next_cursor;
                Ok(true)
            }
            OversizedLineScan::Paused {
                next_cursor,
                scanned_bytes,
                tail_anchor,
            } => {
                self.pending_oversized = Some(self.make_oversized_state(
                    line_start,
                    next_cursor,
                    scanned_bytes,
                    tail_anchor,
                ));
                Ok(false)
            }
            OversizedLineScan::IncompleteAtEof {
                next_cursor,
                scanned_bytes,
                tail_anchor,
            } => {
                self.eof_oversized = Some(self.make_oversized_state(
                    line_start,
                    next_cursor,
                    scanned_bytes,
                    tail_anchor,
                ));
                Ok(false)
            }
        }
    }

    fn resume_oversized(&mut self, saved: OversizedScanState) -> Result<(), SessionImportError> {
        if let Some(prefix) = self.fork_prefix.as_mut() {
            prefix.exited_at.get_or_insert(saved.line_start);
            prefix.in_prefix = false;
        }
        if self.run_oversized_scan(
            saved.line_start,
            saved.scanned_bytes,
            saved.next_cursor,
            saved.tail_anchor,
        )? {
            self.eof = self.cursor == self.import_range_end && !self.pending.contains(&b'\n');
        }
        Ok(())
    }

    fn scan_loop(&mut self) -> Result<(), SessionImportError> {
        while self.pending_oversized.is_none()
            && self.eof_oversized.is_none()
            && !self.batch.is_full()
            && ((self.consumed < self.max_bytes && self.cursor < self.import_range_end)
                || self.pending.contains(&b'\n'))
        {
            if Instant::now() >= self.deadline {
                break;
            }
            if !self.pending.contains(&b'\n') {
                let remaining = self.max_bytes - self.consumed;
                let max_len = CHUNK_BYTES.min(remaining).min(
                    usize::try_from(self.import_range_end - self.cursor)
                        .map_err(|_| SessionImportError::Budget)?,
                );
                let chunk = self
                    .range_reader
                    .read_range(self.cursor, max_len, self.deadline)
                    .map_err(map_source_read)?;
                if chunk.bytes.is_empty() && !chunk.eof {
                    return Err(SessionImportError::Changed);
                }
                self.consumed += chunk.bytes.len();
                self.pending.extend_from_slice(&chunk.bytes);
                self.cursor = chunk.next_offset;
                if chunk.eof && self.cursor < self.import_range_end {
                    return Err(SessionImportError::Changed);
                }
            }
            let mut used = 0_usize;
            let mut line_checks = 0_u32;
            while !self.batch.is_full() {
                if (line_checks & 63) == 0 && Instant::now() >= self.deadline {
                    break;
                }
                line_checks = line_checks.wrapping_add(1);
                let Some(relative_end) =
                    self.pending[used..].iter().position(|byte| *byte == b'\n')
                else {
                    break;
                };
                let end = used + relative_end;
                let line_start = self
                    .pending_start
                    .checked_add(u64::try_from(used).map_err(|_| SessionImportError::Budget)?)
                    .ok_or(SessionImportError::Budget)?;
                let line_end = line_start
                    .checked_add(
                        u64::try_from(end - used + 1).map_err(|_| SessionImportError::Budget)?,
                    )
                    .ok_or(SessionImportError::Budget)?;
                if end - used > MAX_RECORD_BYTES {
                    if let Some(prefix) = self.fork_prefix.as_mut() {
                        prefix.exited_at.get_or_insert(line_start);
                        prefix.in_prefix = false;
                    }
                    if self
                        .batch
                        .flush_skipped_span(&mut self.skipped_span, "fork_prefix_dedup")?
                        || self
                            .batch
                            .flush_skipped_span(&mut self.noise_span, "indexed_noise_span")?
                    {
                        break;
                    }
                    self.batch.push_record_gap(
                        line_start,
                        line_end,
                        "oversized_record",
                        UnsupportedRecordClassification::Binary,
                    )?;
                    used = end + 1;
                    continue;
                }
                let line = &self.pending[used..end];
                if line_start > 0
                    && let Some(prefix) = self.fork_prefix.as_mut()
                    && prefix.in_prefix
                {
                    if evertrace_pi::session_import::extract_entry_id_cow(line)
                        .is_some_and(|id| prefix.parent_ids.contains(id.as_ref()))
                    {
                        if self
                            .batch
                            .flush_skipped_span(&mut self.noise_span, "indexed_noise_span")?
                        {
                            break;
                        }
                        prefix.verified_until = line_end;
                        extend_span(&mut self.skipped_span, line_start, line_end);
                        used = end + 1;
                        continue;
                    }
                    prefix.in_prefix = false;
                    prefix.exited_at.get_or_insert(line_start);
                    if self
                        .batch
                        .flush_skipped_span(&mut self.skipped_span, "fork_prefix_dedup")?
                    {
                        break;
                    }
                }
                match classify_record_for_format(&self.current.metadata.source_format, line) {
                    Ok(visibility)
                        if is_coalesceable_session_noise(
                            &self.current.metadata.source_format,
                            visibility,
                        ) =>
                    {
                        extend_span(&mut self.noise_span, line_start, line_end);
                    }
                    Ok(visibility) => {
                        if self
                            .batch
                            .flush_skipped_span(&mut self.noise_span, "indexed_noise_span")?
                        {
                            break;
                        }
                        self.batch
                            .push_record(line, line_start, line_end, visibility)?;
                        if line_start == 0
                            && let Some(prefix) = self.fork_prefix.as_mut()
                            && prefix.in_prefix
                        {
                            prefix.verified_until = prefix.verified_until.max(line_end);
                        }
                    }
                    Err(SessionImportError::Unsupported)
                        if self.allow_corrupt_record_gaps && line_start > 0 =>
                    {
                        if self
                            .batch
                            .flush_skipped_span(&mut self.noise_span, "indexed_noise_span")?
                        {
                            break;
                        }
                        self.batch.push_record_gap(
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
            self.pending.drain(..used);
            self.pending_start = self
                .pending_start
                .checked_add(u64::try_from(used).map_err(|_| SessionImportError::Budget)?)
                .ok_or(SessionImportError::Budget)?;
            if self.batch.is_empty()
                && self.skipped_span.is_none()
                && self.noise_span.is_none()
                && self.pending.len() == MAX_RECORD_BYTES
                && self.consumed >= self.max_bytes
                && self.cursor < self.import_range_end
                && Instant::now() < self.deadline
            {
                let probe = self
                    .range_reader
                    .read_range(self.cursor, 1, self.deadline)
                    .map_err(map_source_read)?;
                if probe.bytes.is_empty() && !probe.eof {
                    return Err(SessionImportError::Changed);
                }
                self.consumed = self.consumed.saturating_add(probe.bytes.len());
                self.pending.extend_from_slice(&probe.bytes);
                self.cursor = probe.next_offset;
                if probe.bytes.as_slice() == b"\n" {
                    continue;
                }
            }
            while !self.batch.is_full()
                && Instant::now() < self.deadline
                && self.pending.len() > MAX_RECORD_BYTES
                && !self.pending[..=MAX_RECORD_BYTES].contains(&b'\n')
            {
                if let Some(prefix) = self.fork_prefix.as_mut() {
                    prefix.exited_at.get_or_insert(self.pending_start);
                    prefix.in_prefix = false;
                }
                if self
                    .batch
                    .flush_skipped_span(&mut self.skipped_span, "fork_prefix_dedup")?
                    || self
                        .batch
                        .flush_skipped_span(&mut self.noise_span, "indexed_noise_span")?
                {
                    break;
                }
                if let Some(rel_end) = self.pending[MAX_RECORD_BYTES + 1..]
                    .iter()
                    .position(|byte| *byte == b'\n')
                {
                    let end = MAX_RECORD_BYTES + 1 + rel_end;
                    let line_start = self.pending_start;
                    let line_end = line_start
                        .checked_add(
                            u64::try_from(end + 1).map_err(|_| SessionImportError::Budget)?,
                        )
                        .ok_or(SessionImportError::Budget)?;
                    if self
                        .oversized_record_cap
                        .is_some_and(|cap| line_end.saturating_sub(line_start) > cap)
                    {
                        return Err(SessionImportError::Unsupported);
                    }
                    self.batch.push_record_gap(
                        line_start,
                        line_end,
                        "oversized_record",
                        UnsupportedRecordClassification::Binary,
                    )?;
                    self.pending.drain(..=end);
                    self.pending_start = line_end;
                } else {
                    let line_start = self.pending_start;
                    let buffered_len = u64::try_from(self.pending.len())
                        .map_err(|_| SessionImportError::Budget)?;
                    let initial_tail = tail_anchor_slice(&self.pending);
                    self.pending.clear();
                    if !self.run_oversized_scan(
                        line_start,
                        buffered_len,
                        self.cursor,
                        initial_tail,
                    )? {
                        break;
                    }
                }
            }
            self.eof = self.cursor == self.import_range_end && !self.pending.contains(&b'\n');
            if self.eof || self.batch.is_full() {
                break;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<CheckpointScanOutput, SessionImportError> {
        let _ = self
            .batch
            .flush_skipped_span(&mut self.skipped_span, "fork_prefix_dedup")?;
        let _ = self
            .batch
            .flush_skipped_span(&mut self.noise_span, "indexed_noise_span")?;
        let (fork_verified_until, fork_exited_at) = match self.fork_prefix {
            Some(prefix) => (Some(prefix.verified_until), prefix.exited_at),
            None => (None, None),
        };
        Ok(CheckpointScanOutput {
            records: self.batch.records,
            pending_start: self.pending_start,
            pending_empty: self.pending.is_empty(),
            consumed: self.consumed,
            eof: self.eof,
            pending_oversized: self.pending_oversized,
            eof_oversized: self.eof_oversized,
            fork_verified_until,
            fork_exited_at,
        })
    }
}

fn eof_tail_state(
    current: &SessionImportCurrent,
    identity: ConfinedFileIdentity,
    range_end: u64,
    scanned: &mut CheckpointScanOutput,
) -> Option<OversizedScanState> {
    if let Some(eof_state) = scanned.eof_oversized.take() {
        return Some(eof_state);
    }
    (scanned.eof && !scanned.pending_empty).then(|| OversizedScanState {
        source_instance_id: current.source_instance_id.clone(),
        source_revision: current.metadata.source_revision.clone(),
        identity,
        line_start: scanned.pending_start,
        next_cursor: range_end,
        scanned_bytes: range_end.saturating_sub(scanned.pending_start),
        tail_anchor: Vec::new(),
        touched_at: Instant::now(),
        is_oversized: false,
    })
}

fn extend_span(span: &mut Option<(u64, u64, usize)>, line_start: u64, line_end: u64) {
    match span {
        Some((_, span_end, count)) => {
            *span_end = line_end;
            *count += 1;
        }
        None => {
            *span = Some((line_start, line_end, 1));
        }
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
            oversized: Arc::new(Mutex::new(OversizedScanTracker::default())),
            closed_fence_scans: Arc::new(Mutex::new(ClosedFenceScanCache::default())),
            pi_fork_cache: Arc::new(Mutex::new(PiForkPrefixCache::default())),
            #[cfg(test)]
            terminal_handoff_pause: None,
            next_session: Arc::new(Mutex::new(None)),
            operation_config: None,
            config: None,
            cached_device_key: Arc::new(std::sync::OnceLock::new()),
            cas_initialized: Arc::new(std::sync::OnceLock::new()),
        })
    }

    fn load_device_key(&self) -> Result<DeviceKey, SessionImportError> {
        if let Some(key) = self.cached_device_key.get() {
            return Ok(key.clone());
        }
        let key = DeviceKeyStore::new(self.runtime.device_key_dir.clone())
            .load()
            .map_err(|_| SessionImportError::Persistence)?;
        let _ = self.cached_device_key.set(key.clone());
        Ok(key)
    }

    fn new_ingestor(&self) -> Result<EvidenceIngestor, SessionImportError> {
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
        Ok(ingestor)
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
            max_work_time: budget.max_work_time.min(Duration::from_millis(1000)),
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
        if preflight_import_context_with_fence_scans(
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
        let allow_closed_handoff = pending_ranges.is_empty()
            && terminal
                == Some((
                    SessionBodyState::Partial,
                    BodyStateReason::ApprovalUnavailable,
                ));
        let (root, relative, identity, header) = match self.authorized_source(
            &report,
            &context,
            allow_closed_handoff,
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
                self.oversized.lock().await.clear_session(session_id);
                self.clear_closed_fence_scan(session_id).await;
                self.pi_fork_cache.lock().await.clear_session(session_id);
                return Err(error);
            }
        };
        let key = self.load_device_key()?;
        let import_range = if pending_ranges.is_empty() {
            None
        } else {
            Some(self.choose_import_range(&context, &pending_ranges).await?)
        };
        let Some(import_range) = import_range else {
            return self
                .finish_empty_range_handoff(&context, &root, &relative, identity, terminal)
                .await;
        };
        let offset = import_range.start;
        let is_pi = current.metadata.source_format == PI_SOURCE_FORMAT;
        let allow_corrupt_record_gaps =
            is_pi || current.metadata.source_format == AGY_SOURCE_FORMAT;
        let scan_key = (session_id.to_owned(), import_range.kind);
        let deadline = Instant::now() + budget.max_work_time;
        if self.oversized.lock().await.is_waiting_at_eof(
            &scan_key,
            current,
            identity,
            offset,
            import_range.end,
        ) {
            self.consume_body_turn(&context, import_range.kind, &pending_ranges)
                .await;
            return Ok(CheckpointOutcome::WaitingAtEof);
        }
        let reader = root
            .open_range_reader(&relative, identity, deadline)
            .map_err(map_source_read)?;
        // O(1) boundary check when resuming after a previously committed JSONL
        // line: every committed record ended with `\n`, so a missing newline at
        // `offset - 1` proves an in-place rewrite shifted byte offsets.
        if offset > 0 {
            let boundary = reader
                .read_range(offset - 1, 1, deadline)
                .map_err(map_source_read)?;
            if boundary.bytes.as_slice() != b"\n" {
                self.mark_source_replaced(current, identity).await?;
                return Err(SessionImportError::Changed);
            }
        }
        let resumed_scan = match self
            .revalidate_resumed_oversized_scan(
                &scan_key,
                current,
                &root,
                &relative,
                &reader,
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
        };
        let lease = self.claim_job_and_start(&context).await?;
        let previous_revision = context.previous_revision.clone();
        let mut ingestor = self.new_ingestor()?;
        let data_dir = self
            .runtime
            .data_dir()
            .map_err(|_| SessionImportError::Persistence)?;
        let fence =
            MaintenanceFence::open(data_dir).map_err(|_| SessionImportError::Persistence)?;
        if self.cas_initialized.get().is_none() {
            CasStore::open(self.runtime.cas_dir.clone())
                .map_err(|_| SessionImportError::Persistence)?;
            let _ = self.cas_initialized.set(());
        }
        let maintenance = fence
            .shared()
            .map_err(|_| SessionImportError::Persistence)?;
        let fork_prefix = if is_pi && header.has_parent_session && resumed_scan.is_none() {
            load_pi_fork_prefix_state(
                &self.writer,
                &report,
                &context,
                &root,
                &relative,
                &reader,
                identity,
                &header,
                &scan_key,
                offset,
                deadline,
                &self.pi_fork_cache,
            )
            .await
        } else {
            None
        };
        self.consume_body_turn(&context, import_range.kind, &pending_ranges)
            .await;
        let cached_scope = import_scope_for_range(
            &context,
            &EvidenceByteRange {
                start: import_range.start,
                end: import_range.end,
            },
        )?;
        let mut scanner = CheckpointScanner {
            range_reader: &reader,
            identity,
            current,
            import_range_end: import_range.end,
            allow_corrupt_record_gaps,
            oversized_record_cap: is_pi.then_some(MAX_OVERSIZED_PI_RECORD_BYTES),
            max_bytes: budget.max_bytes,
            deadline,
            cursor: offset,
            pending_start: offset,
            pending: Vec::new(),
            consumed: 0,
            batch: ImportRecordBuilder {
                runtime: &self.runtime,
                key: &key,
                context: &context,
                previous_revision: previous_revision.as_ref(),
                max_records: budget.max_records,
                records: Vec::with_capacity(budget.max_records.min(512)),
                cached_scope,
            },
            fork_prefix,
            skipped_span: None,
            noise_span: None,
            eof: false,
            pending_oversized: None,
            eof_oversized: None,
        };
        if let Some(saved) = resumed_scan
            && let Err(error) = scanner.resume_oversized(saved)
        {
            if !matches!(
                error,
                SessionImportError::Budget
                    | SessionImportError::Unavailable
                    | SessionImportError::Persistence
            ) {
                self.oversized.lock().await.remove(&scan_key);
            }
            return Err(error);
        }
        scanner.scan_loop()?;
        let scanned = scanner.finish()?;
        drop(reader);
        if scanned.records.is_empty() {
            drop(maintenance);
            return self
                .handle_empty_batch_outcome(
                    session_id,
                    current,
                    &root,
                    &relative,
                    identity,
                    import_range.end,
                    scan_key,
                    &lease,
                    scanned,
                )
                .await;
        }
        self.commit_ingested_batch(
            session_id,
            current,
            &root,
            &relative,
            identity,
            &import_range,
            scan_key,
            &lease,
            &mut ingestor,
            maintenance,
            scanned,
        )
        .await
    }

    async fn finish_empty_range_handoff(
        &self,
        context: &SessionImportContext,
        root: &ConfinedRoot,
        relative: &Path,
        identity: ConfinedFileIdentity,
        terminal: Option<(SessionBodyState, BodyStateReason)>,
    ) -> Result<CheckpointOutcome, SessionImportError> {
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
        let current = &context.current;
        let lease = self.claim_job_and_start(context).await?;
        self.finish_import_handoff(
            current,
            (relative, identity),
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
        root.revalidate_file(relative, identity)
            .map_err(map_source_read)?;
        Ok(CheckpointOutcome::Progress(SessionImportProgress {
            records: 0,
            bytes: 0,
            completed: true,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_empty_batch_outcome(
        &self,
        session_id: &str,
        current: &SessionImportCurrent,
        root: &ConfinedRoot,
        relative: &Path,
        identity: ConfinedFileIdentity,
        import_range_end: u64,
        scan_key: (String, ImportRangeKind),
        lease: &ClaimedImportLease,
        mut scanned: CheckpointScanOutput,
    ) -> Result<CheckpointOutcome, SessionImportError> {
        if let Some(scan_state) = scanned.pending_oversized {
            root.revalidate_file(relative, identity)
                .map_err(map_source_read)?;
            if !self
                .oversized
                .lock()
                .await
                .save_active(scan_key, scan_state)
            {
                return Err(SessionImportError::Budget);
            }
            if scanned.consumed > 0 {
                let confirmed = self.context(session_id).await?;
                self.advance_with_job(
                    &confirmed.current,
                    confirmed.job,
                    SessionBodyState::Partial,
                    BodyStateReason::BudgetExhausted,
                )
                .await?;
                return Ok(CheckpointOutcome::Progress(SessionImportProgress {
                    records: 0,
                    bytes: scanned.consumed,
                    completed: false,
                }));
            }
            return Err(SessionImportError::Budget);
        }
        if let Some(eof_state) = eof_tail_state(current, identity, import_range_end, &mut scanned) {
            root.revalidate_file(relative, identity)
                .map_err(map_source_read)?;
            let _ = self.oversized.lock().await.save_eof(scan_key, eof_state);
            let confirmed = self.context(session_id).await?;
            if confirmed.current.body_state == SessionBodyState::Importing {
                self.advance_with_job(
                    &confirmed.current,
                    confirmed.job,
                    SessionBodyState::Partial,
                    BodyStateReason::BudgetExhausted,
                )
                .await?;
            }
            return Ok(CheckpointOutcome::WaitingAtEof);
        }
        if scanned.eof && scanned.pending_empty {
            let confirmed = self.context(session_id).await?;
            let terminal = finished_import_state(&confirmed)?;
            if let Some((body_state, reason)) = terminal {
                self.finish_import_handoff(
                    current,
                    (relative, identity),
                    ImportHandoffTarget {
                        watermark: confirmed.watermark.clone(),
                        body_state,
                        reason,
                        synced_frontier: None,
                    },
                    self.writer.subscribe_background_frontier(),
                    lease,
                )
                .await?;
            } else {
                self.advance_with_job(
                    &confirmed.current,
                    confirmed.job,
                    SessionBodyState::Partial,
                    BodyStateReason::BudgetExhausted,
                )
                .await?;
            }
            return Ok(CheckpointOutcome::Progress(SessionImportProgress {
                records: 0,
                bytes: scanned.consumed,
                completed: terminal.is_some(),
            }));
        }
        Err(SessionImportError::Budget)
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_ingested_batch(
        &self,
        session_id: &str,
        current: &SessionImportCurrent,
        root: &ConfinedRoot,
        relative: &Path,
        identity: ConfinedFileIdentity,
        import_range: &ImportRange,
        scan_key: (String, ImportRangeKind),
        lease: &ClaimedImportLease,
        ingestor: &mut EvidenceIngestor,
        maintenance: evertrace_capture::MaintenanceGuard,
        mut scanned: CheckpointScanOutput,
    ) -> Result<CheckpointOutcome, SessionImportError> {
        let background = self.writer.subscribe_background_frontier();
        let progress = ingestor
            .ingest_direct_external_records(&scanned.records, &maintenance)
            .await
            .map_err(|_| SessionImportError::Persistence)?;
        drop(maintenance);
        let confirmed = self.context(session_id).await?;
        let (confirmed_end, confirmed_digest) = imported_range_progress(&confirmed, import_range)?;
        if confirmed_end != scanned.pending_start || confirmed_digest.is_none() {
            return Err(SessionImportError::Persistence);
        }
        if scanned.fork_verified_until.is_some() || scanned.fork_exited_at.is_some() {
            self.pi_fork_cache.lock().await.record_progress(
                &scan_key,
                confirmed_end,
                scanned.fork_verified_until,
                scanned.fork_exited_at,
            );
        }
        self.oversized.lock().await.remove(&scan_key);
        root.revalidate_file(relative, identity)
            .map_err(map_source_read)?;
        #[cfg(test)]
        if scanned.eof
            && scanned.pending_empty
            && finished_import_state(&confirmed)?.is_some()
            && let Some(pause) = self.terminal_handoff_pause.as_ref()
        {
            pause.notify_one();
            std::future::pending::<()>().await;
        }
        let terminal = if scanned.eof && scanned.pending_empty {
            finished_import_state(&confirmed)?
        } else {
            None
        };
        if let Some((body_state, reason)) = terminal {
            self.finish_import_handoff(
                current,
                (relative, identity),
                ImportHandoffTarget {
                    watermark: confirmed.watermark.clone(),
                    body_state,
                    reason,
                    synced_frontier: progress.synced_frontier,
                },
                background,
                lease,
            )
            .await?;
        } else {
            self.advance_with_job(
                &confirmed.current,
                confirmed.job,
                SessionBodyState::Partial,
                BodyStateReason::BudgetExhausted,
            )
            .await?;
            root.revalidate_file(relative, identity)
                .map_err(map_source_read)?;
            if let Some(scan_state) = scanned.pending_oversized.take() {
                let _ = self
                    .oversized
                    .lock()
                    .await
                    .save_active(scan_key, scan_state);
            } else if let Some(eof_state) =
                eof_tail_state(current, identity, import_range.end, &mut scanned)
            {
                let _ = self.oversized.lock().await.save_eof(scan_key, eof_state);
            }
        }
        Ok(CheckpointOutcome::Progress(SessionImportProgress {
            records: scanned.records.len(),
            bytes: scanned.consumed,
            completed: terminal.is_some(),
        }))
    }

    pub(crate) async fn has_runnable_import_job(
        &self,
        view: &evertrace_store::RuntimeSchedulerView,
    ) -> bool {
        let waiting = self.oversized.lock().await;
        view.jobs.iter().any(|job| {
            job.kind == "session_import_v1"
                && matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                && !waiting.is_session_waiting_at_eof(
                    job.idempotency_key
                        .strip_prefix("session_import:")
                        .unwrap_or(&job.idempotency_key),
                )
        })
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
        let active_scan_ids = self.oversized.lock().await.active_session_ids(scan_limit);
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
                    self.oversized.lock().await.clear_session(&sid);
                    self.clear_closed_fence_scan(&sid).await;
                    self.pi_fork_cache.lock().await.clear_session(&sid);
                }
                Err(_) => return Err(SessionImportError::Persistence),
            }
        }
        if contexts.len() < scan_limit {
            let eof_candidates = self.oversized.lock().await.eof_candidates();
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
                                        false,
                                        Instant::now() + SESSION_ROOT_PROBE_BUDGET,
                                    )
                                    .is_ok_and(|(_, _, current_id, _)| current_id != state.identity)
                                });
                            if changed && seen_sessions.insert(sid) {
                                contexts.push((ctx, false));
                            }
                        }
                        Ok(_) => {
                            self.oversized.lock().await.clear_session(&sid);
                            self.clear_closed_fence_scan(&sid).await;
                            self.pi_fork_cache.lock().await.clear_session(&sid);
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
                    self.oversized.lock().await.clear_session(&session_id);
                    let ctx = self.context(&session_id).await?;
                    self.advance_with_job(
                        &ctx.current,
                        ctx.job,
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
        if self.oversized.lock().await.has_active() {
            retryable = true;
        }
        Ok((processed, retryable))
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
            || current.access_decision == Some(SessionAccessDecision::Revoked)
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
        source: (&Path, ConfinedFileIdentity),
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
        let allow_closed_handoff = target.body_state == SessionBodyState::Partial
            && target.reason == BodyStateReason::ApprovalUnavailable;
        let (root, fresh_relative, fresh_identity, _) = self.authorized_source(
            &report,
            &checked,
            allow_closed_handoff,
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
        self.oversized
            .lock()
            .await
            .clear_session(&expected.source_key());
        self.clear_closed_fence_scan(&expected.source_key()).await;
        self.pi_fork_cache
            .lock()
            .await
            .clear_session(&expected.source_key());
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

    fn import_command(
        &self,
        session_id: &str,
        occurred_at_us: i64,
        payloads: Vec<JournalPayload>,
    ) -> Result<JournalCommand, SessionImportError> {
        let events = payloads
            .into_iter()
            .map(|payload| JournalEventDraft {
                occurred_at_us,
                source_kind: SourceKind::System,
                scope: EventScope {
                    session_id: Some(session_id.to_owned()),
                    ..EventScope::default()
                },
                causation_id: None,
                correlation_id: None,
                effective_config_hash: self.runtime.effective_config_hash,
                algorithm_revision: "session_import_v1".into(),
                payload,
            })
            .collect();
        JournalCommand::new(CommandId::new_v7(), events)
            .map_err(|_| SessionImportError::Persistence)
    }

    async fn claim_job_and_start(
        &self,
        context: &SessionImportContext,
    ) -> Result<ClaimedImportLease, SessionImportError> {
        let current = &context.current;
        if let Some(config) = &self.config {
            let admitted = config
                .admit()
                .await
                .map_err(|_| SessionImportError::Unavailable)?;
            if admitted.hash() != self.runtime.effective_config_hash {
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
        let mut payloads = vec![JournalPayload::JobLease(lease.clone())];
        if matches!(
            current.body_state,
            SessionBodyState::Queued | SessionBodyState::Partial
        ) {
            payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
                SessionImportEvent {
                    source_instance_id: current.source_instance_id.clone(),
                    session_id: current.session_id.clone(),
                    revision: current.revision + 1,
                    predecessor_revision: Some(current.revision),
                    occurred_at_us: now,
                    event: SessionImportEventKind::BodyStateAdvanced {
                        body_state: SessionBodyState::Importing,
                        reason: BodyStateReason::Started,
                    },
                },
            )));
        }
        let command = self.import_command(&current.session_id, now, payloads)?;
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
        metadata.file_mtime_us =
            identity_mtime_us(identity).map_err(|_| SessionImportError::Persistence)?;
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
        let command = self.import_command(&current.session_id, occurred_at_us, payloads)?;
        self.writer
            .commit(command, occurred_at_us)
            .await
            .map_err(|_| SessionImportError::Persistence)?;
        self.next_body.lock().await.remove(&current.source_key());
        self.oversized
            .lock()
            .await
            .clear_session(&current.source_key());
        self.clear_closed_fence_scan(&current.source_key()).await;
        self.pi_fork_cache
            .lock()
            .await
            .clear_session(&current.source_key());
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
        reader: &ConfinedRangeReader<'_>,
        identity: ConfinedFileIdentity,
        offset: u64,
        range_end: u64,
        deadline: Instant,
    ) -> Result<ResumedOversizedScan, SessionImportError> {
        let Some((mut state, from_eof)) = self
            .oversized
            .lock()
            .await
            .lookup_matching_candidate(scan_key, current, offset, range_end)
        else {
            return Ok(ResumedOversizedScan::None);
        };
        if state.identity != identity {
            if state.identity.device != identity.device
                || state.identity.inode != identity.inode
                || identity.size < state.next_cursor
            {
                self.oversized.lock().await.remove_from(scan_key, from_eof);
                return Ok(ResumedOversizedScan::None);
            }
            root.revalidate_file(relative, identity)
                .map_err(map_source_read)?;
            if !state.tail_anchor.is_empty() {
                let anchor_start = state
                    .next_cursor
                    .checked_sub(state.tail_anchor.len() as u64)
                    .ok_or(SessionImportError::Changed)?;
                let anchor = reader
                    .read_range(anchor_start, state.tail_anchor.len(), deadline)
                    .map_err(map_source_read)?;
                reader.revalidate(deadline).map_err(map_source_read)?;
                if anchor.bytes != state.tail_anchor {
                    self.mark_source_replaced(current, identity).await?;
                    return Err(SessionImportError::Changed);
                }
            }
            state.identity = identity;
            if from_eof && state.next_cursor == range_end {
                let _ = self
                    .oversized
                    .lock()
                    .await
                    .save_eof(scan_key.clone(), state);
                return Ok(ResumedOversizedScan::WaitingAtEof);
            }
        }
        if state.next_cursor == range_end {
            let _ = self
                .oversized
                .lock()
                .await
                .save_eof(scan_key.clone(), state);
            return Ok(ResumedOversizedScan::WaitingAtEof);
        }
        Ok(ResumedOversizedScan::Resume(state))
    }

    async fn advance(
        &self,
        current: &SessionImportCurrent,
        body_state: SessionBodyState,
        reason: BodyStateReason,
    ) -> Result<(), SessionImportError> {
        let job = if matches!(
            body_state,
            SessionBodyState::Partial
                | SessionBodyState::Imported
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
        self.advance_with_job(current, job, body_state, reason)
            .await
    }

    async fn advance_with_job(
        &self,
        current: &SessionImportCurrent,
        job: Option<DurableJob>,
        body_state: SessionBodyState,
        reason: BodyStateReason,
    ) -> Result<(), SessionImportError> {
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
            self.oversized
                .lock()
                .await
                .clear_session(&current.source_key());
            self.clear_closed_fence_scan(&current.source_key()).await;
            self.pi_fork_cache
                .lock()
                .await
                .clear_session(&current.source_key());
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
        self.import_command(&current.session_id, occurred_at_us, payloads)
    }

    fn authorized_source(
        &self,
        report: &CodexCapabilities,
        context: &SessionImportContext,
        allow_closed_handoff: bool,
        deadline: Instant,
    ) -> Result<
        (
            ConfinedRoot,
            PathBuf,
            ConfinedFileIdentity,
            NormalizedSessionHeader,
        ),
        SessionImportError,
    > {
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
            let identity = match root.probe_regular_file(&relative, deadline) {
                Ok(None) => continue,
                Ok(Some(identity)) => identity,
                Err(error) => {
                    saw_other_error.get_or_insert_with(|| map_source_read(error));
                    continue;
                }
            };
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
        let header = source_header_current_in_root(root_kind, &root, current, identity, deadline)
            .ok_or(SessionImportError::Unavailable)?;
        let policy = self
            .operation_config
            .as_deref()
            .map(|cfg| &cfg.config().session_import);
        let allowed = if allow_closed_handoff {
            source_closed_handoff_allowed_with_header(
                report,
                context,
                Some(&header),
                policy,
                deadline,
            )
        } else {
            source_ingest_read_allowed_with_header(report, context, Some(&header), policy, deadline)
        };
        if !allowed {
            return Err(SessionImportError::Unavailable);
        }
        Ok((root, relative, identity, header))
    }
}

fn import_ranges(context: &SessionImportContext) -> Result<Vec<ImportRange>, SessionImportError> {
    let current = &context.current;
    let watermark = context.watermark.as_ref();
    if let Some(origin) = current.metadata.prospective_origin.as_ref() {
        let Some(fence) = origin.record_start else {
            return Ok(Vec::new());
        };
        if fence > current.metadata.file_size || origin.observed_end > fence {
            return Err(SessionImportError::Changed);
        }
        let wm_state = ProspectiveWatermarkState::from_watermark(watermark, fence, true)
            .map_err(|()| SessionImportError::Changed)?;
        if wm_state.suffix_end > current.metadata.file_size || wm_state.prefix_end > fence {
            return Err(SessionImportError::Changed);
        }
        let mut ranges = Vec::new();
        let suffix_allowed = !origin.closed || closed_origin_manual_import_allowed(current);
        if wm_state.suffix_end < current.metadata.file_size && suffix_allowed {
            ranges.push(ImportRange {
                kind: ImportRangeKind::ProspectiveSuffix,
                start: wm_state.suffix_end,
                end: current.metadata.file_size,
                chain_start: fence,
            });
        }
        if wm_state.prefix_end < fence && prefix_accessible(current, fence) {
            ranges.push(ImportRange {
                kind: ImportRangeKind::HistoricalPrefix,
                start: wm_state.prefix_end,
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
    let snapshot = origin
        .and_then(|origin| origin.snapshot_ref)
        .and_then(|snapshot_ref| {
            context
                .read_snapshots
                .iter()
                .find(|snapshot| snapshot.worktree_snapshot_id == snapshot_ref)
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
            let _prefix = watermark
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
    let wm_state = ProspectiveWatermarkState::from_watermark(watermark, fence, false)
        .map_err(|()| SessionImportError::Changed)?;
    let suffix_allowed = !origin.closed || closed_origin_manual_import_allowed(current);
    let suffix_complete = !suffix_allowed || wm_state.suffix_end == current.metadata.file_size;
    let prefix_complete = wm_state.prefix_end == fence;
    if suffix_complete && (prefix_complete || !prefix_accessible(current, fence)) {
        let imported =
            prefix_complete && suffix_allowed && wm_state.suffix_end == current.metadata.file_size;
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

fn map_source_read(error: ConfinedReadError) -> SessionImportError {
    match error {
        ConfinedReadError::Changed => SessionImportError::Changed,
        ConfinedReadError::Deadline | ConfinedReadError::LimitExceeded { .. } => {
            SessionImportError::Budget
        }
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

struct ImportRecordBuilder<'a> {
    runtime: &'a RuntimeSnapshot,
    key: &'a DeviceKey,
    context: &'a SessionImportContext,
    previous_revision: Option<&'a SourceRevision>,
    max_records: usize,
    records: Vec<(SpoolRecord, Vec<u8>)>,
    cached_scope: (Option<String>, Option<String>),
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
        let (repository_instance_id, worktree_instance_id) = self.cached_scope.clone();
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
            RecordVisibility::unsupported(classification),
        )
    }

    fn flush_skipped_span(
        &mut self,
        span: &mut Option<(u64, u64, usize)>,
        span_type: &str,
    ) -> Result<bool, SessionImportError> {
        if let Some((start, end, skipped_entries)) = span.take() {
            let payload = format!(
                concat!(
                    "{{\"type\":\"{span_type}\",\"skipped_entries\":{skipped_entries},",
                    "\"start_byte\":{start},\"end_byte\":{end}}}"
                ),
                span_type = span_type,
                skipped_entries = skipped_entries,
                start = start,
                end = end,
            );
            self.push_record(
                payload.as_bytes(),
                start,
                end,
                RecordVisibility::state_probe(),
            )?;
        }
        Ok(self.is_full())
    }
}

fn now_us() -> Result<i64, SessionImportError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_micros()).ok())
        .ok_or(SessionImportError::Persistence)
}
