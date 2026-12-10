use std::{borrow::Borrow, collections::BTreeMap, path::Path, time::Instant};

use evertrace_capture::{ConfinedFileIdentity, ConfinedReadError, ConfinedRoot};
use evertrace_codex::SessionCatalogRootKind;
use evertrace_domain::evidence::SourceRevision;
use evertrace_store::{
    JobStatus, SessionAccessDecision, SessionBodyState, SessionImportContext, SessionImportCurrent,
    SessionMetadata, SourceIngestWatermark, WorkspaceResolutionKind,
};

#[cfg(test)]
use super::MAX_RECORD_BYTES;
use super::{
    AGY_SOURCE_FORMAT, SessionImportServiceError, durable_suffix_end,
    format::session_root_kind_for_format,
};

pub(super) const MAX_LIVE_TAIL_PROBES: usize = 64;
pub(super) const MAX_CLOSED_FENCE_SCANS: usize = 64;
pub(super) const TAIL_SCAN_CHUNK_BYTES: usize = 64 * 1024;
const MAX_NON_AGY_TAIL_SCAN_BYTES: usize = 16 * 1024 * 1024 + 1;

pub(crate) fn is_active_prospective_session(
    current: &SessionImportCurrent,
    ready_root_kinds: &[SessionCatalogRootKind],
) -> bool {
    !current.metadata.source_missing
        && session_root_kind_for_format(&current.metadata.source_format)
            .is_some_and(|kind| ready_root_kinds.contains(&kind))
        && current.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Unavailable
        && current.access_decision != Some(SessionAccessDecision::Revoked)
        && current
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| {
                !origin.closed
                    && matches!(
                        current.body_state,
                        SessionBodyState::Queued
                            | SessionBodyState::Importing
                            | SessionBodyState::NotImported
                            | SessionBodyState::Imported
                            | SessionBodyState::Partial
                            | SessionBodyState::Failed
                            | SessionBodyState::SourceReplaced
                    )
            })
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum TailProbeKind {
    ProspectiveStart,
    LiveAppend,
}

#[derive(Clone, Debug)]
pub(super) struct NewlineProbeEntry {
    source_instance_id: Option<String>,
    source_revision: SourceRevision,
    file_identity: (u64, u64),
    start: u64,
    pub(super) scanned_to: u64,
    touched_at: Instant,
}

#[derive(Clone)]
pub(super) struct NewlineProbeCache<K> {
    max_entries: usize,
    pub(super) entries: BTreeMap<K, NewlineProbeEntry>,
}

impl<K: Ord + Clone> NewlineProbeCache<K> {
    pub(super) fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: BTreeMap::new(),
        }
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
    }

    pub(super) fn remove<Q>(&mut self, key: &Q)
    where
        K: Borrow<Q>,
        Q: Ord + ?Sized,
    {
        self.entries.remove(key);
    }

    pub(super) fn valid_scanned_to(
        &mut self,
        key: &K,
        source_instance_id: Option<&str>,
        source_revision: &SourceRevision,
        identity: ConfinedFileIdentity,
        start: u64,
    ) -> Option<u64> {
        let file_identity = (identity.device, identity.inode);
        let valid = self.entries.get(key).and_then(|entry| {
            (entry.source_instance_id.as_deref() == source_instance_id
                && entry.source_revision == *source_revision
                && entry.file_identity == file_identity
                && entry.start == start
                && identity.size >= entry.scanned_to
                && entry.scanned_to >= start)
                .then_some(entry.scanned_to)
        });
        if valid.is_none() {
            self.entries.remove(key);
        }
        valid
    }

    pub(super) fn save(
        &mut self,
        key: K,
        source_instance_id: Option<&str>,
        source_revision: &SourceRevision,
        identity: ConfinedFileIdentity,
        start: u64,
        scanned_to: u64,
    ) {
        if !self.entries.contains_key(&key)
            && self.entries.len() >= self.max_entries
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.touched_at)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            key,
            NewlineProbeEntry {
                source_instance_id: source_instance_id.map(ToOwned::to_owned),
                source_revision: source_revision.clone(),
                file_identity: (identity.device, identity.inode),
                start,
                scanned_to,
                touched_at: Instant::now(),
            },
        );
    }
}

pub(crate) struct ClosedFenceScanCache {
    pub(super) inner: NewlineProbeCache<String>,
}

impl Default for ClosedFenceScanCache {
    fn default() -> Self {
        Self {
            inner: NewlineProbeCache::new(MAX_CLOSED_FENCE_SCANS),
        }
    }
}

impl ClosedFenceScanCache {
    pub(crate) fn remove(&mut self, source_key: &str) {
        self.inner.remove(source_key);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NewlineScan {
    Found { newline_end: u64 },
    Pending { scanned_to: u64 },
}

pub(super) struct NewlineProbeTarget<'a> {
    pub(super) root: &'a ConfinedRoot,
    pub(super) relative: &'a str,
    pub(super) source_format: &'a str,
    pub(super) source_instance_id: Option<&'a str>,
    pub(super) source_revision: &'a SourceRevision,
    pub(super) identity: ConfinedFileIdentity,
    pub(super) start: u64,
    pub(super) deadline: Instant,
}

pub(super) fn advance_newline_probe<K: Ord + Clone>(
    mut cache: Option<&mut NewlineProbeCache<K>>,
    key: K,
    check_boundary: bool,
    target: &NewlineProbeTarget<'_>,
) -> Result<NewlineScan, SessionImportServiceError> {
    let cached = cache.as_deref_mut().and_then(|probes| {
        probes.valid_scanned_to(
            &key,
            target.source_instance_id,
            target.source_revision,
            target.identity,
            target.start,
        )
    });
    if check_boundary
        && cached.is_none()
        && let Some(boundary) = check_observed_boundary(
            target.root,
            target.relative,
            target.identity,
            target.start,
            target.deadline,
        )?
    {
        if let Some(probes) = cache {
            probes.remove(&key);
        }
        return Ok(NewlineScan::Found {
            newline_end: boundary,
        });
    }
    let scan_from = cached.unwrap_or(target.start);
    let scan = scan_newline_with_cap(
        target.root,
        target.relative,
        target.source_format,
        target.identity,
        target.start,
        scan_from,
        target.deadline,
    )?;
    match scan {
        NewlineScan::Found { newline_end } => {
            if let Some(probes) = cache {
                probes.remove(&key);
            }
            Ok(NewlineScan::Found { newline_end })
        }
        NewlineScan::Pending { scanned_to } => {
            if let Some(probes) = cache {
                probes.save(
                    key,
                    target.source_instance_id,
                    target.source_revision,
                    target.identity,
                    target.start,
                    scanned_to,
                );
            }
            Ok(NewlineScan::Pending { scanned_to })
        }
    }
}

fn tail_scan_cap(source_format: &str, start: u64, scan_from: u64) -> Option<usize> {
    if source_format == AGY_SOURCE_FORMAT {
        None
    } else {
        let already = usize::try_from(scan_from.saturating_sub(start)).unwrap_or(usize::MAX);
        Some(MAX_NON_AGY_TAIL_SCAN_BYTES.saturating_sub(already))
    }
}

pub(super) fn check_observed_boundary(
    root: &ConfinedRoot,
    relative: &str,
    identity: ConfinedFileIdentity,
    observed_end: u64,
    deadline: Instant,
) -> Result<Option<u64>, SessionImportServiceError> {
    if observed_end > identity.size {
        return Err(SessionImportServiceError::Unavailable);
    }
    if observed_end == 0 {
        return Ok(Some(0));
    }
    let previous = root
        .read_range(Path::new(relative), identity, observed_end - 1, 1, deadline)
        .map_err(|_| SessionImportServiceError::Unavailable)?;
    Ok((previous.bytes.as_slice() == b"\n").then_some(observed_end))
}

pub(super) fn scan_for_newline(
    root: &ConfinedRoot,
    relative: &str,
    identity: ConfinedFileIdentity,
    scan_from: u64,
    max_scan_bytes: Option<usize>,
    deadline: Instant,
) -> Result<NewlineScan, SessionImportServiceError> {
    let mut offset = scan_from.min(identity.size);
    let mut remaining = usize::try_from(identity.size.saturating_sub(offset)).unwrap_or(usize::MAX);
    if let Some(cap) = max_scan_bytes {
        remaining = remaining.min(cap);
    }
    if remaining == 0 || Instant::now() >= deadline {
        return Ok(NewlineScan::Pending { scanned_to: offset });
    }
    let reader = match root.open_range_reader(Path::new(relative), identity, deadline) {
        Ok(reader) => reader,
        Err(ConfinedReadError::Deadline) => {
            return Ok(NewlineScan::Pending { scanned_to: offset });
        }
        Err(_) => return Err(SessionImportServiceError::Unavailable),
    };
    while remaining > 0 && Instant::now() < deadline {
        let count = remaining.min(TAIL_SCAN_CHUNK_BYTES);
        let chunk = match reader.read_range(offset, count, deadline) {
            Ok(chunk) => chunk,
            Err(ConfinedReadError::Deadline) => {
                return Ok(NewlineScan::Pending { scanned_to: offset });
            }
            Err(_) => return Err(SessionImportServiceError::Unavailable),
        };
        if let Some(index) = chunk.bytes.iter().position(|byte| *byte == b'\n') {
            let newline_end = offset
                .checked_add(
                    u64::try_from(index + 1).map_err(|_| SessionImportServiceError::Corrupt)?,
                )
                .ok_or(SessionImportServiceError::Corrupt)?;
            reader
                .revalidate(deadline)
                .map_err(|_| SessionImportServiceError::Unavailable)?;
            return Ok(NewlineScan::Found { newline_end });
        }
        if chunk.bytes.is_empty() {
            break;
        }
        let consumed = chunk.bytes.len();
        offset = chunk.next_offset;
        remaining = remaining.saturating_sub(consumed);
    }
    Ok(NewlineScan::Pending { scanned_to: offset })
}

fn scan_newline_with_cap(
    root: &ConfinedRoot,
    relative: &str,
    source_format: &str,
    identity: ConfinedFileIdentity,
    start: u64,
    scan_from: u64,
    deadline: Instant,
) -> Result<NewlineScan, SessionImportServiceError> {
    let cap = tail_scan_cap(source_format, start, scan_from);
    scan_for_newline(root, relative, identity, scan_from, cap, deadline)
}

#[cfg(test)]
pub(super) fn prospective_record_start(
    root: &ConfinedRoot,
    relative: &str,
    source_format: &str,
    identity: ConfinedFileIdentity,
    observed_end: u64,
    deadline: Instant,
) -> Result<Option<u64>, SessionImportServiceError> {
    if let Some(boundary) =
        check_observed_boundary(root, relative, identity, observed_end, deadline)?
    {
        return Ok(Some(boundary));
    }
    match scan_newline_with_cap(
        root,
        relative,
        source_format,
        identity,
        observed_end,
        observed_end,
        deadline,
    )? {
        NewlineScan::Found { newline_end } => Ok(Some(newline_end)),
        NewlineScan::Pending { .. } => Ok(None),
    }
}

pub(super) fn has_complete_record_after(
    root: &ConfinedRoot,
    source_key: &str,
    metadata: &SessionMetadata,
    identity: ConfinedFileIdentity,
    start: u64,
    probes: &mut NewlineProbeCache<(String, TailProbeKind)>,
    deadline: Instant,
) -> bool {
    let target = NewlineProbeTarget {
        root,
        relative: &metadata.source_path,
        source_format: &metadata.source_format,
        source_instance_id: None,
        source_revision: &metadata.source_revision,
        identity,
        start,
        deadline,
    };
    matches!(
        advance_newline_probe(
            Some(probes),
            (source_key.to_owned(), TailProbeKind::LiveAppend),
            false,
            &target,
        ),
        Ok(NewlineScan::Found { .. })
    )
}

#[cfg(test)]
pub(super) fn fill_prospective_record_start(
    root: &ConfinedRoot,
    source_key: &str,
    metadata: &mut SessionMetadata,
    probes: &mut NewlineProbeCache<(String, TailProbeKind)>,
    deadline: Instant,
) -> Result<(), ()> {
    fill_prospective_record_start_with_identity(root, source_key, metadata, None, probes, deadline)
}

pub(super) fn fill_prospective_record_start_with_identity(
    root: &ConfinedRoot,
    source_key: &str,
    metadata: &mut SessionMetadata,
    probed_identity: Option<ConfinedFileIdentity>,
    probes: &mut NewlineProbeCache<(String, TailProbeKind)>,
    deadline: Instant,
) -> Result<(), ()> {
    let Some(origin) = metadata.prospective_origin.as_mut() else {
        return Ok(());
    };
    if origin.closed || origin.record_start.is_some() {
        return Ok(());
    }
    let identity = match probed_identity {
        Some(identity) => identity,
        None => root
            .probe_regular_file(Path::new(&metadata.source_path), deadline)
            .ok()
            .flatten()
            .ok_or(())?,
    };
    let target = NewlineProbeTarget {
        root,
        relative: &metadata.source_path,
        source_format: &metadata.source_format,
        source_instance_id: None,
        source_revision: &metadata.source_revision,
        identity,
        start: origin.observed_end,
        deadline,
    };
    if let NewlineScan::Found { newline_end } = advance_newline_probe(
        Some(probes),
        (source_key.to_owned(), TailProbeKind::ProspectiveStart),
        true,
        &target,
    )
    .map_err(|_| ())?
    {
        origin.record_start = Some(newline_end);
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn should_queue_live_append(
    root: &ConfinedRoot,
    old: &SessionImportCurrent,
    metadata: &SessionMetadata,
    existing_context: Option<&SessionImportContext>,
    probes: &mut NewlineProbeCache<(String, TailProbeKind)>,
    deadline: Instant,
) -> bool {
    should_queue_live_append_with_identity(
        root,
        old,
        metadata,
        None,
        existing_context,
        probes,
        deadline,
    )
}

pub(super) fn should_queue_live_append_with_identity(
    root: &ConfinedRoot,
    old: &SessionImportCurrent,
    metadata: &SessionMetadata,
    probed_identity: Option<ConfinedFileIdentity>,
    existing_context: Option<&SessionImportContext>,
    probes: &mut NewlineProbeCache<(String, TailProbeKind)>,
    deadline: Instant,
) -> bool {
    let has_active_job = existing_context
        .and_then(|ctx| ctx.job.as_ref())
        .is_some_and(|job| matches!(job.state, JobStatus::Queued | JobStatus::Leased));
    if has_active_job {
        return false;
    }
    let watermark = existing_context.and_then(|ctx| ctx.watermark.as_ref());
    let initial_ready = watermark.is_none() && is_initial_prospective_ready(old, metadata);
    has_complete_live_append(
        root,
        old,
        metadata,
        probed_identity,
        watermark,
        initial_ready,
        probes,
        deadline,
    )
}

#[allow(clippy::too_many_arguments)]
fn has_complete_live_append(
    root: &ConfinedRoot,
    old: &SessionImportCurrent,
    metadata: &SessionMetadata,
    probed_identity: Option<ConfinedFileIdentity>,
    watermark: Option<&SourceIngestWatermark>,
    initial_ready: bool,
    probes: &mut NewlineProbeCache<(String, TailProbeKind)>,
    deadline: Instant,
) -> bool {
    let source_key = old.source_key();
    let clear_source = |probes: &mut NewlineProbeCache<(String, TailProbeKind)>| {
        probes.remove(&(source_key.clone(), TailProbeKind::ProspectiveStart));
        probes.remove(&(source_key.clone(), TailProbeKind::LiveAppend));
    };
    let Some(origin) = old.metadata.prospective_origin.as_ref() else {
        clear_source(probes);
        return false;
    };
    if origin.closed || metadata.source_revision != old.metadata.source_revision {
        clear_source(probes);
        return false;
    }
    let Some(start) = metadata
        .prospective_origin
        .as_ref()
        .and_then(|origin| origin.record_start)
    else {
        return false;
    };
    let durable_end = durable_suffix_end(watermark, &metadata.source_revision, start);
    let track_durable = matches!(
        old.body_state,
        SessionBodyState::NotImported
            | SessionBodyState::Imported
            | SessionBodyState::Partial
            | SessionBodyState::BlockedUntrusted
    );
    let prefix_end = watermark
        .filter(|value| value.source_revision == metadata.source_revision)
        .and_then(|value| value.earlier_prefix.as_ref())
        .filter(|prefix| prefix.fence_byte == start)
        .map_or(0, |prefix| prefix.through_byte);
    let needs_prefix_backfill = start > 0
        && track_durable
        && prefix_end < start
        && old
            .import_scope(
                &evertrace_domain::evidence::EvidenceByteRange { start: 0, end: 1 },
                None,
                None,
            )
            .is_ok();
    let (min_size, after) = if initial_ready {
        (0, 0)
    } else if track_durable {
        (durable_end, durable_end)
    } else {
        (old.metadata.file_size, start.max(old.metadata.file_size))
    };
    if !needs_prefix_backfill && metadata.file_size <= min_size {
        return false;
    }
    let identity = match probed_identity {
        Some(identity) => identity,
        None => {
            let Ok(Some(identity)) =
                root.probe_regular_file(Path::new(&metadata.source_path), deadline)
            else {
                return false;
            };
            identity
        }
    };
    if metadata.file_size != identity.size {
        return false;
    }
    needs_prefix_backfill
        || has_complete_record_after(
            root,
            &source_key,
            metadata,
            identity,
            after,
            probes,
            deadline,
        )
}

fn is_initial_prospective_ready(old: &SessionImportCurrent, metadata: &SessionMetadata) -> bool {
    old.body_state == SessionBodyState::NotImported
        && old.metadata.source_revision == metadata.source_revision
        && old
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| {
                !origin.closed && origin.observed_end == 0 && origin.record_start == Some(0)
            })
        && metadata.file_size > 0
}

#[cfg(test)]
pub(super) fn is_single_step_zero_agy_transcript(
    root: &ConfinedRoot,
    relative: &str,
    identity: ConfinedFileIdentity,
    deadline: Instant,
) -> bool {
    if identity.size == 0 || identity.size > MAX_RECORD_BYTES as u64 + 1 {
        return false;
    }
    let Ok(len) = usize::try_from(identity.size) else {
        return false;
    };
    let Ok(chunk) = root.read_range(Path::new(relative), identity, 0, len, deadline) else {
        return false;
    };
    if chunk.bytes.len() != len {
        return false;
    }
    let trimmed = chunk.bytes.strip_suffix(b"\n").unwrap_or(&chunk.bytes);
    if trimmed.is_empty() || trimmed.contains(&b'\n') {
        return false;
    }
    #[derive(serde::Deserialize)]
    struct StepZeroCheck {
        step_index: Option<u64>,
    }
    serde_json::from_slice::<StepZeroCheck>(trimmed)
        .ok()
        .is_some_and(|record| record.step_index == Some(0))
}
