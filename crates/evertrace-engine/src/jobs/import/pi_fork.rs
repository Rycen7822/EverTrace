use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use evertrace_capture::{ConfinedFileIdentity, ConfinedRoot, confined_read::ConfinedRangeReader};
use evertrace_codex::CodexCapabilities;
use evertrace_domain::evidence::SourceRevision;
use evertrace_store::{
    MetadataState, SessionAccessDecision, SessionBodyState, SessionImportContext,
    WorkspaceResolutionKind,
};
use tokio::sync::Mutex;

use crate::{
    WriterHandle,
    session_import::{
        MAX_RECORD_BYTES, NormalizedSessionHeader, PI_SOURCE_FORMAT, ProspectiveWatermarkState,
        session_source_fingerprint, source_read_allowed,
    },
};

use super::{CHUNK_BYTES, ImportRangeKind};

const MAX_FORK_PARENT_SCAN_BYTES: usize = 8 * 1024 * 1024;
const MAX_FORK_PARENT_ENTRY_IDS: usize = 16_384;
const MAX_PI_FORK_CACHE_ENTRIES: usize = 128;

pub(super) struct PiForkPrefixState {
    pub(super) parent_ids: Arc<HashSet<String>>,
    pub(super) in_prefix: bool,
    pub(super) verified_until: u64,
    pub(super) exited_at: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PiForkWatermarkKey {
    source_revision: SourceRevision,
    source_sequence: u64,
    earlier_prefix: Option<(u64, u64)>,
}

#[derive(Clone)]
struct PiForkCacheEntry {
    child_source_instance_id: Option<String>,
    child_source_revision: SourceRevision,
    child_device: u64,
    child_inode: u64,
    child_cwd: Option<String>,
    parent_session: String,
    parent_key: String,
    parent_rel: PathBuf,
    parent_identity: ConfinedFileIdentity,
    parent_watermark: PiForkWatermarkKey,
    parent_ids: Option<Arc<HashSet<String>>>,
    verified_prefix_end: u64,
    prefix_ended_at: Option<u64>,
    touched_at: Instant,
}

#[derive(Default)]
pub(super) struct PiForkPrefixCache {
    entries: BTreeMap<(String, ImportRangeKind), PiForkCacheEntry>,
    #[cfg(test)]
    pub(super) parent_scan_count: usize,
    #[cfg(test)]
    pub(super) child_prefix_scan_count: usize,
}

impl PiForkPrefixCache {
    #[cfg(test)]
    pub(super) fn snapshot_counts(&self) -> (usize, usize) {
        (self.parent_scan_count, self.child_prefix_scan_count)
    }

    #[cfg(test)]
    pub(super) fn cached_prefix_bounds(&self, session_key: &str) -> Option<(u64, Option<u64>)> {
        self.entries
            .iter()
            .find(|((key, _), _)| key == session_key)
            .map(|(_, entry)| (entry.verified_prefix_end, entry.prefix_ended_at))
    }

    pub(super) fn clear_session(&mut self, session_key: &str) {
        self.entries.retain(|(key, _), _| key != session_key);
    }

    pub(super) fn record_progress(
        &mut self,
        key: &(String, ImportRangeKind),
        confirmed_end: u64,
        verified_until: Option<u64>,
        exited_at: Option<u64>,
    ) {
        let Some(entry) = self.entries.get_mut(key) else {
            return;
        };
        entry.touched_at = Instant::now();
        if let Some(exit_offset) = exited_at
            && confirmed_end >= exit_offset
        {
            entry.prefix_ended_at = Some(exit_offset);
            entry.verified_prefix_end = entry.verified_prefix_end.max(exit_offset);
            entry.parent_ids = None;
            return;
        }
        if let Some(verified) = verified_until {
            let committed_verified = verified.min(confirmed_end);
            entry.verified_prefix_end = entry.verified_prefix_end.max(committed_verified);
        }
    }

    fn get_cloned(&mut self, key: &(String, ImportRangeKind)) -> Option<PiForkCacheEntry> {
        let entry = self.entries.get_mut(key)?;
        entry.touched_at = Instant::now();
        Some(entry.clone())
    }

    fn insert(&mut self, key: (String, ImportRangeKind), mut entry: PiForkCacheEntry) {
        entry.touched_at = Instant::now();
        if !self.entries.contains_key(&key)
            && self.entries.len() >= MAX_PI_FORK_CACHE_ENTRIES
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, value)| value.touched_at)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(key, entry);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn load_pi_fork_prefix_state(
    writer: &WriterHandle,
    report: &CodexCapabilities,
    context: &SessionImportContext,
    root: &ConfinedRoot,
    relative: &Path,
    reader: &ConfinedRangeReader<'_>,
    identity: ConfinedFileIdentity,
    header: &NormalizedSessionHeader,
    scan_key: &(String, ImportRangeKind),
    offset: u64,
    deadline: Instant,
    cache: &Mutex<PiForkPrefixCache>,
) -> Option<PiForkPrefixState> {
    if !header.has_parent_session {
        return None;
    }
    let parent_session = header.parent_session.as_deref()?;
    let fork_current = &context.current;

    let cached = {
        let mut guard = cache.lock().await;
        let matching = guard.get_cloned(scan_key).filter(|entry| {
            entry.child_source_instance_id == fork_current.source_instance_id
                && entry.child_source_revision == fork_current.metadata.source_revision
                && entry.child_device == identity.device
                && entry.child_inode == identity.inode
                && entry.child_cwd == header.cwd
                && entry.parent_session == parent_session
        });
        if matching.is_none() {
            guard.entries.remove(scan_key);
        }
        matching
    };

    if let Some(mut entry) = cached {
        let Ok(Some(parent_identity)) = root.probe_regular_file(&entry.parent_rel, deadline) else {
            cache.lock().await.entries.remove(scan_key);
            return None;
        };
        if parent_identity.device == identity.device && parent_identity.inode == identity.inode {
            cache.lock().await.entries.remove(scan_key);
            return None;
        }
        let Some(parent_ctx) = writer
            .session_import_context(&entry.parent_key)
            .await
            .ok()
            .flatten()
        else {
            cache.lock().await.entries.remove(scan_key);
            return None;
        };
        if !validate_parent_context(
            report,
            context,
            &parent_ctx,
            &entry.parent_rel,
            parent_identity,
            deadline,
        ) {
            cache.lock().await.entries.remove(scan_key);
            return None;
        }
        let Some(parent_wm_key) = parent_watermark_key(&parent_ctx) else {
            cache.lock().await.entries.remove(scan_key);
            return None;
        };
        let parent_unchanged =
            parent_identity == entry.parent_identity && parent_wm_key == entry.parent_watermark;
        if parent_unchanged {
            if entry.prefix_ended_at.is_some_and(|ended| offset >= ended) {
                return None;
            }
            if let Some(parent_ids) = entry.parent_ids.clone() {
                if offset == entry.verified_prefix_end {
                    return Some(PiForkPrefixState {
                        parent_ids,
                        in_prefix: true,
                        verified_until: offset,
                        exited_at: None,
                    });
                }
                let verify_from = if offset > entry.verified_prefix_end {
                    entry.verified_prefix_end
                } else {
                    0
                };
                #[cfg(test)]
                {
                    cache.lock().await.child_prefix_scan_count += 1;
                }
                match pi_prefix_matches_parent(reader, verify_from, offset, &parent_ids, deadline) {
                    PrefixMatch::Matched => {
                        entry.verified_prefix_end = offset;
                        cache.lock().await.insert(scan_key.clone(), entry);
                        return Some(PiForkPrefixState {
                            parent_ids,
                            in_prefix: true,
                            verified_until: offset,
                            exited_at: None,
                        });
                    }
                    PrefixMatch::MismatchAt(mismatch_start) => {
                        entry.prefix_ended_at = Some(mismatch_start);
                        entry.verified_prefix_end = mismatch_start;
                        entry.parent_ids = None;
                        cache.lock().await.insert(scan_key.clone(), entry);
                        return None;
                    }
                    PrefixMatch::Failed => return None,
                }
            }
        }
        if parent_identity != entry.parent_identity
            && !validate_parent_header(&entry.parent_rel, root, parent_identity, header, deadline)
        {
            cache.lock().await.entries.remove(scan_key);
            return None;
        }
        let imported_ranges = parent_durably_imported_ranges(&parent_ctx, parent_identity.size);
        if imported_ranges.is_empty() {
            cache.lock().await.entries.remove(scan_key);
            return None;
        }
        #[cfg(test)]
        {
            cache.lock().await.parent_scan_count += 1;
        }
        let Some(parent_ids) = scan_pi_parent_entry_ids(
            root,
            &entry.parent_rel,
            parent_identity,
            &imported_ranges,
            deadline,
        )
        .map(Arc::new) else {
            cache.lock().await.entries.remove(scan_key);
            return None;
        };
        if parent_ids.is_empty() {
            cache.lock().await.entries.remove(scan_key);
            return None;
        }
        entry.parent_identity = parent_identity;
        entry.parent_watermark = parent_wm_key;
        return finish_resolved_fork_entry(
            cache, scan_key, entry, parent_ids, reader, offset, deadline,
        )
        .await;
    }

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
    if Some(parent_header.cwd) != header.cwd || parent_header.id == header.id {
        return None;
    }
    let parent_key = format!("session-pi:{}", parent_header.id);
    let parent_ctx = writer
        .session_import_context(&parent_key)
        .await
        .ok()
        .flatten()?;
    if !validate_parent_context(
        report,
        context,
        &parent_ctx,
        &parent_rel,
        parent_identity,
        deadline,
    ) {
        return None;
    }
    let parent_wm_key = parent_watermark_key(&parent_ctx)?;
    let imported_ranges = parent_durably_imported_ranges(&parent_ctx, parent_identity.size);
    if imported_ranges.is_empty() {
        return None;
    }
    #[cfg(test)]
    {
        cache.lock().await.parent_scan_count += 1;
    }
    let parent_ids = scan_pi_parent_entry_ids(
        root,
        &parent_rel,
        parent_identity,
        &imported_ranges,
        deadline,
    )
    .map(Arc::new)?;
    if parent_ids.is_empty() {
        return None;
    }
    let entry = PiForkCacheEntry {
        child_source_instance_id: fork_current.source_instance_id.clone(),
        child_source_revision: fork_current.metadata.source_revision.clone(),
        child_device: identity.device,
        child_inode: identity.inode,
        child_cwd: header.cwd.clone(),
        parent_session: parent_session.to_owned(),
        parent_key,
        parent_rel,
        parent_identity,
        parent_watermark: parent_wm_key,
        parent_ids: None,
        verified_prefix_end: 0,
        prefix_ended_at: None,
        touched_at: Instant::now(),
    };
    finish_resolved_fork_entry(cache, scan_key, entry, parent_ids, reader, offset, deadline).await
}

async fn finish_resolved_fork_entry(
    cache: &Mutex<PiForkPrefixCache>,
    scan_key: &(String, ImportRangeKind),
    mut entry: PiForkCacheEntry,
    parent_ids: Arc<HashSet<String>>,
    reader: &ConfinedRangeReader<'_>,
    offset: u64,
    deadline: Instant,
) -> Option<PiForkPrefixState> {
    if offset > 0 {
        #[cfg(test)]
        {
            cache.lock().await.child_prefix_scan_count += 1;
        }
        match pi_prefix_matches_parent(reader, 0, offset, &parent_ids, deadline) {
            PrefixMatch::Matched => {}
            PrefixMatch::MismatchAt(mismatch_start) => {
                entry.prefix_ended_at = Some(mismatch_start);
                entry.verified_prefix_end = mismatch_start;
                entry.parent_ids = None;
                cache.lock().await.insert(scan_key.clone(), entry);
                return None;
            }
            PrefixMatch::Failed => return None,
        }
    }
    entry.verified_prefix_end = offset;
    entry.prefix_ended_at = None;
    entry.parent_ids = Some(Arc::clone(&parent_ids));
    cache.lock().await.insert(scan_key.clone(), entry);
    Some(PiForkPrefixState {
        parent_ids,
        in_prefix: true,
        verified_until: offset,
        exited_at: None,
    })
}

fn validate_parent_header(
    parent_rel: &Path,
    root: &ConfinedRoot,
    parent_identity: ConfinedFileIdentity,
    child_header: &NormalizedSessionHeader,
    deadline: Instant,
) -> bool {
    let Some(parent_name) = parent_rel.file_name().and_then(|v| v.to_str()) else {
        return false;
    };
    let mut budget = MAX_RECORD_BYTES + 1;
    let Ok(bytes) = root.read_first_record(
        parent_rel,
        parent_identity,
        MAX_RECORD_BYTES,
        &mut budget,
        deadline,
    ) else {
        return false;
    };
    let Ok(parent_header) = evertrace_pi::session_import::parse_session_header(parent_name, &bytes)
    else {
        return false;
    };
    Some(parent_header.cwd) == child_header.cwd && parent_header.id != child_header.id
}

fn validate_parent_context(
    report: &CodexCapabilities,
    fork_context: &SessionImportContext,
    parent_ctx: &SessionImportContext,
    parent_rel: &Path,
    parent_identity: ConfinedFileIdentity,
    deadline: Instant,
) -> bool {
    let fork_current = &fork_context.current;
    let parent_current = &parent_ctx.current;
    !(parent_ctx.repository_purged
        || parent_current.access_decision == Some(SessionAccessDecision::Revoked)
        || parent_current.metadata.source_format != PI_SOURCE_FORMAT
        || parent_current.metadata.metadata_state != MetadataState::Indexed
        || Path::new(&parent_current.metadata.source_path) != parent_rel
        || parent_current.metadata.source_fingerprint
            != session_source_fingerprint(parent_identity).to_string()
        || parent_current.metadata.resolved_repository_instance_id
            != fork_current.metadata.resolved_repository_instance_id
        || parent_current.metadata.resolved_worktree_instance_id
            != fork_current.metadata.resolved_worktree_instance_id
        || (parent_current.metadata.workspace_resolution_kind
            != WorkspaceResolutionKind::Repository
            && parent_current.access_decision != Some(SessionAccessDecision::Approved))
        || !source_read_allowed(report, parent_ctx, deadline))
}

fn parent_watermark_key(parent_ctx: &SessionImportContext) -> Option<PiForkWatermarkKey> {
    let wm = parent_ctx.watermark.as_ref()?;
    Some(PiForkWatermarkKey {
        source_revision: wm.source_revision.clone(),
        source_sequence: wm.source_sequence,
        earlier_prefix: wm
            .earlier_prefix
            .as_ref()
            .map(|p| (p.fence_byte, p.through_byte)),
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
        let Ok(state) = ProspectiveWatermarkState::from_watermark(Some(wm), fence, false) else {
            return Vec::new();
        };
        let mut ranges = Vec::new();
        let prefix_end = state.prefix_end.min(fence).min(file_size);
        if prefix_end > 0 {
            ranges.push((0, prefix_end));
        }
        let suffix_end = state.suffix_end.min(file_size);
        if suffix_end > fence {
            ranges.push((fence, suffix_end));
        }
        return ranges;
    }
    if wm.earlier_prefix.is_some() {
        return Vec::new();
    }
    let end = wm.source_sequence.min(file_size);
    if end > 0 { vec![(0, end)] } else { Vec::new() }
}

enum BodyLineScan {
    Complete,
    StoppedAt(u64),
    Failed,
}

fn scan_pi_body_lines_with_reader(
    reader: &ConfinedRangeReader<'_>,
    start_offset: u64,
    limit_offset: u64,
    deadline: Instant,
    mut on_body_line: impl FnMut(u64, u64, &[u8]) -> bool,
) -> BodyLineScan {
    let mut cursor = start_offset;
    let mut pending_start = start_offset;
    let mut pending = Vec::new();
    let mut seen_header = start_offset > 0;
    let mut skipping_oversized = false;
    let mut oversized_start = 0_u64;
    let mut read_total = 0_usize;
    while cursor < limit_offset {
        if Instant::now() >= deadline || read_total >= MAX_FORK_PARENT_SCAN_BYTES {
            return BodyLineScan::Failed;
        }
        let Ok(remaining_range) = usize::try_from(limit_offset - cursor) else {
            return BodyLineScan::Failed;
        };
        let max_len = CHUNK_BYTES
            .min(MAX_FORK_PARENT_SCAN_BYTES - read_total)
            .min(remaining_range);
        let chunk_start = cursor;
        let Ok(chunk) = reader.read_range(cursor, max_len, deadline) else {
            return BodyLineScan::Failed;
        };
        if chunk.bytes.is_empty() {
            return BodyLineScan::Failed;
        }
        read_total += chunk.bytes.len();
        cursor = chunk.next_offset;
        if skipping_oversized {
            if let Some(pos) = chunk.bytes.iter().position(|byte| *byte == b'\n') {
                let Some(line_end) = u64::try_from(pos + 1)
                    .ok()
                    .and_then(|delta| chunk_start.checked_add(delta))
                else {
                    return BodyLineScan::Failed;
                };
                skipping_oversized = false;
                if seen_header && !on_body_line(oversized_start, line_end, b"") {
                    return BodyLineScan::StoppedAt(oversized_start);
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
            let Some(line_start) = u64::try_from(used)
                .ok()
                .and_then(|delta| pending_start.checked_add(delta))
            else {
                return BodyLineScan::Failed;
            };
            let Some(line_end) = u64::try_from(end - used + 1)
                .ok()
                .and_then(|delta| line_start.checked_add(delta))
            else {
                return BodyLineScan::Failed;
            };
            if !seen_header {
                if end - used > MAX_RECORD_BYTES {
                    return BodyLineScan::Failed;
                }
                seen_header = true;
            } else if end - used > MAX_RECORD_BYTES {
                if !on_body_line(line_start, line_end, b"") {
                    return BodyLineScan::StoppedAt(line_start);
                }
            } else if !on_body_line(line_start, line_end, &pending[used..end]) {
                return BodyLineScan::StoppedAt(line_start);
            }
            used = end + 1;
        }
        pending.drain(..used);
        let Some(next_pending_start) = u64::try_from(used)
            .ok()
            .and_then(|delta| pending_start.checked_add(delta))
        else {
            return BodyLineScan::Failed;
        };
        pending_start = next_pending_start;
        if pending.len() > MAX_RECORD_BYTES {
            if !seen_header {
                return BodyLineScan::Failed;
            }
            oversized_start = pending_start;
            pending.clear();
            skipping_oversized = true;
        }
    }
    if seen_header && pending.is_empty() && !skipping_oversized {
        BodyLineScan::Complete
    } else {
        BodyLineScan::Failed
    }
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
    let parent_reader = root
        .open_range_reader(parent_rel, parent_identity, deadline)
        .ok()?;
    let mut ids = HashSet::new();
    match scan_pi_body_lines_with_reader(
        &parent_reader,
        0,
        limit_offset,
        deadline,
        |line_start, line_end, line| {
            if imported_ranges
                .iter()
                .any(|&(start, end)| line_start >= start && line_end <= end)
                && let Some(entry_id) = evertrace_pi::session_import::extract_entry_id_cow(line)
            {
                if !ids.contains(entry_id.as_ref()) {
                    ids.insert(entry_id.into_owned());
                    if ids.len() > MAX_FORK_PARENT_ENTRY_IDS {
                        return false;
                    }
                }
            }
            true
        },
    ) {
        BodyLineScan::Complete => {}
        BodyLineScan::StoppedAt(_) | BodyLineScan::Failed => return None,
    }
    parent_reader.revalidate(deadline).ok()?;
    Some(ids)
}

enum PrefixMatch {
    Matched,
    MismatchAt(u64),
    Failed,
}

fn pi_prefix_matches_parent(
    reader: &ConfinedRangeReader<'_>,
    start_offset: u64,
    offset: u64,
    parent_ids: &HashSet<String>,
    deadline: Instant,
) -> PrefixMatch {
    match scan_pi_body_lines_with_reader(reader, start_offset, offset, deadline, |_, _, line| {
        evertrace_pi::session_import::extract_entry_id_cow(line)
            .is_some_and(|id| parent_ids.contains(id.as_ref()))
    }) {
        BodyLineScan::Complete => {
            if reader.revalidate(deadline).is_ok() {
                PrefixMatch::Matched
            } else {
                PrefixMatch::Failed
            }
        }
        BodyLineScan::StoppedAt(line_start) => PrefixMatch::MismatchAt(line_start),
        BodyLineScan::Failed => PrefixMatch::Failed,
    }
}
