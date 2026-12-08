use std::{collections::HashSet, path::Path, time::Instant};

use evertrace_capture::{ConfinedFileIdentity, ConfinedRoot};
use evertrace_codex::CodexCapabilities;
use evertrace_store::{
    MetadataState, SessionAccessDecision, SessionBodyState, SessionImportContext,
    WorkspaceResolutionKind,
};

use crate::{
    WriterHandle,
    session_import::{
        MAX_RECORD_BYTES, PI_SOURCE_FORMAT, ProspectiveWatermarkState, session_source_fingerprint,
        source_read_allowed,
    },
};

use super::CHUNK_BYTES;

const MAX_FORK_PARENT_SCAN_BYTES: usize = 8 * 1024 * 1024;
const MAX_FORK_PARENT_ENTRY_IDS: usize = 16_384;

pub(super) struct PiForkPrefixState {
    pub(super) parent_ids: HashSet<String>,
    pub(super) in_prefix: bool,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn load_pi_fork_prefix_state(
    writer: &WriterHandle,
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
    let parent_ctx = writer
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
        || !source_read_allowed(report, &parent_ctx, deadline)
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
