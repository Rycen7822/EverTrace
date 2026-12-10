use std::{collections::BTreeMap, time::Instant};

use evertrace_capture::{
    ConfinedFileIdentity, ConfinedReadError, confined_read::ConfinedRangeReader,
};
use evertrace_domain::evidence::SourceRevision;
use evertrace_store::SessionImportCurrent;

use super::{CHUNK_BYTES, ImportRangeKind, SessionImportError, map_source_read};

pub(super) const MAX_OVERSIZED_PI_RECORD_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MAX_EOF_OVERSIZED_SCANS: usize = 64;
pub(super) const OVERSIZED_TAIL_ANCHOR_BYTES: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct OversizedScanState {
    pub(super) source_instance_id: Option<String>,
    pub(super) source_revision: SourceRevision,
    pub(super) identity: ConfinedFileIdentity,
    pub(super) line_start: u64,
    pub(super) next_cursor: u64,
    pub(super) scanned_bytes: u64,
    pub(super) tail_anchor: Vec<u8>,
    pub(super) touched_at: Instant,
    pub(super) is_oversized: bool,
}

pub(super) enum ResumedOversizedScan {
    None,
    Resume(OversizedScanState),
    WaitingAtEof,
}

enum ScanCapPolicy {
    RejectWhenFull,
    EvictOldestTouched,
}

pub(super) enum OversizedLineScan {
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

#[derive(Default)]
pub(super) struct OversizedScanTracker {
    pub(super) active: BTreeMap<(String, ImportRangeKind), OversizedScanState>,
    pub(super) waiting_eof: BTreeMap<(String, ImportRangeKind), OversizedScanState>,
}

impl OversizedScanTracker {
    pub(super) fn has_active(&self) -> bool {
        !self.active.is_empty()
    }

    pub(super) fn is_session_waiting_at_eof(&self, session_key: &str) -> bool {
        !self.active.keys().any(|(key, _)| key == session_key)
            && self.waiting_eof.keys().any(|(key, _)| key == session_key)
    }

    pub(super) fn active_session_ids(&self, limit: usize) -> Vec<String> {
        let mut ids = Vec::new();
        for (session_id, _) in self.active.keys() {
            if !ids.contains(session_id) {
                ids.push(session_id.clone());
            }
            if ids.len() >= limit {
                break;
            }
        }
        ids
    }

    pub(super) fn eof_candidates(&self) -> Vec<(String, OversizedScanState)> {
        self.waiting_eof
            .iter()
            .map(|((sid, _), state)| (sid.clone(), state.clone()))
            .collect()
    }

    pub(super) fn is_waiting_at_eof(
        &self,
        key: &(String, ImportRangeKind),
        current: &SessionImportCurrent,
        identity: ConfinedFileIdentity,
        offset: u64,
        range_end: u64,
    ) -> bool {
        self.waiting_eof.get(key).is_some_and(|state| {
            state.source_instance_id == current.source_instance_id
                && state.source_revision == current.metadata.source_revision
                && state.identity == identity
                && state.line_start == offset
                && state.next_cursor == range_end
        })
    }

    pub(super) fn lookup_matching_candidate(
        &mut self,
        key: &(String, ImportRangeKind),
        current: &SessionImportCurrent,
        offset: u64,
        range_end: u64,
    ) -> Option<(OversizedScanState, bool)> {
        let matches = |state: &OversizedScanState| {
            state.source_instance_id == current.source_instance_id
                && state.source_revision == current.metadata.source_revision
                && state.line_start == offset
                && state.next_cursor > offset
                && state.next_cursor <= range_end
        };
        match self.active.get(key).cloned() {
            Some(state) if matches(&state) => return Some((state, false)),
            Some(_) => {
                self.active.remove(key);
            }
            None => {}
        }
        match self.waiting_eof.get(key).cloned() {
            Some(state) if state.is_oversized && matches(&state) => Some((state, true)),
            Some(_) => {
                self.waiting_eof.remove(key);
                None
            }
            None => None,
        }
    }

    pub(super) fn save_active(
        &mut self,
        key: (String, ImportRangeKind),
        state: OversizedScanState,
    ) -> bool {
        self.waiting_eof.remove(&key);
        insert_bounded_oversized_scan(
            &mut self.active,
            key,
            state,
            crate::maintenance::PER_LANE_LIMIT,
            ScanCapPolicy::RejectWhenFull,
        )
    }

    pub(super) fn save_eof(
        &mut self,
        key: (String, ImportRangeKind),
        state: OversizedScanState,
    ) -> bool {
        self.active.remove(&key);
        insert_bounded_oversized_scan(
            &mut self.waiting_eof,
            key,
            state,
            MAX_EOF_OVERSIZED_SCANS,
            ScanCapPolicy::EvictOldestTouched,
        )
    }

    pub(super) fn remove_from(&mut self, key: &(String, ImportRangeKind), from_eof: bool) {
        if from_eof {
            self.waiting_eof.remove(key);
        } else {
            self.active.remove(key);
        }
    }

    pub(super) fn remove(&mut self, key: &(String, ImportRangeKind)) {
        self.active.remove(key);
        self.waiting_eof.remove(key);
    }

    pub(super) fn clear_session(&mut self, session_key: &str) {
        self.active.retain(|(key, _), _| key != session_key);
        self.waiting_eof.retain(|(key, _), _| key != session_key);
    }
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

pub(super) fn tail_anchor_slice(bytes: &[u8]) -> Vec<u8> {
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

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_oversized_line_end(
    reader: &ConfinedRangeReader<'_>,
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
        let chunk = match reader.read_range(cursor, max_len, deadline) {
            Ok(chunk) => chunk,
            Err(ConfinedReadError::Deadline) => {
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
            if let Err(error) = reader.revalidate(deadline) {
                if matches!(error, ConfinedReadError::Deadline) {
                    return Ok(OversizedLineScan::Paused {
                        next_cursor: chunk_start,
                        scanned_bytes: total_len,
                        tail_anchor,
                    });
                }
                return Err(map_source_read(error));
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
