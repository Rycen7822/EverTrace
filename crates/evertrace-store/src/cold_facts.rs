use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    fs,
    os::unix::fs::MetadataExt as _,
    path::PathBuf,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Duration,
};

use evertrace_domain::{
    evidence::{EvidenceSurface, ObservationRole, SourceObservation, SourceReceipt},
    ids::{RepositoryId, SourceObservationId, SourceReceiptId, TaskId, WorktreeId},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::Deserialize;

use crate::command::{DirtyTarget, DirtyTargetKind, StoreError};

const COLD_READ_BUSY_TIMEOUT: Duration = Duration::from_millis(2000);
const COLD_SCAN_CHUNK_SIZE: i64 = 256;
const DIRTY_ROW_PREFIX: &str = "runtime:dirty:";
const DIRTY_ROW_END: &str = "runtime:dirty;";

const ALL_DIRTY_KINDS: [DirtyTargetKind; 7] = [
    DirtyTargetKind::ObjectsProjection,
    DirtyTargetKind::EvidenceSurface,
    DirtyTargetKind::PhysicalNormalization,
    DirtyTargetKind::CaptureReconciliation,
    DirtyTargetKind::CaptureLiveness,
    DirtyTargetKind::RuntimeJob,
    DirtyTargetKind::RuntimeOutbox,
];

/// Lazy read-only WAL connection shared by offloaded cold fact maps in `StoreState`.
/// Keeps RAM $O(\text{working set})$ while preserving single-writer WAL visibility and
/// closing cleanly before backup WAL truncation checkpoints.
pub(crate) struct ColdBacking {
    db_path: PathBuf,
    file_identity: (u64, u64),
    conn: Mutex<Option<Connection>>,
}

impl ColdBacking {
    pub(crate) fn new(db_path: PathBuf, file_identity: (u64, u64)) -> Arc<Self> {
        Arc::new(Self {
            db_path,
            file_identity,
            conn: Mutex::new(None),
        })
    }

    pub(crate) fn close_connection(&self) {
        if let Ok(mut guard) = self.conn.lock() {
            guard.take();
        }
    }

    pub(crate) fn with_conn<T>(
        &self,
        read: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut guard = self.conn.lock().map_err(|_| StoreError::StoreCorrupt)?;
        if guard.is_none() {
            let metadata = fs::symlink_metadata(&self.db_path).map_err(|_| StoreError::Io)?;
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || (metadata.dev(), metadata.ino()) != self.file_identity
            {
                return Err(StoreError::StoreCorrupt);
            }
            let conn = Connection::open_with_flags(
                &self.db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(|_| StoreError::Io)?;
            conn.busy_timeout(COLD_READ_BUSY_TIMEOUT)
                .map_err(|_| StoreError::Io)?;
            conn.execute_batch(
                "PRAGMA query_only = ON; PRAGMA cache_size = -4096; PRAGMA mmap_size = 0;",
            )
            .map_err(|_| StoreError::Io)?;
            *guard = Some(conn);
        }
        let conn = guard.as_ref().ok_or(StoreError::Io)?;
        read(conn)
    }
}

fn seq_from_blob(bytes: &[u8]) -> Result<u64, StoreError> {
    let raw: [u8; 8] = bytes.try_into().map_err(|_| StoreError::StoreCorrupt)?;
    Ok(u64::from_be_bytes(raw))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaggedPayload<T> {
    kind: String,
    value: T,
}

pub(crate) trait ColdFactValue: Sized + Clone + 'static {
    type Key: Ord + Copy + 'static;

    const ROW_ID_PREFIX: &'static str;
    const ROW_ID_END: &'static str;
    const OBJECT_KIND: &'static str;
    const PAYLOAD_KIND: &'static str;

    fn row_id(key: Self::Key) -> String;
    fn parse_row_id(row_id: &str) -> Option<Self::Key>;
    fn task_id(&self) -> Option<TaskId> {
        None
    }

    fn decode_payload(payload_json: &str) -> Result<Self, StoreError>
    where
        Self: for<'de> Deserialize<'de>,
    {
        let parsed: TaggedPayload<Self> =
            serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
        if parsed.kind != Self::PAYLOAD_KIND {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(parsed.value)
    }
}

impl ColdFactValue for SourceReceipt {
    type Key = SourceReceiptId;
    const ROW_ID_PREFIX: &'static str = "object:evidence:source_receipt:";
    const ROW_ID_END: &'static str = "object:evidence:source_receipt;";
    const OBJECT_KIND: &'static str = "source_receipt";
    const PAYLOAD_KIND: &'static str = "source_receipt_recorded";

    fn row_id(key: Self::Key) -> String {
        format!("{}{key}", Self::ROW_ID_PREFIX)
    }

    fn parse_row_id(row_id: &str) -> Option<Self::Key> {
        row_id.strip_prefix(Self::ROW_ID_PREFIX)?.parse().ok()
    }

    fn task_id(&self) -> Option<TaskId> {
        self.task_id
    }
}

impl ColdFactValue for SourceObservation {
    type Key = SourceObservationId;
    const ROW_ID_PREFIX: &'static str = "object:evidence:source_observation:";
    const ROW_ID_END: &'static str = "object:evidence:source_observation;";
    const OBJECT_KIND: &'static str = "source_observation";
    const PAYLOAD_KIND: &'static str = "source_observation_recorded";

    fn row_id(key: Self::Key) -> String {
        format!("{}{key}", Self::ROW_ID_PREFIX)
    }

    fn parse_row_id(row_id: &str) -> Option<Self::Key> {
        row_id.strip_prefix(Self::ROW_ID_PREFIX)?.parse().ok()
    }
}

impl ColdFactValue for EvidenceSurface {
    type Key = SourceObservationId;
    const ROW_ID_PREFIX: &'static str = "projection:evidence_surface:";
    const ROW_ID_END: &'static str = "projection:evidence_surface;";
    const OBJECT_KIND: &'static str = "evidence_surface";
    const PAYLOAD_KIND: &'static str = "evidence_surface_recorded";

    fn row_id(key: Self::Key) -> String {
        format!("{}{key}", Self::ROW_ID_PREFIX)
    }

    fn parse_row_id(row_id: &str) -> Option<Self::Key> {
        row_id.strip_prefix(Self::ROW_ID_PREFIX)?.parse().ok()
    }

    fn task_id(&self) -> Option<TaskId> {
        self.task_id
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SourceReceiptIdleSummary {
    pub scoped: BTreeMap<(Option<RepositoryId>, Option<WorktreeId>), i64>,
    pub repositories: BTreeMap<RepositoryId, i64>,
    pub worktrees: BTreeMap<WorktreeId, i64>,
    pub source_scopes: BTreeSet<(RepositoryId, WorktreeId)>,
    pub local_obs_times: BTreeMap<SourceObservationId, i64>,
}

/// Write-overlay + SQLite-backed map for immutable cold evidence facts (`source_receipts`,
/// `source_observations`, `evidence_surfaces`). Uncommitted writes live in `overlay`; once
/// persisted, `clear_overlay` drops them from RAM and subsequent lookups point-read SQLite.
pub(crate) struct ColdFactMap<V: ColdFactValue> {
    overlay: BTreeMap<V::Key, Option<(Arc<V>, u64)>>,
    backing: Option<Arc<ColdBacking>>,
    version: u64,
}

impl<V: ColdFactValue> Default for ColdFactMap<V> {
    fn default() -> Self {
        Self {
            overlay: BTreeMap::new(),
            backing: None,
            version: 0,
        }
    }
}

impl<V: ColdFactValue> Clone for ColdFactMap<V> {
    fn clone(&self) -> Self {
        Self {
            overlay: self.overlay.clone(),
            backing: self.backing.clone(),
            version: self.version,
        }
    }
}

impl<V> ColdFactMap<V>
where
    V: ColdFactValue + for<'de> Deserialize<'de>,
{
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn is_backed(&self) -> bool {
        self.backing.is_some()
    }

    pub(crate) fn version(&self) -> u64 {
        self.version
    }

    pub(crate) fn bump_version(&mut self) {
        self.version = self.version.wrapping_add(1);
    }

    pub(crate) fn has_overlay_seq_above(&self, frontier: u64) -> bool {
        self.overlay
            .values()
            .flatten()
            .any(|(_, seq)| *seq > frontier)
    }

    pub(crate) fn attach_backing(&mut self, backing: Arc<ColdBacking>) {
        self.backing = Some(backing);
        self.overlay.clear();
        self.bump_version();
    }

    pub(crate) fn clear_overlay(&mut self) {
        if self.backing.is_some() {
            self.overlay.clear();
        }
    }

    pub(crate) fn retain_overlay(&mut self, keep: impl Fn(&V::Key) -> bool) {
        if self.backing.is_some() {
            self.overlay.retain(|key, _| keep(key));
        }
    }

    pub(crate) fn attach_backing_retaining(
        &mut self,
        backing: Arc<ColdBacking>,
        keep: impl Fn(&V::Key) -> bool,
    ) {
        self.backing = Some(backing);
        self.overlay.retain(|key, _| keep(key));
        self.bump_version();
    }

    pub(crate) fn close_backing_connection(&self) {
        if let Some(backing) = &self.backing {
            backing.close_connection();
        }
    }

    pub(crate) fn insert(&mut self, key: V::Key, value: (Arc<V>, u64)) -> Option<(Arc<V>, u64)> {
        let previous = self.get(&key);
        self.overlay.insert(key, Some(value));
        self.bump_version();
        previous
    }

    pub(crate) fn get(&self, key: &V::Key) -> Option<(Arc<V>, u64)> {
        if let Some(entry) = self.overlay.get(key) {
            return entry.as_ref().map(|(val, seq)| (Arc::clone(val), *seq));
        }
        let backing = self.backing.as_ref()?;
        let row_id = V::row_id(*key);
        backing
            .with_conn(|conn| {
                let row: Option<(String, Vec<u8>)> = conn
                    .query_row(
                        "SELECT payload_json, source_event_seq FROM object_rows WHERE row_id = ?1",
                        params![row_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let Some((json, seq_blob)) = row else {
                    return Ok(None);
                };
                let value = V::decode_payload(&json)?;
                let seq = seq_from_blob(&seq_blob)?;
                Ok(Some((Arc::new(value), seq)))
            })
            .ok()
            .flatten()
    }

    pub(crate) fn contains_key(&self, key: &V::Key) -> bool {
        if let Some(entry) = self.overlay.get(key) {
            return entry.is_some();
        }
        let Some(backing) = self.backing.as_ref() else {
            return false;
        };
        let row_id = V::row_id(*key);
        backing
            .with_conn(|conn| {
                let exists: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM object_rows WHERE row_id = ?1 LIMIT 1)",
                        params![row_id],
                        |row| row.get(0),
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                Ok(exists)
            })
            .unwrap_or(false)
    }

    pub(crate) fn is_empty(&self) -> bool {
        if self.overlay.values().any(Option::is_some) {
            return false;
        }
        let Some(backing) = self.backing.as_ref() else {
            return true;
        };
        if self.overlay.is_empty() {
            return backing
                .with_conn(|conn| {
                    let exists: bool = conn
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM object_rows WHERE row_id >= ?1 AND row_id < ?2 LIMIT 1)",
                            params![V::ROW_ID_PREFIX, V::ROW_ID_END],
                            |row| row.get(0),
                        )
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    Ok(!exists)
                })
                .unwrap_or(true);
        }
        self.iter().next().is_none()
    }

    pub(crate) fn len(&self) -> usize {
        let Some(backing) = self.backing.as_ref() else {
            return self
                .overlay
                .values()
                .filter(|entry| entry.is_some())
                .count();
        };
        let db_count = backing
            .with_conn(|conn| {
                let count: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM object_rows WHERE row_id >= ?1 AND row_id < ?2",
                        params![V::ROW_ID_PREFIX, V::ROW_ID_END],
                        |row| row.get(0),
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                Ok(usize::try_from(count).unwrap_or(0))
            })
            .unwrap_or(0);
        if self.overlay.is_empty() {
            return db_count;
        }
        let mut adjusted = db_count as isize;
        let _ = backing.with_conn(|conn| {
            let mut stmt = conn
                .prepare("SELECT EXISTS(SELECT 1 FROM object_rows WHERE row_id = ?1 LIMIT 1)")
                .map_err(|_| StoreError::StoreCorrupt)?;
            for (key, entry) in &self.overlay {
                let row_id = V::row_id(*key);
                let in_db: bool = stmt
                    .query_row(params![row_id], |row| row.get(0))
                    .unwrap_or(false);
                match (in_db, entry.is_some()) {
                    (false, true) => adjusted += 1,
                    (true, false) => adjusted -= 1,
                    _ => {}
                }
            }
            Ok(())
        });
        usize::try_from(adjusted.max(0)).unwrap_or(0)
    }

    pub(crate) fn iter(&self) -> ColdFactIter<V> {
        self.iter_after(None)
    }

    pub(crate) fn iter_after(&self, after: Option<V::Key>) -> ColdFactIter<V> {
        let overlay_items = self
            .overlay
            .iter()
            .filter(|(k, _)| after.is_none_or(|a| **k > a))
            .map(|(k, v)| (*k, v.as_ref().map(|(val, seq)| (Arc::clone(val), *seq))))
            .collect::<VecDeque<_>>();
        ColdFactIter {
            backing: self.backing.clone(),
            last_row_id: after.map(V::row_id),
            db_exhausted: self.backing.is_none(),
            db_buf: VecDeque::new(),
            overlay: overlay_items,
        }
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = (Arc<V>, u64)> {
        self.iter().map(|(_, value)| value)
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = V::Key> {
        self.iter().map(|(key, _)| key)
    }

    pub(crate) fn max_seq_by_task(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::<String, u64>::new();
        if self.overlay.values().any(Option::is_none) {
            for (val, seq) in self.values() {
                if let Some(task) = val.task_id() {
                    let entry = out.entry(task.to_string()).or_insert(0);
                    *entry = (*entry).max(seq);
                }
            }
            return out;
        }
        if let Some(backing) = &self.backing {
            let _ = backing.with_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT task_id, MAX(source_event_seq) FROM object_rows \
                         WHERE object_kind = ?1 AND task_id IS NOT NULL GROUP BY task_id",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![V::OBJECT_KIND])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let task_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let seq_blob: Vec<u8> = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                    let seq = seq_from_blob(&seq_blob)?;
                    out.entry(task_id)
                        .and_modify(|cur| *cur = (*cur).max(seq))
                        .or_insert(seq);
                }
                Ok(())
            });
        }
        for (val, seq) in self.overlay.values().flatten() {
            if let Some(task) = val.task_id() {
                out.entry(task.to_string())
                    .and_modify(|cur| *cur = (*cur).max(*seq))
                    .or_insert(*seq);
            }
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn get_mut(&mut self, key: &V::Key) -> Option<&mut (Arc<V>, u64)> {
        if !self.overlay.contains_key(key)
            && let Some(val) = self.get(key)
        {
            self.overlay.insert(*key, Some(val));
        }
        self.overlay.get_mut(key).and_then(Option::as_mut)
    }
}

#[cfg(test)]
impl<V> std::fmt::Debug for ColdFactMap<V>
where
    V: ColdFactValue + std::fmt::Debug + for<'de> Deserialize<'de>,
    V::Key: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

#[cfg(test)]
impl<V> PartialEq for ColdFactMap<V>
where
    V: ColdFactValue + PartialEq + for<'de> Deserialize<'de>,
{
    fn eq(&self, other: &Self) -> bool {
        let left: BTreeMap<_, _> = self.iter().collect();
        let right: BTreeMap<_, _> = other.iter().collect();
        left == right
    }
}

impl ColdFactMap<SourceReceipt> {
    /// Indexed lookup of all `source_receipt` rows belonging to `session_id` using
    /// `object_rows_kind_session_idx`, merged with uncommitted overlay entries.
    pub(crate) fn for_session(
        &self,
        session_id: &str,
    ) -> Vec<(SourceReceiptId, Arc<SourceReceipt>, u64)> {
        let mut merged = BTreeMap::<SourceReceiptId, (Arc<SourceReceipt>, u64)>::new();
        if let Some(backing) = &self.backing {
            let _ = backing.with_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                         WHERE object_kind = 'source_receipt' AND session_id = ?1 ORDER BY row_id",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![session_id])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let json: String = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                    let seq_blob: Vec<u8> = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                    if let Some(id) = SourceReceipt::parse_row_id(&row_id) {
                        let receipt = SourceReceipt::decode_payload(&json)?;
                        let seq = seq_from_blob(&seq_blob)?;
                        merged.insert(id, (Arc::new(receipt), seq));
                    }
                }
                Ok(())
            });
        }
        for (id, entry) in &self.overlay {
            match entry {
                Some((receipt, seq)) if receipt.source_session_ref == session_id => {
                    merged.insert(*id, (Arc::clone(receipt), *seq));
                }
                _ => {
                    merged.remove(id);
                }
            }
        }
        merged
            .into_iter()
            .map(|(id, (receipt, seq))| (id, receipt, seq))
            .collect()
    }

    /// Indexed distinct non-empty session IDs present among `source_receipt` rows.
    pub(crate) fn distinct_sessions(&self) -> Vec<String> {
        let mut sessions = BTreeSet::new();
        if self.overlay.values().any(Option::is_none) {
            for (receipt, _) in self.values() {
                if !receipt.source_session_ref.trim().is_empty() {
                    sessions.insert(receipt.source_session_ref.clone());
                }
            }
            return sessions.into_iter().collect();
        }
        if let Some(backing) = &self.backing {
            let _ = backing.with_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT DISTINCT session_id FROM object_rows \
                         WHERE object_kind = 'source_receipt' AND session_id IS NOT NULL",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt.query([]).map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let sid: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    if !sid.trim().is_empty() {
                        sessions.insert(sid);
                    }
                }
                Ok(())
            });
        }
        for (receipt, _) in self.overlay.values().flatten() {
            if !receipt.source_session_ref.trim().is_empty() {
                sessions.insert(receipt.source_session_ref.clone());
            }
        }
        sessions.into_iter().collect()
    }

    /// Indexed distinct repository IDs present among `source_receipt` rows.
    pub(crate) fn distinct_repository_ids(&self) -> BTreeSet<RepositoryId> {
        let mut ids = BTreeSet::new();
        if self.overlay.values().any(Option::is_none) {
            for (receipt, _) in self.values() {
                if let Some(id) = receipt.repository_instance_id {
                    ids.insert(id);
                }
            }
            return ids;
        }
        if let Some(backing) = &self.backing {
            let _ = backing.with_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT DISTINCT repository_id FROM object_rows \
                         WHERE object_kind = 'source_receipt' AND repository_id IS NOT NULL",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt.query([]).map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let repo: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    if let Ok(id) = RepositoryId::from_str(&repo) {
                        ids.insert(id);
                    }
                }
                Ok(())
            });
        }
        for (receipt, _) in self.overlay.values().flatten() {
            if let Some(id) = receipt.repository_instance_id {
                ids.insert(id);
            }
        }
        ids
    }

    /// Indexed lookup of session receipts relevant to session episode segmentation
    /// (`task_id IS NULL`, skipping plain `state_probe` rows without close/lifecycle markers).
    pub(crate) fn for_session_segmentation(
        &self,
        session_id: &str,
    ) -> Vec<(Arc<SourceReceipt>, u64)> {
        let keep_for_seg = |receipt: &SourceReceipt| {
            receipt.source_session_ref == session_id
                && receipt.task_id.is_none()
                && !(receipt.observation_role == ObservationRole::StateProbe
                    && receipt.close_watermark.is_none()
                    && receipt.lifecycle.is_none())
        };
        let mut merged = BTreeMap::<SourceReceiptId, (Arc<SourceReceipt>, u64)>::new();
        if let Some(backing) = &self.backing {
            let _ = backing.with_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                         WHERE object_kind = 'source_receipt' AND session_id = ?1 \
                           AND task_id IS NULL \
                           AND NOT (\
                             json_extract(payload_json, '$.value.observation_role') = 'state_probe' \
                             AND json_extract(payload_json, '$.value.close_watermark') IS NULL \
                             AND json_extract(payload_json, '$.value.lifecycle') IS NULL\
                           ) \
                         ORDER BY row_id",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![session_id])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let json: String = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                    let seq_blob: Vec<u8> = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                    if let Some(id) = SourceReceipt::parse_row_id(&row_id) {
                        let receipt = SourceReceipt::decode_payload(&json)?;
                        let seq = seq_from_blob(&seq_blob)?;
                        if keep_for_seg(&receipt) {
                            merged.insert(id, (Arc::new(receipt), seq));
                        }
                    }
                }
                Ok(())
            });
        }
        for (id, entry) in &self.overlay {
            match entry {
                Some((receipt, seq)) if keep_for_seg(receipt) => {
                    merged.insert(*id, (Arc::clone(receipt), *seq));
                }
                _ => {
                    merged.remove(id);
                }
            }
        }
        merged.into_values().collect()
    }

    /// Computes synthesis-idle scope timestamps and selected observation timestamps in a
    /// single lightweight SQLite scan without deserializing full `SourceReceipt` payloads.
    pub(crate) fn idle_summary(
        &self,
        wanted_observations: &BTreeSet<SourceObservationId>,
    ) -> Result<SourceReceiptIdleSummary, StoreError> {
        let mut summary = SourceReceiptIdleSummary::default();
        let record_item = |summary: &mut SourceReceiptIdleSummary,
                           repo: Option<RepositoryId>,
                           wt: Option<WorktreeId>,
                           obs: Option<SourceObservationId>,
                           recorded_at_us: i64,
                           is_session_message: bool| {
            if (repo, wt) != (None, None) {
                summary
                    .scoped
                    .entry((repo, wt))
                    .and_modify(|t| *t = (*t).max(recorded_at_us))
                    .or_insert(recorded_at_us);
            }
            if let Some(r) = repo {
                summary
                    .repositories
                    .entry(r)
                    .and_modify(|t| *t = (*t).max(recorded_at_us))
                    .or_insert(recorded_at_us);
            }
            if let Some(w) = wt {
                summary
                    .worktrees
                    .entry(w)
                    .and_modify(|t| *t = (*t).max(recorded_at_us))
                    .or_insert(recorded_at_us);
            }
            if is_session_message && let (Some(r), Some(w)) = (repo, wt) {
                summary.source_scopes.insert((r, w));
            }
            if let Some(obs_id) = obs {
                summary
                    .local_obs_times
                    .entry(obs_id)
                    .and_modify(|t| *t = (*t).max(recorded_at_us))
                    .or_insert(recorded_at_us);
            }
        };

        let record_receipt = |summary: &mut SourceReceiptIdleSummary,
                              receipt: &SourceReceipt|
         -> Result<(), StoreError> {
            receipt.validate().map_err(|_| StoreError::StoreCorrupt)?;
            let obs = wanted_observations
                .contains(&receipt.source_observation_id)
                .then_some(receipt.source_observation_id);
            let is_msg = receipt.source_kind.is_session_transcript()
                && receipt.observation_role == ObservationRole::Message;
            record_item(
                summary,
                receipt.repository_instance_id,
                receipt.worktree_instance_id,
                obs,
                receipt.recorded_at_us,
                is_msg,
            );
            Ok(())
        };

        if self.backing.is_none() || self.overlay.values().any(Option::is_none) {
            for (receipt, _) in self.values() {
                record_receipt(&mut summary, &receipt)?;
            }
            return Ok(summary);
        }

        let backing = self.backing.as_ref().ok_or(StoreError::StoreCorrupt)?;
        if wanted_observations.is_empty() {
            backing.with_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT repository_id, worktree_id, \
                         MAX(json_extract(payload_json, '$.value.recorded_at_us')), \
                         MAX(CASE WHEN json_extract(payload_json, '$.value.source_kind') \
                           IN ('codex_session_jsonl', 'pi_session_jsonl') \
                           AND json_extract(payload_json, '$.value.observation_role') = 'message' \
                           THEN 1 ELSE 0 END) \
                         FROM object_rows \
                         WHERE row_id >= ?1 AND row_id < ?2 \
                         GROUP BY repository_id, worktree_id",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![
                        SourceReceipt::ROW_ID_PREFIX,
                        SourceReceipt::ROW_ID_END
                    ])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let repo_str: Option<String> =
                        row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let wt_str: Option<String> =
                        row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                    let recorded_at_us: i64 = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                    let is_msg: i64 = row.get(3).map_err(|_| StoreError::StoreCorrupt)?;
                    let repo = repo_str
                        .as_deref()
                        .map(RepositoryId::from_str)
                        .transpose()
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    let wt = wt_str
                        .as_deref()
                        .map(WorktreeId::from_str)
                        .transpose()
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    record_item(&mut summary, repo, wt, None, recorded_at_us, is_msg != 0);
                }
                Ok(())
            })?;
        } else {
            let wanted_strings = wanted_observations
                .iter()
                .map(ToString::to_string)
                .collect::<HashSet<_>>();
            backing.with_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT repository_id, worktree_id, \
                         json_extract(payload_json, '$.value.source_observation_id'), \
                         json_extract(payload_json, '$.value.recorded_at_us'), \
                         json_extract(payload_json, '$.value.source_kind'), \
                         json_extract(payload_json, '$.value.observation_role') \
                         FROM object_rows \
                         WHERE row_id >= ?1 AND row_id < ?2",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![
                        SourceReceipt::ROW_ID_PREFIX,
                        SourceReceipt::ROW_ID_END
                    ])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut cached_repo: (Option<String>, Option<RepositoryId>) = (None, None);
                let mut cached_wt: (Option<String>, Option<WorktreeId>) = (None, None);
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let repo_str: Option<String> =
                        row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let wt_str: Option<String> =
                        row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                    let obs_str: String = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                    let recorded_at_us: i64 = row.get(3).map_err(|_| StoreError::StoreCorrupt)?;
                    let source_kind: String = row.get(4).map_err(|_| StoreError::StoreCorrupt)?;
                    let obs_role: String = row.get(5).map_err(|_| StoreError::StoreCorrupt)?;
                    let repo = parse_cached_opt_id(&mut cached_repo, repo_str)?;
                    let wt = parse_cached_opt_id(&mut cached_wt, wt_str)?;
                    let obs = if wanted_strings.contains(&obs_str) {
                        Some(
                            SourceObservationId::from_str(&obs_str)
                                .map_err(|_| StoreError::StoreCorrupt)?,
                        )
                    } else {
                        None
                    };
                    let is_msg = matches!(
                        source_kind.as_str(),
                        "codex_session_jsonl" | "pi_session_jsonl"
                    ) && obs_role == "message";
                    record_item(&mut summary, repo, wt, obs, recorded_at_us, is_msg);
                }
                Ok(())
            })?;
        }

        for (receipt, _) in self.overlay.values().flatten() {
            record_receipt(&mut summary, receipt)?;
        }
        Ok(summary)
    }
}

fn parse_cached_opt_id<T: FromStr + Copy>(
    cache: &mut (Option<String>, Option<T>),
    raw: Option<String>,
) -> Result<Option<T>, StoreError> {
    if raw == cache.0 {
        return Ok(cache.1);
    }
    let parsed = raw
        .as_deref()
        .map(T::from_str)
        .transpose()
        .map_err(|_| StoreError::StoreCorrupt)?;
    *cache = (raw, parsed);
    Ok(parsed)
}

pub(crate) struct ColdFactIter<V: ColdFactValue> {
    backing: Option<Arc<ColdBacking>>,
    last_row_id: Option<String>,
    db_exhausted: bool,
    db_buf: VecDeque<(V::Key, (Arc<V>, u64))>,
    overlay: VecDeque<(V::Key, Option<(Arc<V>, u64)>)>,
}

impl<V> ColdFactIter<V>
where
    V: ColdFactValue + for<'de> Deserialize<'de>,
{
    fn refill_db(&mut self) {
        if self.db_exhausted || !self.db_buf.is_empty() {
            return;
        }
        let Some(backing) = &self.backing else {
            self.db_exhausted = true;
            return;
        };
        let last_row_id = self.last_row_id.clone();
        let chunk = backing.with_conn(|conn| {
            let mut items = Vec::with_capacity(COLD_SCAN_CHUNK_SIZE as usize);
            let mut last = None;
            let (sql, bound_start) = match &last_row_id {
                Some(prev) => (
                    "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                     WHERE row_id > ?1 AND row_id < ?2 ORDER BY row_id LIMIT ?3",
                    prev.as_str(),
                ),
                None => (
                    "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                     WHERE row_id >= ?1 AND row_id < ?2 ORDER BY row_id LIMIT ?3",
                    V::ROW_ID_PREFIX,
                ),
            };
            let mut stmt = conn.prepare(sql).map_err(|_| StoreError::StoreCorrupt)?;
            let mut rows = stmt
                .query(params![bound_start, V::ROW_ID_END, COLD_SCAN_CHUNK_SIZE])
                .map_err(|_| StoreError::StoreCorrupt)?;
            while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                let json: String = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                let seq_blob: Vec<u8> = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                let key = V::parse_row_id(&row_id).ok_or(StoreError::StoreCorrupt)?;
                let val = V::decode_payload(&json)?;
                let seq = seq_from_blob(&seq_blob)?;
                last = Some(row_id);
                items.push((key, (Arc::new(val), seq)));
            }
            Ok((items, last))
        });
        match chunk {
            Ok((items, last)) => {
                if items.len() < COLD_SCAN_CHUNK_SIZE as usize {
                    self.db_exhausted = true;
                }
                if last.is_some() {
                    self.last_row_id = last;
                } else {
                    self.db_exhausted = true;
                }
                self.db_buf.extend(items);
            }
            Err(_) => {
                self.db_exhausted = true;
            }
        }
    }
}

impl<V> Iterator for ColdFactIter<V>
where
    V: ColdFactValue + for<'de> Deserialize<'de>,
{
    type Item = (V::Key, (Arc<V>, u64));

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            self.refill_db();
            match (self.db_buf.front(), self.overlay.front()) {
                (Some((db_k, _)), Some((ov_k, _))) => match db_k.cmp(ov_k) {
                    std::cmp::Ordering::Less => return self.db_buf.pop_front(),
                    std::cmp::Ordering::Equal => {
                        let _ = self.db_buf.pop_front();
                        let (k, ov) = self.overlay.pop_front()?;
                        if let Some(val) = ov {
                            return Some((k, val));
                        }
                    }
                    std::cmp::Ordering::Greater => {
                        let (k, ov) = self.overlay.pop_front()?;
                        if let Some(val) = ov {
                            return Some((k, val));
                        }
                    }
                },
                (Some(_), None) => return self.db_buf.pop_front(),
                (None, Some(_)) => {
                    let (k, ov) = self.overlay.pop_front()?;
                    if let Some(val) = ov {
                        return Some((k, val));
                    }
                }
                (None, None) => return None,
            }
        }
    }
}

fn dirty_kind_prefix_bounds(kind: DirtyTargetKind) -> (String, String) {
    let kind_str = kind.as_str();
    let base = format!("{DIRTY_ROW_PREFIX}{}:{kind_str}", kind_str.len());
    (format!("{base}0"), format!("{base}:"))
}

fn dirty_target_prefix_bounds(kind: DirtyTargetKind, target_id: &str) -> (String, String) {
    let kind_str = kind.as_str();
    let base = format!(
        "{DIRTY_ROW_PREFIX}{}:{kind_str}{}:{target_id}",
        kind_str.len(),
        target_id.len()
    );
    // In `length_key`, `target_id` is followed immediately by the decimal length of
    // `algorithm_revision` (`'0'..='9'`), and ASCII `':'` is `'9' + 1`.
    (format!("{base}0"), format!("{base}:"))
}

fn decode_dirty_payload(payload_json: &str) -> Result<DirtyTarget, StoreError> {
    let parsed: TaggedPayload<DirtyTarget> =
        serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
    if parsed.kind != "dirty_target" {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(parsed.value)
}

/// Write-overlay + SQLite-backed store for `runtime:dirty:*` rows, replacing both
/// `StoreState::dirty` and `StoreState::dirty_by_target`.
#[derive(Clone, Default)]
pub(crate) struct ColdDirtyMap {
    overlay: BTreeMap<String, Option<(DirtyTarget, u64)>>,
    overlay_by_target: BTreeMap<String, BTreeSet<String>>,
    backing: Option<Arc<ColdBacking>>,
}

impl ColdDirtyMap {
    pub(crate) fn attach_backing(&mut self, backing: Arc<ColdBacking>) {
        self.backing = Some(backing);
        self.overlay.clear();
        self.overlay_by_target.clear();
    }

    pub(crate) fn clear_overlay(&mut self) {
        if self.backing.is_some() {
            self.overlay.clear();
            self.overlay_by_target.clear();
        }
    }

    pub(crate) fn close_backing_connection(&self) {
        if let Some(backing) = &self.backing {
            backing.close_connection();
        }
    }

    pub(crate) fn has_overlay_seq_above(&self, frontier: u64) -> bool {
        self.overlay
            .values()
            .flatten()
            .any(|(_, seq)| *seq > frontier)
    }

    fn scan_db_range(
        &self,
        start: &str,
        end: &str,
        kind_filter: Option<DirtyTargetKind>,
    ) -> BTreeMap<String, (DirtyTarget, u64)> {
        let mut merged = BTreeMap::<String, (DirtyTarget, u64)>::new();
        let Some(backing) = &self.backing else {
            return merged;
        };
        let mut last_row_id: Option<String> = None;
        loop {
            let step = backing.with_conn(|conn| {
                let mut batch = Vec::with_capacity(COLD_SCAN_CHUNK_SIZE as usize);
                let mut last = None;
                let (sql, bound_start) = match &last_row_id {
                    Some(prev) => (
                        "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                         WHERE row_id > ?1 AND row_id < ?2 ORDER BY row_id LIMIT ?3",
                        prev.as_str(),
                    ),
                    None => (
                        "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                         WHERE row_id >= ?1 AND row_id < ?2 ORDER BY row_id LIMIT ?3",
                        start,
                    ),
                };
                let mut stmt = conn.prepare(sql).map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![bound_start, end, COLD_SCAN_CHUNK_SIZE])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let json: String = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                    let seq_blob: Vec<u8> = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                    if let Some(key) = row_id.strip_prefix(DIRTY_ROW_PREFIX) {
                        let target = decode_dirty_payload(&json)?;
                        let seq = seq_from_blob(&seq_blob)?;
                        if kind_filter.is_none_or(|kind| target.target_kind == kind) {
                            batch.push((key.to_owned(), (target, seq)));
                        }
                    }
                    last = Some(row_id);
                }
                Ok((batch, last))
            });
            match step {
                Ok((batch, last)) => {
                    let done = batch.len() < COLD_SCAN_CHUNK_SIZE as usize || last.is_none();
                    for (key, val) in batch {
                        merged.insert(key, val);
                    }
                    if done {
                        break;
                    }
                    last_row_id = last;
                }
                Err(_) => break,
            }
        }
        merged
    }

    /// Reads all dirty entries of a single `DirtyTargetKind` using PK range bounds.
    pub(crate) fn for_kind(&self, kind: DirtyTargetKind) -> Vec<(String, DirtyTarget, u64)> {
        let (start, end) = dirty_kind_prefix_bounds(kind);
        let mut merged = self.scan_db_range(&start, &end, Some(kind));
        for (key, ov) in &self.overlay {
            match ov {
                Some((target, seq)) if target.target_kind == kind => {
                    merged.insert(key.clone(), (target.clone(), *seq));
                }
                _ => {
                    merged.remove(key);
                }
            }
        }
        merged
            .into_iter()
            .map(|(key, (target, seq))| (key, target, seq))
            .collect()
    }

    fn has_non_obs_len_dirty_in_db(
        conn: &Connection,
        kind: DirtyTargetKind,
    ) -> Result<bool, StoreError> {
        let kind_str = kind.as_str();
        let base = format!("{DIRTY_ROW_PREFIX}{}:{kind_str}", kind_str.len());
        let lo_start = format!("{base}0");
        let obs_start = format!("{base}68:");
        let obs_end = format!("{base}68;");
        let hi_end = format!("{base}:");
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(\
                   SELECT 1 FROM object_rows WHERE row_id >= ?1 AND row_id < ?2 \
                   UNION ALL \
                   SELECT 1 FROM object_rows WHERE row_id >= ?3 AND row_id < ?4 \
                   LIMIT 1\
                 )",
                params![lo_start, obs_start, obs_end, hi_end],
                |row| row.get(0),
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
        Ok(exists)
    }

    fn page_obs_len_dirty_in_db(
        &self,
        conn: &Connection,
        kind: DirtyTargetKind,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, DirtyTarget)>, StoreError> {
        let kind_str = kind.as_str();
        let prefix = format!("{DIRTY_ROW_PREFIX}{}:{kind_str}68:", kind_str.len());
        let end = format!("{DIRTY_ROW_PREFIX}{}:{kind_str}68;", kind_str.len());
        let mut cursor_row = match after {
            Some(a) if a.len() == 68 => format!("{prefix}{a}:"),
            Some(a) => {
                // Non-68-byte cursor cannot occur for obs IDs; fall back to full range and filter.
                let _ = a;
                prefix.clone()
            }
            None => prefix.clone(),
        };
        let mut out = BTreeMap::<String, DirtyTarget>::new();
        let chunk = (limit.max(16) * 2).min(256) as i64;
        loop {
            let mut stmt = conn
                .prepare(
                    "SELECT row_id, payload_json FROM object_rows \
                     WHERE row_id >= ?1 AND row_id < ?2 ORDER BY row_id LIMIT ?3",
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut rows = stmt
                .query(params![cursor_row.as_str(), end.as_str(), chunk])
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut count = 0_i64;
            let mut last_row: Option<String> = None;
            while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                count += 1;
                let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                let json: String = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                last_row = Some(row_id.clone());
                let Some(key) = row_id.strip_prefix(DIRTY_ROW_PREFIX) else {
                    continue;
                };
                if let Some(None) = self.overlay.get(key) {
                    continue;
                }
                let target = decode_dirty_payload(&json)?;
                if target.target_kind == kind && after.is_none_or(|a| target.target_id.as_str() > a)
                {
                    out.entry(target.target_id.clone()).or_insert(target);
                }
            }
            if out.len() >= limit || count < chunk {
                break;
            }
            let Some(last) = last_row else {
                break;
            };
            cursor_row = format!("{last}\0");
        }
        Ok(out.into_iter().take(limit).collect())
    }

    /// Paginates deduplicated capture dirty candidates (`PhysicalNormalization` and
    /// `CaptureReconciliation`) strictly after `after` in exact `target_id` order.
    /// Returns `(target_id, chosen_dirty, has_physical)` where `CaptureReconciliation`
    /// supersedes `PhysicalNormalization` when both exist for the same target.
    pub(crate) fn capture_candidates_after(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Vec<(String, DirtyTarget, bool)> {
        if limit == 0 {
            return Vec::new();
        }
        let fast_db = self.backing.as_ref().and_then(|backing| {
            backing
                .with_conn(|conn| {
                    if after.is_some_and(|a| a.len() != 68)
                        || Self::has_non_obs_len_dirty_in_db(
                            conn,
                            DirtyTargetKind::PhysicalNormalization,
                        )?
                        || Self::has_non_obs_len_dirty_in_db(
                            conn,
                            DirtyTargetKind::CaptureReconciliation,
                        )?
                    {
                        return Ok(None);
                    }
                    let phys = self.page_obs_len_dirty_in_db(
                        conn,
                        DirtyTargetKind::PhysicalNormalization,
                        after,
                        limit,
                    )?;
                    let recon = self.page_obs_len_dirty_in_db(
                        conn,
                        DirtyTargetKind::CaptureReconciliation,
                        after,
                        limit,
                    )?;
                    Ok(Some((phys, recon)))
                })
                .ok()
                .flatten()
        });
        let mut merged = BTreeMap::<String, (DirtyTarget, bool)>::new();
        let merge_capture = |merged: &mut BTreeMap<String, (DirtyTarget, bool)>,
                             dirty: DirtyTarget| {
            let is_phys = dirty.target_kind == DirtyTargetKind::PhysicalNormalization;
            merged
                .entry(dirty.target_id.clone())
                .and_modify(|(cur, has_phys)| {
                    *has_phys |= is_phys;
                    if dirty.target_kind == DirtyTargetKind::CaptureReconciliation
                        && cur.target_kind == DirtyTargetKind::PhysicalNormalization
                    {
                        *cur = dirty.clone();
                    }
                })
                .or_insert((dirty, is_phys));
        };
        if let Some((phys, recon)) = fast_db {
            for (_, dirty) in phys {
                merge_capture(&mut merged, dirty);
            }
            for (_, dirty) in recon {
                merge_capture(&mut merged, dirty);
            }
            for ov in self.overlay.values().flatten() {
                let dirty = &ov.0;
                if matches!(
                    dirty.target_kind,
                    DirtyTargetKind::PhysicalNormalization | DirtyTargetKind::CaptureReconciliation
                ) && after.is_none_or(|a| dirty.target_id.as_str() > a)
                {
                    merge_capture(&mut merged, dirty.clone());
                }
            }
        } else {
            for kind in [
                DirtyTargetKind::PhysicalNormalization,
                DirtyTargetKind::CaptureReconciliation,
            ] {
                for (_, dirty, _) in self.for_kind(kind) {
                    if after.is_none_or(|a| dirty.target_id.as_str() > a) {
                        merge_capture(&mut merged, dirty);
                    }
                }
            }
        }
        merged
            .into_iter()
            .take(limit)
            .map(|(target_id, (dirty, has_phys))| (target_id, dirty, has_phys))
            .collect()
    }

    pub(crate) fn insert(
        &mut self,
        key: String,
        value: (DirtyTarget, u64),
    ) -> Option<(DirtyTarget, u64)> {
        self.overlay_by_target
            .entry(value.0.target_id.clone())
            .or_default()
            .insert(key.clone());
        self.overlay.insert(key, Some(value)).flatten()
    }

    fn delete_key(&mut self, key: &str, target_id: &str) {
        if let Some(keys) = self.overlay_by_target.get_mut(target_id) {
            keys.remove(key);
            if keys.is_empty() {
                self.overlay_by_target.remove(target_id);
            }
        }
        if self.backing.is_some() {
            self.overlay.insert(key.to_owned(), None);
        } else {
            self.overlay.remove(key);
        }
    }

    pub(crate) fn for_target_kind(
        &self,
        target_id: &str,
        kind: DirtyTargetKind,
    ) -> Vec<(String, DirtyTarget, u64)> {
        let mut merged = BTreeMap::<String, (DirtyTarget, u64)>::new();
        if let Some(backing) = &self.backing {
            let (start, end) = dirty_target_prefix_bounds(kind, target_id);
            let _ = backing.with_conn(|conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                         WHERE row_id >= ?1 AND row_id < ?2 ORDER BY row_id",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![start, end])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let json: String = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                    let seq_blob: Vec<u8> = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                    if let Some(key) = row_id.strip_prefix(DIRTY_ROW_PREFIX) {
                        let target = decode_dirty_payload(&json)?;
                        let seq = seq_from_blob(&seq_blob)?;
                        if target.target_kind == kind && target.target_id == target_id {
                            merged.insert(key.to_owned(), (target, seq));
                        }
                    }
                }
                Ok(())
            });
        }
        for key in merged.keys().cloned().collect::<Vec<_>>() {
            if let Some(ov) = self.overlay.get(&key) {
                match ov {
                    Some((target, seq))
                        if target.target_kind == kind && target.target_id == target_id =>
                    {
                        merged.insert(key, (target.clone(), *seq));
                    }
                    _ => {
                        merged.remove(&key);
                    }
                }
            }
        }
        if let Some(keys) = self.overlay_by_target.get(target_id) {
            for key in keys {
                if let Some(Some((target, seq))) = self.overlay.get(key)
                    && target.target_kind == kind
                {
                    merged.insert(key.clone(), (target.clone(), *seq));
                }
            }
        }
        merged
            .into_iter()
            .map(|(key, (target, seq))| (key, target, seq))
            .collect()
    }

    pub(crate) fn for_target(&self, target_id: &str) -> Vec<(String, DirtyTarget, u64)> {
        let mut results = Vec::new();
        for kind in ALL_DIRTY_KINDS {
            results.extend(self.for_target_kind(target_id, kind));
        }
        results.sort_by(|left, right| left.0.cmp(&right.0));
        results
    }

    pub(crate) fn remove_for_target_kind(
        &mut self,
        target_id: &str,
        kind: DirtyTargetKind,
    ) -> Vec<String> {
        let matches = self.for_target_kind(target_id, kind);
        let mut removed_row_ids = Vec::with_capacity(matches.len());
        for (key, _, _) in matches {
            self.delete_key(&key, target_id);
            removed_row_ids.push(format!("{DIRTY_ROW_PREFIX}{key}"));
        }
        removed_row_ids
    }

    pub(crate) fn retain_matching(&mut self, predicate: impl Fn(&DirtyTarget) -> bool) {
        let to_remove = self
            .entries()
            .into_iter()
            .filter(|(_, (target, _))| !predicate(target))
            .map(|(key, (target, _))| (key, target.target_id))
            .collect::<Vec<_>>();
        for (key, target_id) in to_remove {
            self.delete_key(&key, &target_id);
        }
    }

    pub(crate) fn entries(&self) -> Vec<(String, (DirtyTarget, u64))> {
        let mut merged = self.scan_db_range(DIRTY_ROW_PREFIX, DIRTY_ROW_END, None);
        for (key, ov) in &self.overlay {
            match ov {
                Some((target, seq)) => {
                    merged.insert(key.clone(), (target.clone(), *seq));
                }
                None => {
                    merged.remove(key);
                }
            }
        }
        merged.into_iter().collect()
    }

    pub(crate) fn values(&self) -> Vec<(DirtyTarget, u64)> {
        self.entries().into_iter().map(|(_, val)| val).collect()
    }
}
