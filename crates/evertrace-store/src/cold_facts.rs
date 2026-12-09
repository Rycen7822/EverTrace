use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fs,
    hash::Hash,
    os::unix::fs::MetadataExt as _,
    path::PathBuf,
    str::FromStr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use evertrace_domain::{
    evidence::{
        EvidenceSurface, ObservationRole, SourceInstanceId, SourceObservation, SourceReceipt,
        SourceRevision,
    },
    ids::{RepositoryId, SourceObservationId, SourceReceiptId, TaskId, WorktreeId},
    revision::RevisionId,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params, params_from_iter};
use serde::Deserialize;

use crate::{
    command::{DirtyTarget, DirtyTargetKind, StoreError},
    payload_codec::{decode_payload_value, register_payload_functions},
};

const COLD_READ_BUSY_TIMEOUT: Duration = Duration::from_millis(2000);
const COLD_SCAN_CHUNK_SIZE: i64 = 256;
const COLD_IN_CHUNK_SIZE: usize = 500;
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

type SessionEpisodesCacheKey = (String, u64, u64);
type SessionEpisodesCacheVal = Arc<SessionEpisodesCacheEntry>;
type ArchiveScopesCacheKey = (String, Option<u64>, Option<u64>, u64);
type ArchiveScopesCacheVal = (u64, Vec<ReceiptScopeEntry>);
type SegReceiptsCacheKey = String;

const MAX_SEG_RECEIPTS_CACHE_SESSIONS: usize = 32;
const MAX_SEG_RECEIPTS_CACHE_TOTAL: usize = 131_072;
const MAX_SESSION_EPISODES_CACHE_SESSIONS: usize = 2;
const MAX_SESSION_EPISODES_CACHE_RECEIPTS: usize = 80_000;
const MAX_SOURCE_RANGE_BOUNDS_ENTRIES: usize = 4_096;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct SourceRangeBounds {
    pub(crate) sequence_origin: Option<u64>,
    pub(crate) close_watermark: Option<u64>,
    pub(crate) last_sequence: Option<u64>,
}

impl SourceRangeBounds {
    pub(crate) fn fold(
        &mut self,
        sequence: u64,
        sequence_origin: Option<u64>,
        close_watermark: Option<u64>,
    ) {
        if let Some(origin) = sequence_origin {
            self.sequence_origin =
                Some(self.sequence_origin.map_or(origin, |prev| prev.min(origin)));
        }
        if let Some(close) = close_watermark {
            self.close_watermark = Some(self.close_watermark.map_or(close, |prev| prev.max(close)));
        }
        self.last_sequence = Some(
            self.last_sequence
                .map_or(sequence, |prev| prev.max(sequence)),
        );
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EpisodeObsAuth {
    pub missing_any: bool,
    pub source_instances: BTreeSet<String>,
}

pub(crate) struct SessionEpisodesScopeEntry {
    pub(crate) source_instance_id: Arc<SourceInstanceId>,
    pub(crate) repository_instance_id: Option<RepositoryId>,
    pub(crate) task_id: Option<TaskId>,
    pub(crate) worktree_instance_id: Option<WorktreeId>,
    pub(crate) first_receipt_id: SourceReceiptId,
    pub(crate) first_source_session_ref: Arc<str>,
    pub(crate) first_seq: u64,
}

pub(crate) struct SessionEpisodesCacheEntry {
    pub(crate) receipts: Vec<SessionReceiptSummary>,
    pub(crate) by_obs: Vec<(SourceObservationId, u32)>,
    pub(crate) known_sources: Vec<Arc<SourceInstanceId>>,
    pub(crate) scopes: Vec<SessionEpisodesScopeEntry>,
    pub(crate) eligible_by_stream: BTreeMap<(Arc<SourceInstanceId>, Arc<SourceRevision>), Vec<u32>>,
}

impl SessionEpisodesCacheEntry {
    pub(crate) fn from_receipts(mut receipts: Vec<SessionReceiptSummary>) -> Self {
        receipts.shrink_to_fit();
        let mut by_obs = Vec::with_capacity(receipts.len());
        let mut known_sources_set: HashSet<Arc<SourceInstanceId>> = HashSet::new();
        let mut known_sources = Vec::new();
        let mut seen_scopes: HashSet<(
            Arc<SourceInstanceId>,
            Option<RepositoryId>,
            Option<TaskId>,
            Option<WorktreeId>,
        )> = HashSet::new();
        let mut scopes = Vec::new();
        let mut eligible_by_stream: BTreeMap<
            (Arc<SourceInstanceId>, Arc<SourceRevision>),
            Vec<u32>,
        > = BTreeMap::new();
        for (idx, receipt) in receipts.iter().enumerate() {
            let idx_u32 = idx as u32;
            by_obs.push((receipt.source_observation_id, idx_u32));
            if known_sources_set.insert(Arc::clone(&receipt.source_instance_id)) {
                known_sources.push(Arc::clone(&receipt.source_instance_id));
            }
            let scope_key = (
                Arc::clone(&receipt.source_instance_id),
                receipt.repository_instance_id,
                receipt.task_id,
                receipt.worktree_instance_id,
            );
            if seen_scopes.insert(scope_key) {
                scopes.push(SessionEpisodesScopeEntry {
                    source_instance_id: Arc::clone(&receipt.source_instance_id),
                    repository_instance_id: receipt.repository_instance_id,
                    task_id: receipt.task_id,
                    worktree_instance_id: receipt.worktree_instance_id,
                    first_receipt_id: receipt.source_receipt_id,
                    first_source_session_ref: Arc::clone(&receipt.source_session_ref),
                    first_seq: receipt.seq,
                });
            }
            if receipt.task_id.is_none()
                && !receipt.has_unsupported_classification
                && receipt.repository_instance_id.is_some()
                && receipt.worktree_instance_id.is_some()
                && !matches!(
                    receipt.observation_role,
                    ObservationRole::StateProbe | ObservationRole::Lifecycle
                )
            {
                eligible_by_stream
                    .entry((
                        Arc::clone(&receipt.source_instance_id),
                        Arc::clone(&receipt.source_revision),
                    ))
                    .or_default()
                    .push(idx_u32);
            }
        }
        by_obs.sort_unstable_by_key(|&(obs_id, _)| obs_id);
        for indices in eligible_by_stream.values_mut() {
            indices.sort_unstable_by_key(|&idx| receipts[idx as usize].source_sequence);
            indices.shrink_to_fit();
        }
        Self {
            receipts,
            by_obs,
            known_sources,
            scopes,
            eligible_by_stream,
        }
    }

    pub(crate) fn find_by_obs(
        &self,
        obs_id: SourceObservationId,
    ) -> Option<&SessionReceiptSummary> {
        let pos = self
            .by_obs
            .binary_search_by_key(&obs_id, |&(id, _)| id)
            .ok()?;
        self.receipts.get(self.by_obs[pos].1 as usize)
    }

    pub(crate) fn find_by_id(&self, rec_id: SourceReceiptId) -> Option<&SessionReceiptSummary> {
        let pos = self
            .receipts
            .binary_search_by_key(&rec_id, |r| r.source_receipt_id)
            .ok()?;
        self.receipts.get(pos)
    }
}

#[derive(Default)]
struct ReceiptSummaryInterner {
    instances: HashMap<String, Arc<SourceInstanceId>>,
    sessions: HashMap<String, Arc<str>>,
    revisions: HashMap<String, Arc<SourceRevision>>,
}

impl ReceiptSummaryInterner {
    fn intern_arc<T>(map: &mut HashMap<String, Arc<T>>, key: &str, value: T) -> Arc<T> {
        if let Some(existing) = map.get(key) {
            return Arc::clone(existing);
        }
        let arc = Arc::new(value);
        map.insert(key.to_owned(), Arc::clone(&arc));
        arc
    }

    fn intern_instance(&mut self, value: SourceInstanceId) -> Arc<SourceInstanceId> {
        let key = value.as_str().to_owned();
        Self::intern_arc(&mut self.instances, &key, value)
    }

    fn intern_session(&mut self, value: String) -> Arc<str> {
        if let Some(existing) = self.sessions.get(value.as_str()) {
            return Arc::clone(existing);
        }
        let arc: Arc<str> = Arc::from(value.as_str());
        self.sessions.insert(value, Arc::clone(&arc));
        arc
    }

    fn intern_revision(&mut self, value: SourceRevision) -> Arc<SourceRevision> {
        let key = value.as_str().to_owned();
        Self::intern_arc(&mut self.revisions, &key, value)
    }
}

struct SegReceiptsCacheVal {
    max_db_seq: u64,
    interner: ReceiptSummaryInterner,
    receipts: Arc<Vec<SessionReceiptSummary>>,
}

#[derive(Default)]
struct IdleSummaryDbCache {
    max_db_seq: u64,
    initialized: bool,
    summary: SourceReceiptIdleSummary,
    obs_times: Vec<(SourceObservationId, i64)>,
}

impl IdleSummaryDbCache {
    fn fold_summary(
        summary: &mut SourceReceiptIdleSummary,
        repo: Option<RepositoryId>,
        wt: Option<WorktreeId>,
        recorded_at_us: i64,
        is_msg: bool,
    ) {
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
        if is_msg && let (Some(r), Some(w)) = (repo, wt) {
            summary.source_scopes.insert((r, w));
        }
    }

    fn compact_obs_times(pairs: &mut Vec<(SourceObservationId, i64)>) {
        if pairs.len() <= 1 {
            return;
        }
        pairs.sort_unstable_by_key(|&(id, _)| id);
        let mut write = 0_usize;
        for read in 1..pairs.len() {
            if pairs[write].0 == pairs[read].0 {
                pairs[write].1 = pairs[write].1.max(pairs[read].1);
            } else {
                write += 1;
                pairs[write] = pairs[read];
            }
        }
        pairs.truncate(write + 1);
    }

    fn merge_obs_times(&mut self, mut added: Vec<(SourceObservationId, i64)>) {
        if added.is_empty() {
            return;
        }
        if self.obs_times.is_empty() {
            Self::compact_obs_times(&mut added);
            added.shrink_to_fit();
            self.obs_times = added;
            return;
        }
        Self::compact_obs_times(&mut added);
        let mut extra = Vec::new();
        for (obs_id, ts) in added {
            match self.obs_times.binary_search_by_key(&obs_id, |&(id, _)| id) {
                Ok(pos) => self.obs_times[pos].1 = self.obs_times[pos].1.max(ts),
                Err(_) => extra.push((obs_id, ts)),
            }
        }
        if !extra.is_empty() {
            self.obs_times.extend(extra);
            self.obs_times.sort_unstable_by_key(|&(id, _)| id);
        }
    }

    fn fill_wanted_obs_times(
        &self,
        wanted: &BTreeSet<SourceObservationId>,
        out: &mut BTreeMap<SourceObservationId, i64>,
    ) {
        if wanted.is_empty() || self.obs_times.is_empty() {
            return;
        }
        if wanted.len().saturating_mul(16) < self.obs_times.len() {
            for &obs_id in wanted {
                if let Ok(pos) = self.obs_times.binary_search_by_key(&obs_id, |&(id, _)| id) {
                    out.insert(obs_id, self.obs_times[pos].1);
                }
            }
            return;
        }
        let mut idx = 0_usize;
        let len = self.obs_times.len();
        for &obs_id in wanted {
            while idx < len && self.obs_times[idx].0 < obs_id {
                idx += 1;
            }
            if idx == len {
                break;
            }
            if self.obs_times[idx].0 == obs_id {
                out.insert(obs_id, self.obs_times[idx].1);
                idx += 1;
            }
        }
    }
}

struct WeightedLruInner<K, V> {
    entries: VecDeque<(K, usize, V)>,
    total_weight: usize,
}

struct WeightedLru<K, V> {
    max_entries: usize,
    max_total_weight: usize,
    inner: Mutex<WeightedLruInner<K, V>>,
}

impl<K: PartialEq, V: Clone> WeightedLru<K, V> {
    fn new(max_entries: usize, max_total_weight: usize) -> Self {
        Self {
            max_entries,
            max_total_weight,
            inner: Mutex::new(WeightedLruInner {
                entries: VecDeque::new(),
                total_weight: 0,
            }),
        }
    }

    fn clear(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.entries.clear();
            inner.total_weight = 0;
        }
    }

    fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        let mut inner = self.inner.lock().ok()?;
        let pos = inner
            .entries
            .iter()
            .position(|(k, _, _)| k.borrow() == key)?;
        let entry = inner.entries.remove(pos)?;
        let val = entry.2.clone();
        inner.entries.push_front(entry);
        Some(val)
    }

    fn remove_locked<Q>(inner: &mut WeightedLruInner<K, V>, key: &Q)
    where
        K: std::borrow::Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        if let Some(pos) = inner.entries.iter().position(|(k, _, _)| k.borrow() == key)
            && let Some((_, weight, _)) = inner.entries.remove(pos)
        {
            inner.total_weight = inner.total_weight.saturating_sub(weight);
        }
    }

    fn trim_locked(&self, inner: &mut WeightedLruInner<K, V>) {
        while inner.entries.len() > self.max_entries || inner.total_weight > self.max_total_weight {
            let Some((_, weight, _)) = inner.entries.pop_back() else {
                inner.total_weight = 0;
                break;
            };
            inner.total_weight = inner.total_weight.saturating_sub(weight);
        }
    }

    fn update_weight<Q>(&self, key: &Q, new_weight: usize)
    where
        K: std::borrow::Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        if let Ok(mut inner) = self.inner.lock() {
            if new_weight > self.max_total_weight {
                Self::remove_locked(&mut inner, key);
                return;
            }
            if let Some((_, old_weight, _)) =
                inner.entries.iter_mut().find(|(k, _, _)| k.borrow() == key)
            {
                let prev = *old_weight;
                *old_weight = new_weight;
                inner.total_weight = inner
                    .total_weight
                    .saturating_sub(prev)
                    .saturating_add(new_weight);
                self.trim_locked(&mut inner);
            }
        }
    }

    fn put(&self, key: K, weight: usize, value: V) {
        self.put_inner(key, weight, value, None);
    }

    fn put_if_epoch(
        &self,
        key: K,
        weight: usize,
        value: V,
        cache_epoch: &AtomicU64,
        expected_epoch: u64,
    ) {
        self.put_inner(key, weight, value, Some((cache_epoch, expected_epoch)));
    }

    fn put_inner(&self, key: K, weight: usize, value: V, epoch_guard: Option<(&AtomicU64, u64)>) {
        if weight > self.max_total_weight {
            return;
        }
        if let Ok(mut inner) = self.inner.lock()
            && epoch_guard.is_none_or(|(epoch, expected)| epoch.load(Ordering::Acquire) == expected)
        {
            Self::remove_locked(&mut inner, &key);
            inner.entries.push_front((key, weight, value));
            inner.total_weight = inner.total_weight.saturating_add(weight);
            self.trim_locked(&mut inner);
        }
    }
}

type SegReceiptsCache = WeightedLru<SegReceiptsCacheKey, Arc<Mutex<SegReceiptsCacheVal>>>;

/// Lazy read-only WAL connection shared by offloaded cold fact maps in `StoreState`.
/// Keeps RAM $O(\text{working set})$ while preserving single-writer WAL visibility and
/// closing cleanly before backup WAL truncation checkpoints.
pub(crate) struct ColdBacking {
    db_path: PathBuf,
    file_identity: (u64, u64),
    conn: Mutex<Option<Connection>>,
    cache_epoch: AtomicU64,
    session_episodes_cache: WeightedLru<SessionEpisodesCacheKey, SessionEpisodesCacheVal>,
    archive_scopes_cache: WeightedLru<ArchiveScopesCacheKey, ArchiveScopesCacheVal>,
    seg_receipts_cache: SegReceiptsCache,
    idle_summary_cache: Mutex<Option<IdleSummaryDbCache>>,
    distinct_sessions_cache: Mutex<Option<(u64, u64, Vec<String>)>>,
    source_range_bounds_cache: Mutex<HashMap<String, (u64, SourceRangeBounds)>>,
    episode_obs_auth_cache: WeightedLru<RevisionId, EpisodeObsAuth>,
}

impl ColdBacking {
    pub(crate) fn new(db_path: PathBuf, file_identity: (u64, u64)) -> Arc<Self> {
        Arc::new(Self {
            db_path,
            file_identity,
            conn: Mutex::new(None),
            cache_epoch: AtomicU64::new(0),
            session_episodes_cache: WeightedLru::new(
                MAX_SESSION_EPISODES_CACHE_SESSIONS,
                MAX_SESSION_EPISODES_CACHE_RECEIPTS,
            ),
            archive_scopes_cache: WeightedLru::new(16, 16),
            seg_receipts_cache: SegReceiptsCache::new(
                MAX_SEG_RECEIPTS_CACHE_SESSIONS,
                MAX_SEG_RECEIPTS_CACHE_TOTAL,
            ),
            idle_summary_cache: Mutex::new(None),
            distinct_sessions_cache: Mutex::new(None),
            source_range_bounds_cache: Mutex::new(HashMap::new()),
            episode_obs_auth_cache: WeightedLru::new(256, 256),
        })
    }

    pub(crate) fn invalidate_scan_caches(&self) {
        self.cache_epoch.fetch_add(1, Ordering::SeqCst);
        self.session_episodes_cache.clear();
        self.archive_scopes_cache.clear();
        self.seg_receipts_cache.clear();
        self.episode_obs_auth_cache.clear();
        if let Ok(mut guard) = self.idle_summary_cache.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.distinct_sessions_cache.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.source_range_bounds_cache.lock() {
            guard.clear();
        }
    }

    pub(crate) fn cache_epoch(&self) -> u64 {
        self.cache_epoch.load(Ordering::SeqCst)
    }

    pub(crate) fn get_cached_episode_obs_auth(
        &self,
        rev_id: &RevisionId,
    ) -> Option<EpisodeObsAuth> {
        self.episode_obs_auth_cache.get(rev_id)
    }

    pub(crate) fn put_cached_episode_obs_auth(
        &self,
        rev_id: RevisionId,
        auth: EpisodeObsAuth,
        expected_epoch: u64,
    ) {
        self.episode_obs_auth_cache.put_if_epoch(
            rev_id,
            1,
            auth,
            &self.cache_epoch,
            expected_epoch,
        );
    }

    fn cache_source_range_bounds(
        &self,
        expected_epoch: u64,
        max_seq: u64,
        entries: HashMap<String, SourceRangeBounds>,
        ensure_key: Option<(&str, SourceRangeBounds)>,
    ) {
        if entries.is_empty() && ensure_key.is_none() {
            return;
        }
        if self.cache_epoch.load(Ordering::SeqCst) == expected_epoch
            && let Ok(mut guard) = self.source_range_bounds_cache.lock()
        {
            let added = entries
                .len()
                .saturating_add(usize::from(ensure_key.is_some()));
            if guard.len().saturating_add(added) > MAX_SOURCE_RANGE_BOUNDS_ENTRIES {
                guard.clear();
            }
            for (key, value) in entries {
                guard.insert(key, (max_seq, value));
            }
            if let Some((key, value)) = ensure_key {
                guard.entry(key.to_owned()).or_insert((max_seq, value));
            }
        }
    }

    pub(crate) fn note_source_receipt_bounds(
        &self,
        source_ref: &str,
        receipt: &SourceReceipt,
        seq: u64,
    ) {
        if let Ok(mut guard) = self.source_range_bounds_cache.lock()
            && let Some((max_seq, bounds)) = guard.get_mut(source_ref)
        {
            *max_seq = (*max_seq).max(seq);
            bounds.fold(
                receipt.source_sequence,
                receipt.source_sequence_origin,
                receipt.close_watermark,
            );
        }
    }

    pub(crate) fn close_connection(&self) {
        if let Ok(mut guard) = self.conn.lock() {
            guard.take();
        }
        self.invalidate_scan_caches();
    }

    pub(crate) fn get_cached_session_episodes(
        &self,
        key: &SessionEpisodesCacheKey,
    ) -> Option<SessionEpisodesCacheVal> {
        self.session_episodes_cache.get(key)
    }

    pub(crate) fn put_cached_session_episodes(
        &self,
        key: SessionEpisodesCacheKey,
        receipt_count: usize,
        value: SessionEpisodesCacheVal,
    ) {
        self.session_episodes_cache.put(key, receipt_count, value);
    }

    pub(crate) fn get_cached_archive_scopes(
        &self,
        key: &ArchiveScopesCacheKey,
    ) -> Option<ArchiveScopesCacheVal> {
        self.archive_scopes_cache.get(key)
    }

    pub(crate) fn put_cached_archive_scopes(
        &self,
        key: ArchiveScopesCacheKey,
        value: ArchiveScopesCacheVal,
    ) {
        self.archive_scopes_cache.put(key, 1, value);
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
            conn.set_prepared_statement_cache_capacity(64);
            conn.execute_batch(
                "PRAGMA query_only = ON; PRAGMA cache_size = -8192; \
                 PRAGMA mmap_size = 0; PRAGMA temp_store = MEMORY;",
            )
            .map_err(|_| StoreError::Io)?;
            register_payload_functions(&conn)?;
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

    pub(crate) fn backing(&self) -> Option<&Arc<ColdBacking>> {
        self.backing.as_ref()
    }

    pub(crate) fn has_empty_overlay(&self) -> bool {
        self.overlay.is_empty()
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
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT payload_json, source_event_seq FROM object_rows WHERE row_id = ?1",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let row: Option<(String, Vec<u8>)> = stmt
                    .query_row(params![row_id], |row| {
                        let json = decode_payload_value(
                            row.get_ref(0).map_err(|_| rusqlite::Error::InvalidQuery)?,
                        )
                        .map_err(|_| rusqlite::Error::InvalidQuery)?;
                        Ok((json, row.get(1)?))
                    })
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

    pub(crate) fn get_many(
        &self,
        keys: &[V::Key],
    ) -> Result<BTreeMap<V::Key, (Arc<V>, u64)>, StoreError> {
        let mut out = BTreeMap::new();
        if keys.is_empty() {
            return Ok(out);
        }
        let mut pending = Vec::new();
        let mut seen = BTreeSet::new();
        for &key in keys {
            if !seen.insert(key) {
                continue;
            }
            if let Some(entry) = self.overlay.get(&key) {
                if let Some((val, seq)) = entry {
                    out.insert(key, (Arc::clone(val), *seq));
                }
            } else if self.backing.is_some() {
                pending.push(V::row_id(key));
            }
        }
        if pending.is_empty() {
            return Ok(out);
        }
        let Some(backing) = self.backing.as_ref() else {
            return Ok(out);
        };
        pending.sort_unstable();
        let never_cancel = AtomicBool::new(false);
        let far_deadline = Instant::now() + Duration::from_secs(60);
        backing.with_conn(|conn| {
            query_object_rows_in_chunks(
                conn,
                "row_id, payload_json, source_event_seq",
                &pending,
                &never_cancel,
                far_deadline,
                |row| {
                    let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let Some(key) = V::parse_row_id(&row_id) else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    let json = decode_payload_value(
                        row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?,
                    )?;
                    let seq_blob: Vec<u8> = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                    let value = V::decode_payload(&json)?;
                    let seq = seq_from_blob(&seq_blob)?;
                    out.insert(key, (Arc::new(value), seq));
                    Ok(true)
                },
            )?;
            Ok(())
        })?;
        Ok(out)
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
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM object_rows WHERE row_id = ?1 LIMIT 1)",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let exists: bool = stmt
                    .query_row(params![row_id], |row| row.get(0))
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
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT EXISTS(SELECT 1 FROM object_rows \
                             WHERE row_id >= ?1 AND row_id < ?2 LIMIT 1)",
                        )
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    let exists: bool = stmt
                        .query_row(params![V::ROW_ID_PREFIX, V::ROW_ID_END], |row| row.get(0))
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
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT COUNT(*) FROM object_rows WHERE row_id >= ?1 AND row_id < ?2",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let count: i64 = stmt
                    .query_row(params![V::ROW_ID_PREFIX, V::ROW_ID_END], |row| row.get(0))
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
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM object_rows WHERE row_id = ?1 LIMIT 1)",
                )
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
                    .prepare_cached(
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

    /// Batched existence check over primary-key `row_id`s (merged with overlay) without reading
    /// or decompressing `payload_json`. Returns `Ok(None)` when `deadline` is exceeded.
    pub(crate) fn existing_keys(
        &self,
        keys: impl IntoIterator<Item = V::Key>,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Option<HashSet<V::Key>>, StoreError>
    where
        V::Key: Hash,
    {
        let mut found = HashSet::new();
        let mut seen = HashSet::new();
        let mut pending = Vec::new();
        for key in keys {
            if !seen.insert(key) {
                continue;
            }
            match self.overlay.get(&key) {
                Some(Some(_)) => {
                    found.insert(key);
                }
                Some(None) => {}
                None => pending.push(V::row_id(key)),
            }
        }
        if pending.is_empty() {
            return Ok(Some(found));
        }
        let Some(backing) = &self.backing else {
            return Ok(Some(found));
        };
        pending.sort_unstable();
        let completed = backing.with_conn(|conn| {
            query_object_rows_in_chunks(conn, "row_id", &pending, cancelled, deadline, |row| {
                let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                if let Some(id) = V::parse_row_id(&row_id) {
                    found.insert(id);
                }
                Ok(true)
            })
        })?;
        Ok(completed.then_some(found))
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

/// Slim metadata view of a `SourceReceipt` shared by session-episode timeline reads and
/// session segmentation without allocating unused fields (redaction spans, CAS refs, manifest strings,
/// inline previews, etc.). Repeated session strings are interned via `Arc`.
#[derive(Clone, Debug)]
pub struct SessionReceiptSummary {
    pub source_receipt_id: SourceReceiptId,
    pub source_observation_id: SourceObservationId,
    pub source_instance_id: Arc<SourceInstanceId>,
    pub source_session_ref: Arc<str>,
    pub source_revision: Arc<SourceRevision>,
    pub source_sequence: u64,
    pub observation_role: ObservationRole,
    pub has_unsupported_classification: bool,
    pub has_final_marker: bool,
    pub task_id: Option<TaskId>,
    pub repository_instance_id: Option<RepositoryId>,
    pub worktree_instance_id: Option<WorktreeId>,
    pub event_time_us: i64,
    pub recorded_at_us: i64,
    pub seq: u64,
}

impl SessionReceiptSummary {
    fn from_receipt_parts(
        receipt: &SourceReceipt,
        seq: u64,
        source_instance_id: Arc<SourceInstanceId>,
        source_session_ref: Arc<str>,
        source_revision: Arc<SourceRevision>,
    ) -> Self {
        let has_final_marker = receipt.close_watermark.is_some()
            || receipt.lifecycle.as_ref().is_some_and(|lifecycle| {
                lifecycle.terminal_event_ref.is_some()
                    || lifecycle.terminal_kind.is_some()
                    || lifecycle.source_close_ref.is_some()
                    || lifecycle.parent_session_end_ref.is_some()
                    || lifecycle.host_final_return
            });
        Self {
            source_receipt_id: receipt.source_receipt_id,
            source_observation_id: receipt.source_observation_id,
            source_instance_id,
            source_session_ref,
            source_revision,
            source_sequence: receipt.source_sequence,
            observation_role: receipt.observation_role,
            has_unsupported_classification: receipt.unsupported_record_classification.is_some(),
            has_final_marker,
            task_id: receipt.task_id,
            repository_instance_id: receipt.repository_instance_id,
            worktree_instance_id: receipt.worktree_instance_id,
            event_time_us: receipt.event_time_us,
            recorded_at_us: receipt.recorded_at_us,
            seq,
        }
    }

    pub fn from_receipt(receipt: &SourceReceipt, seq: u64) -> Self {
        Self::from_receipt_parts(
            receipt,
            seq,
            Arc::new(receipt.source_instance_id.clone()),
            Arc::from(receipt.source_session_ref.as_str()),
            Arc::new(receipt.source_revision.clone()),
        )
    }

    fn from_receipt_interned(
        receipt: &SourceReceipt,
        seq: u64,
        interner: &mut ReceiptSummaryInterner,
    ) -> Self {
        Self::from_receipt_parts(
            receipt,
            seq,
            interner.intern_instance(receipt.source_instance_id.clone()),
            interner.intern_session(receipt.source_session_ref.clone()),
            interner.intern_revision(receipt.source_revision.clone()),
        )
    }
}

fn parse_session_receipt_summary(
    json: &str,
    seq: u64,
    interner: &mut ReceiptSummaryInterner,
) -> Result<(SessionReceiptSummary, bool, Option<u64>, Option<u64>), StoreError> {
    #[derive(Deserialize)]
    struct RawLifecycleMarker {
        #[serde(default)]
        terminal_event_ref: Option<serde::de::IgnoredAny>,
        #[serde(default)]
        terminal_kind: Option<serde::de::IgnoredAny>,
        #[serde(default)]
        source_close_ref: Option<serde::de::IgnoredAny>,
        #[serde(default)]
        parent_session_end_ref: Option<serde::de::IgnoredAny>,
        #[serde(default)]
        host_final_return: bool,
    }
    #[derive(Deserialize)]
    struct RawSummary {
        source_receipt_id: SourceReceiptId,
        source_observation_id: SourceObservationId,
        source_instance_id: SourceInstanceId,
        source_session_ref: String,
        source_revision: SourceRevision,
        source_sequence: u64,
        #[serde(default)]
        source_sequence_origin: Option<u64>,
        observation_role: ObservationRole,
        #[serde(default)]
        unsupported_record_classification: Option<serde::de::IgnoredAny>,
        #[serde(default)]
        close_watermark: Option<u64>,
        #[serde(default)]
        lifecycle: Option<RawLifecycleMarker>,
        #[serde(default)]
        task_id: Option<TaskId>,
        #[serde(default)]
        repository_instance_id: Option<RepositoryId>,
        #[serde(default)]
        worktree_instance_id: Option<WorktreeId>,
        event_time_us: i64,
        recorded_at_us: i64,
    }
    #[derive(Deserialize)]
    struct Envelope {
        kind: String,
        value: RawSummary,
    }

    let parsed: Envelope = serde_json::from_str(json).map_err(|_| StoreError::StoreCorrupt)?;
    if parsed.kind != SourceReceipt::PAYLOAD_KIND {
        return Err(StoreError::StoreCorrupt);
    }
    let v = parsed.value;
    let has_close_or_lifecycle = v.close_watermark.is_some() || v.lifecycle.is_some();
    let has_final_marker = v.close_watermark.is_some()
        || v.lifecycle.as_ref().is_some_and(|l| {
            l.terminal_event_ref.is_some()
                || l.terminal_kind.is_some()
                || l.source_close_ref.is_some()
                || l.parent_session_end_ref.is_some()
                || l.host_final_return
        });
    Ok((
        SessionReceiptSummary {
            source_receipt_id: v.source_receipt_id,
            source_observation_id: v.source_observation_id,
            source_instance_id: interner.intern_instance(v.source_instance_id),
            source_session_ref: interner.intern_session(v.source_session_ref),
            source_revision: interner.intern_revision(v.source_revision),
            source_sequence: v.source_sequence,
            observation_role: v.observation_role,
            has_unsupported_classification: v.unsupported_record_classification.is_some(),
            has_final_marker,
            task_id: v.task_id,
            repository_instance_id: v.repository_instance_id,
            worktree_instance_id: v.worktree_instance_id,
            event_time_us: v.event_time_us,
            recorded_at_us: v.recorded_at_us,
            seq,
        },
        has_close_or_lifecycle,
        v.source_sequence_origin,
        v.close_watermark,
    ))
}

fn apply_summary_deltas(
    receipts: &mut Vec<SessionReceiptSummary>,
    deltas: Vec<(SourceReceiptId, Option<SessionReceiptSummary>)>,
) {
    let mut needs_sort = false;
    let mut removed_any = false;
    let mut removed_ids = HashSet::new();
    for (id, change) in deltas {
        match change {
            Some(summary) => match receipts.binary_search_by_key(&id, |r| r.source_receipt_id) {
                Ok(pos) => receipts[pos] = summary,
                Err(_) => {
                    receipts.push(summary);
                    needs_sort = true;
                }
            },
            None => {
                removed_ids.insert(id);
                removed_any = true;
            }
        }
    }
    if removed_any {
        receipts.retain(|r| !removed_ids.contains(&r.source_receipt_id));
    }
    if needs_sort {
        receipts.sort_by_key(|r| r.source_receipt_id);
        receipts.dedup_by_key(|r| r.source_receipt_id);
    }
}

#[derive(Clone)]
pub(crate) struct ReceiptScopeEntry {
    pub(crate) repository_id: Option<RepositoryId>,
    pub(crate) task_id: Option<TaskId>,
    pub(crate) worktree_id: Option<WorktreeId>,
    pub(crate) receipt_id: SourceReceiptId,
    pub(crate) session_id: Option<String>,
    pub(crate) seq: u64,
}

pub(crate) enum DistinctReceiptScopes {
    Ready {
        matched_count: u64,
        scopes: Vec<ReceiptScopeEntry>,
    },
    TooLarge,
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
                    .prepare_cached(
                        "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                         WHERE object_kind = 'source_receipt' AND session_id = ?1",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![session_id])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let json = decode_payload_value(
                        row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?,
                    )?;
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

    /// Slim indexed lookup of all `source_receipt` rows for `session_id` tailored to
    /// `session_episodes_metadata` (skips full `SourceReceipt` deserialization and SQL `ORDER BY`).
    pub(crate) fn for_session_episode_summary(
        &self,
        session_id: &str,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Option<Vec<SessionReceiptSummary>>, StoreError> {
        let mut interner = ReceiptSummaryInterner::default();
        let mut merged = Vec::<SessionReceiptSummary>::new();
        if let Some(backing) = &self.backing {
            let mut timed_out = false;
            backing.with_conn(|conn| {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                         WHERE object_kind = 'source_receipt' AND session_id = ?1",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![session_id])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut idx = 0_usize;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    if idx % 256 == 0 {
                        if cancelled.load(Ordering::SeqCst) {
                            return Err(StoreError::Io);
                        }
                        if Instant::now() >= deadline {
                            timed_out = true;
                            return Ok(());
                        }
                    }
                    idx += 1;
                    let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let json = decode_payload_value(
                        row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?,
                    )?;
                    let seq_blob: Vec<u8> = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                    if SourceReceipt::parse_row_id(&row_id).is_none() {
                        continue;
                    }
                    let seq = seq_from_blob(&seq_blob)?;
                    let (summary, _, _, _) =
                        parse_session_receipt_summary(&json, seq, &mut interner)?;
                    merged.push(summary);
                }
                Ok(())
            })?;
            if timed_out {
                return Ok(None);
            }
            merged.sort_unstable_by_key(|r| r.source_receipt_id);
        }
        if !self.overlay.is_empty() {
            let mut deltas = Vec::with_capacity(self.overlay.len());
            for (id, entry) in &self.overlay {
                match entry {
                    Some((receipt, seq)) if receipt.source_session_ref == session_id => {
                        deltas.push((
                            *id,
                            Some(SessionReceiptSummary::from_receipt_interned(
                                receipt,
                                *seq,
                                &mut interner,
                            )),
                        ));
                    }
                    _ => deltas.push((*id, None)),
                }
            }
            apply_summary_deltas(&mut merged, deltas);
        }
        Ok(Some(merged))
    }

    /// Collects exact distinct `(repository_id, task_id, worktree_id)` scopes and matched row
    /// count for a slice of `SourceReceiptId`s using scalar columns only (no `payload_json` reads).
    pub(crate) fn distinct_scopes_for_ids(
        &self,
        ids: &[SourceReceiptId],
        max_scopes: usize,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<DistinctReceiptScopes, StoreError> {
        type RawScopeKey = (Option<String>, Option<String>, Option<String>);
        let mut matched_count = 0_u64;
        let mut raw_scopes: BTreeMap<RawScopeKey, (SourceReceiptId, Option<String>, u64)> =
            BTreeMap::new();
        let mut seen = HashSet::with_capacity(ids.len());
        let mut pending = Vec::new();
        for &id in ids {
            if !seen.insert(id) {
                continue;
            }
            match self.overlay.get(&id) {
                Some(Some((receipt, seq))) => {
                    matched_count = matched_count
                        .checked_add(1)
                        .ok_or(StoreError::StoreCorrupt)?;
                    let key = (
                        receipt.repository_instance_id.map(|v| v.to_string()),
                        receipt.task_id.map(|v| v.to_string()),
                        receipt.worktree_instance_id.map(|v| v.to_string()),
                    );
                    raw_scopes
                        .entry(key)
                        .or_insert_with(|| (id, Some(receipt.source_session_ref.clone()), *seq));
                    if raw_scopes.len() >= max_scopes {
                        return Ok(DistinctReceiptScopes::TooLarge);
                    }
                }
                Some(None) => {}
                None => pending.push(SourceReceipt::row_id(id)),
            }
        }
        if !pending.is_empty()
            && let Some(backing) = &self.backing
        {
            pending.sort_unstable();
            let completed = backing.with_conn(|conn| {
                query_object_rows_in_chunks(
                    conn,
                    "row_id, repository_id, task_id, worktree_id, session_id, source_event_seq",
                    &pending,
                    cancelled,
                    deadline,
                    |row| {
                        let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                        let Some(id) = SourceReceipt::parse_row_id(&row_id) else {
                            return Err(StoreError::StoreCorrupt);
                        };
                        matched_count = matched_count
                            .checked_add(1)
                            .ok_or(StoreError::StoreCorrupt)?;
                        let repo: Option<String> =
                            row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                        let task: Option<String> =
                            row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                        let wt: Option<String> =
                            row.get(3).map_err(|_| StoreError::StoreCorrupt)?;
                        let key = (repo, task, wt);
                        if !raw_scopes.contains_key(&key) {
                            let session_id: Option<String> =
                                row.get(4).map_err(|_| StoreError::StoreCorrupt)?;
                            let seq_blob: Vec<u8> =
                                row.get(5).map_err(|_| StoreError::StoreCorrupt)?;
                            let seq = seq_from_blob(&seq_blob)?;
                            raw_scopes.insert(key, (id, session_id, seq));
                            if raw_scopes.len() >= max_scopes {
                                return Ok(false);
                            }
                        }
                        Ok(true)
                    },
                )
            })?;
            if !completed {
                return Ok(DistinctReceiptScopes::TooLarge);
            }
        }
        let mut scopes = Vec::with_capacity(raw_scopes.len());
        for ((repo, task, wt), (receipt_id, session_id, seq)) in raw_scopes {
            scopes.push(ReceiptScopeEntry {
                repository_id: repo
                    .as_deref()
                    .map(RepositoryId::from_str)
                    .transpose()
                    .map_err(|_| StoreError::StoreCorrupt)?,
                task_id: task
                    .as_deref()
                    .map(TaskId::from_str)
                    .transpose()
                    .map_err(|_| StoreError::StoreCorrupt)?,
                worktree_id: wt
                    .as_deref()
                    .map(WorktreeId::from_str)
                    .transpose()
                    .map_err(|_| StoreError::StoreCorrupt)?,
                receipt_id,
                session_id,
                seq,
            });
        }
        Ok(DistinctReceiptScopes::Ready {
            matched_count,
            scopes,
        })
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
            let epoch = backing.cache_epoch.load(Ordering::SeqCst);
            let version = self.version();
            let cached = backing
                .distinct_sessions_cache
                .lock()
                .ok()
                .and_then(|guard| match guard.as_ref() {
                    Some((ep, ver, vals)) if *ep == epoch && *ver == version => Some(vals.clone()),
                    _ => None,
                });
            if let Some(cached_sessions) = cached {
                return cached_sessions;
            }
            let _ = backing.with_conn(|conn| {
                let mut stmt = conn
                    .prepare_cached(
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
            for (receipt, _) in self.overlay.values().flatten() {
                if !receipt.source_session_ref.trim().is_empty() {
                    sessions.insert(receipt.source_session_ref.clone());
                }
            }
            let list: Vec<String> = sessions.into_iter().collect();
            if backing.cache_epoch.load(Ordering::SeqCst) == epoch
                && let Ok(mut guard) = backing.distinct_sessions_cache.lock()
            {
                *guard = Some((epoch, version, list.clone()));
            }
            return list;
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
                    .prepare_cached(
                        "SELECT DISTINCT repository_id FROM object_rows \
                         WHERE object_kind IN ('source_receipt', 'evidence_surface') \
                           AND object_kind = 'source_receipt' AND repository_id IS NOT NULL",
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

    /// Indexed lookup of session receipt summaries relevant to session episode segmentation
    /// (`task_id IS NULL`, skipping plain `state_probe` rows without close/lifecycle markers).
    pub(crate) fn for_session_segmentation(
        &self,
        session_id: &str,
    ) -> Arc<Vec<SessionReceiptSummary>> {
        let keep_summary = |summary: &SessionReceiptSummary, has_close_or_lifecycle: bool| {
            summary.source_session_ref.as_ref() == session_id
                && summary.task_id.is_none()
                && !(summary.observation_role == ObservationRole::StateProbe
                    && !has_close_or_lifecycle)
        };
        let keep_receipt = |receipt: &SourceReceipt| {
            receipt.source_session_ref == session_id
                && receipt.task_id.is_none()
                && !(receipt.observation_role == ObservationRole::StateProbe
                    && receipt.close_watermark.is_none()
                    && receipt.lifecycle.is_none())
        };
        let mut merged = Vec::<SessionReceiptSummary>::new();
        let mut fallback_interner = ReceiptSummaryInterner::default();
        if let Some(backing) = &self.backing {
            let key = session_id.to_owned();
            let epoch = backing.cache_epoch.load(Ordering::SeqCst);
            let cached = backing.seg_receipts_cache.get(&key);
            let full_scan = |conn: &Connection| -> Result<SegReceiptsCacheVal, StoreError> {
                let mut max_db_seq = 0_u64;
                let mut interner = ReceiptSummaryInterner::default();
                let mut receipts = Vec::<SessionReceiptSummary>::new();
                let mut bounds_by_ref = HashMap::<String, SourceRangeBounds>::new();
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                         WHERE object_kind = 'source_receipt' AND session_id = ?1",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![session_id])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let seq_blob: Vec<u8> = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                    let seq = seq_from_blob(&seq_blob)?;
                    max_db_seq = max_db_seq.max(seq);
                    if SourceReceipt::parse_row_id(&row_id).is_none() {
                        continue;
                    }
                    let json = decode_payload_value(
                        row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?,
                    )?;
                    let (summary, has_close_or_lifecycle, seq_origin, close_wm) =
                        parse_session_receipt_summary(&json, seq, &mut interner)?;
                    let bounds_key = format!(
                        "{}@{}",
                        summary.source_instance_id.as_str(),
                        summary.source_revision.as_str()
                    );
                    bounds_by_ref.entry(bounds_key).or_default().fold(
                        summary.source_sequence,
                        seq_origin,
                        close_wm,
                    );
                    if keep_summary(&summary, has_close_or_lifecycle) {
                        receipts.push(summary);
                    }
                }
                backing.cache_source_range_bounds(epoch, max_db_seq, bounds_by_ref, None);
                receipts.sort_unstable_by_key(|r| r.source_receipt_id);
                receipts.shrink_to_fit();
                Ok(SegReceiptsCacheVal {
                    max_db_seq,
                    interner,
                    receipts: Arc::new(receipts),
                })
            };
            if let Ok(db_receipts) = backing.with_conn(|conn| {
                if let Some(entry_arc) = cached
                    && backing.cache_epoch.load(Ordering::SeqCst) == epoch
                {
                    let mut entry = entry_arc.lock().map_err(|_| StoreError::StoreCorrupt)?;
                    let since_seq = entry.max_db_seq;
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                             WHERE object_kind = 'source_receipt' AND session_id = ?1 \
                               AND task_id IS NULL AND source_event_seq > ?2",
                        )
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    let since_bytes = since_seq.to_be_bytes();
                    let mut rows = stmt
                        .query(params![session_id, since_bytes.as_slice()])
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    let mut deltas = Vec::<(SourceReceiptId, Option<SessionReceiptSummary>)>::new();
                    let mut max_seq = entry.max_db_seq;
                    while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                        let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                        let seq_blob: Vec<u8> = row.get(2).map_err(|_| StoreError::StoreCorrupt)?;
                        let seq = seq_from_blob(&seq_blob)?;
                        max_seq = max_seq.max(seq);
                        if let Some(id) = SourceReceipt::parse_row_id(&row_id) {
                            let json = decode_payload_value(
                                row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?,
                            )?;
                            let (summary, has_close_or_lifecycle, _, _) =
                                parse_session_receipt_summary(&json, seq, &mut entry.interner)?;
                            let next =
                                keep_summary(&summary, has_close_or_lifecycle).then_some(summary);
                            deltas.push((id, next));
                        }
                    }
                    if backing.cache_epoch.load(Ordering::SeqCst) == epoch {
                        entry.max_db_seq = max_seq;
                        if !deltas.is_empty() {
                            let vec = Arc::make_mut(&mut entry.receipts);
                            apply_summary_deltas(vec, deltas);
                            let next_len = vec.len();
                            backing.seg_receipts_cache.update_weight(&key, next_len);
                            if next_len > MAX_SEG_RECEIPTS_CACHE_TOTAL {
                                return Ok(std::mem::replace(
                                    &mut entry.receipts,
                                    Arc::new(Vec::new()),
                                ));
                            }
                        }
                        Ok(Arc::clone(&entry.receipts))
                    } else {
                        Ok(full_scan(conn)?.receipts)
                    }
                } else {
                    let entry = full_scan(conn)?;
                    let count = entry.receipts.len();
                    let receipts = Arc::clone(&entry.receipts);
                    if count <= MAX_SEG_RECEIPTS_CACHE_TOTAL {
                        backing.seg_receipts_cache.put_if_epoch(
                            key,
                            count,
                            Arc::new(Mutex::new(entry)),
                            &backing.cache_epoch,
                            epoch,
                        );
                    }
                    Ok(receipts)
                }
            }) {
                if self.overlay.is_empty() {
                    return db_receipts;
                }
                merged = (*db_receipts).clone();
            }
        }
        if !self.overlay.is_empty() {
            let mut deltas = Vec::with_capacity(self.overlay.len());
            for (id, entry) in &self.overlay {
                match entry {
                    Some((receipt, seq)) if keep_receipt(receipt) => {
                        deltas.push((
                            *id,
                            Some(SessionReceiptSummary::from_receipt_interned(
                                receipt,
                                *seq,
                                &mut fallback_interner,
                            )),
                        ));
                    }
                    _ => deltas.push((*id, None)),
                }
            }
            apply_summary_deltas(&mut merged, deltas);
        }
        Arc::new(merged)
    }

    /// Indexed lookup of lightweight `(sequence_origin, close_watermark, last_sequence)` bounds
    /// for one `(source_instance_id, source_revision)` scoped to `session_id`, cached in
    /// `ColdBacking` so callers never materialize the full 66k-receipt `source_ranges_lazy` map.
    pub(crate) fn range_bounds_for_session(
        &self,
        session_id: &str,
        source_instance: &SourceInstanceId,
        source_revision: &SourceRevision,
    ) -> Result<SourceRangeBounds, StoreError> {
        #[derive(Deserialize)]
        struct RawBounds {
            source_instance_id: String,
            source_revision: String,
            source_sequence: u64,
            #[serde(default)]
            source_sequence_origin: Option<u64>,
            #[serde(default)]
            close_watermark: Option<u64>,
        }
        #[derive(Deserialize)]
        struct Envelope {
            value: RawBounds,
        }

        let target_key = format!("{}@{}", source_instance.as_str(), source_revision.as_str());
        if self.backing.is_none() || self.overlay.values().any(Option::is_none) {
            let mut bounds = SourceRangeBounds::default();
            for (receipt, _) in self.values() {
                if &receipt.source_instance_id == source_instance
                    && &receipt.source_revision == source_revision
                {
                    bounds.fold(
                        receipt.source_sequence,
                        receipt.source_sequence_origin,
                        receipt.close_watermark,
                    );
                }
            }
            return Ok(bounds);
        }

        let backing = self.backing.as_ref().ok_or(StoreError::StoreCorrupt)?;
        let epoch = backing.cache_epoch.load(Ordering::SeqCst);
        let cached = backing
            .source_range_bounds_cache
            .lock()
            .ok()
            .and_then(|guard| guard.get(&target_key).copied());
        let mut bounds = backing.with_conn(|conn| {
            if let Some((since_seq, mut entry)) = cached
                && backing.cache_epoch.load(Ordering::SeqCst) == epoch
            {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT payload_json, source_event_seq FROM object_rows \
                         WHERE object_kind = 'source_receipt' AND session_id = ?1 \
                           AND source_event_seq > ?2",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let since_bytes = since_seq.to_be_bytes();
                let mut rows = stmt
                    .query(params![session_id, since_bytes.as_slice()])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut max_seq = since_seq;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let json = decode_payload_value(
                        row.get_ref(0).map_err(|_| StoreError::StoreCorrupt)?,
                    )?;
                    let seq_blob: Vec<u8> = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                    let seq = seq_from_blob(&seq_blob)?;
                    max_seq = max_seq.max(seq);
                    let v = serde_json::from_str::<Envelope>(&json)
                        .map_err(|_| StoreError::StoreCorrupt)?
                        .value;
                    if v.source_instance_id == source_instance.as_str()
                        && v.source_revision == source_revision.as_str()
                    {
                        entry.fold(
                            v.source_sequence,
                            v.source_sequence_origin,
                            v.close_watermark,
                        );
                    }
                }
                if max_seq > since_seq
                    && backing.cache_epoch.load(Ordering::SeqCst) == epoch
                    && let Ok(mut guard) = backing.source_range_bounds_cache.lock()
                {
                    guard.insert(target_key.clone(), (max_seq, entry));
                }
                return Ok(entry);
            }

            let mut stmt = conn
                .prepare_cached(
                    "SELECT payload_json, source_event_seq FROM object_rows \
                     WHERE object_kind = 'source_receipt' AND session_id = ?1",
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut rows = stmt
                .query(params![session_id])
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut max_seq = 0_u64;
            let mut by_ref = HashMap::<String, SourceRangeBounds>::new();
            while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                let json =
                    decode_payload_value(row.get_ref(0).map_err(|_| StoreError::StoreCorrupt)?)?;
                let seq_blob: Vec<u8> = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                let seq = seq_from_blob(&seq_blob)?;
                max_seq = max_seq.max(seq);
                let v = serde_json::from_str::<Envelope>(&json)
                    .map_err(|_| StoreError::StoreCorrupt)?
                    .value;
                let key = format!("{}@{}", v.source_instance_id, v.source_revision);
                by_ref.entry(key).or_default().fold(
                    v.source_sequence,
                    v.source_sequence_origin,
                    v.close_watermark,
                );
            }
            let result = by_ref.get(&target_key).copied().unwrap_or_default();
            backing.cache_source_range_bounds(epoch, max_seq, by_ref, Some((&target_key, result)));
            Ok(result)
        })?;

        for (receipt, _) in self.overlay.values().flatten() {
            if &receipt.source_instance_id == source_instance
                && &receipt.source_revision == source_revision
            {
                bounds.fold(
                    receipt.source_sequence,
                    receipt.source_sequence_origin,
                    receipt.close_watermark,
                );
            }
        }
        Ok(bounds)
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
            IdleSummaryDbCache::fold_summary(summary, repo, wt, recorded_at_us, is_session_message);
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

        #[derive(Deserialize)]
        struct ReceiptIdleFields {
            source_observation_id: String,
            recorded_at_us: i64,
            source_kind: String,
            observation_role: String,
        }
        #[derive(Deserialize)]
        struct ReceiptIdleEnvelope {
            value: ReceiptIdleFields,
        }
        let backing = self.backing.as_ref().ok_or(StoreError::StoreCorrupt)?;
        let epoch = backing.cache_epoch.load(Ordering::SeqCst);
        let mut cached_summary: Option<SourceReceiptIdleSummary> = None;
        let fall_back_uncached = backing.with_conn(|conn| {
            if backing.cache_epoch.load(Ordering::SeqCst) != epoch {
                return Ok(true);
            }
            let mut guard = backing
                .idle_summary_cache
                .lock()
                .map_err(|_| StoreError::StoreCorrupt)?;
            let cache = guard.get_or_insert_with(IdleSummaryDbCache::default);
            let incremental = cache.initialized;
            let mut stmt = if incremental {
                conn.prepare_cached(
                    "SELECT repository_id, worktree_id, payload_json, source_event_seq \
                     FROM object_rows WHERE object_kind = 'source_receipt' \
                       AND source_event_seq > ?1",
                )
            } else {
                conn.prepare_cached(
                    "SELECT repository_id, worktree_id, payload_json, source_event_seq \
                     FROM object_rows WHERE row_id >= ?1 AND row_id < ?2",
                )
            }
            .map_err(|_| StoreError::StoreCorrupt)?;
            let since_bytes = cache.max_db_seq.to_be_bytes();
            let mut rows = if incremental {
                stmt.query(params![since_bytes.as_slice()])
            } else {
                stmt.query(params![
                    SourceReceipt::ROW_ID_PREFIX,
                    SourceReceipt::ROW_ID_END
                ])
            }
            .map_err(|_| StoreError::StoreCorrupt)?;
            let mut cached_repo: (Option<String>, Option<RepositoryId>) = (None, None);
            let mut cached_wt: (Option<String>, Option<WorktreeId>) = (None, None);
            let mut added_obs = Vec::<(SourceObservationId, i64)>::new();
            while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                let repo_str: Option<String> = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                let wt_str: Option<String> = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                let json =
                    decode_payload_value(row.get_ref(2).map_err(|_| StoreError::StoreCorrupt)?)?;
                let seq_blob: Vec<u8> = row.get(3).map_err(|_| StoreError::StoreCorrupt)?;
                let seq = seq_from_blob(&seq_blob)?;
                cache.max_db_seq = cache.max_db_seq.max(seq);
                let fields = serde_json::from_str::<ReceiptIdleEnvelope>(&json)
                    .map_err(|_| StoreError::StoreCorrupt)?
                    .value;
                let repo = parse_cached_opt_id(&mut cached_repo, repo_str)?;
                let wt = parse_cached_opt_id(&mut cached_wt, wt_str)?;
                let obs_id = SourceObservationId::from_str(&fields.source_observation_id)
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let is_msg = matches!(
                    fields.source_kind.as_str(),
                    "codex_session_jsonl" | "pi_session_jsonl" | "agy_session_jsonl"
                ) && fields.observation_role == "message";
                IdleSummaryDbCache::fold_summary(
                    &mut cache.summary,
                    repo,
                    wt,
                    fields.recorded_at_us,
                    is_msg,
                );
                added_obs.push((obs_id, fields.recorded_at_us));
            }
            if backing.cache_epoch.load(Ordering::SeqCst) != epoch {
                *guard = None;
                return Ok(true);
            }
            cache.initialized = true;
            cache.merge_obs_times(added_obs);
            let mut out = cache.summary.clone();
            cache.fill_wanted_obs_times(wanted_observations, &mut out.local_obs_times);
            cached_summary = Some(out);
            Ok(false)
        })?;
        if !fall_back_uncached && let Some(out) = cached_summary {
            summary = out;
            for (receipt, _) in self.overlay.values().flatten() {
                record_receipt(&mut summary, receipt)?;
            }
            return Ok(summary);
        }
        let wanted_strings = wanted_observations
            .iter()
            .map(ToString::to_string)
            .collect::<HashSet<_>>();
        backing.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT repository_id, worktree_id, payload_json FROM object_rows \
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
                let repo_str: Option<String> = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                let wt_str: Option<String> = row.get(1).map_err(|_| StoreError::StoreCorrupt)?;
                let json =
                    decode_payload_value(row.get_ref(2).map_err(|_| StoreError::StoreCorrupt)?)?;
                let fields = serde_json::from_str::<ReceiptIdleEnvelope>(&json)
                    .map_err(|_| StoreError::StoreCorrupt)?
                    .value;
                let repo = parse_cached_opt_id(&mut cached_repo, repo_str)?;
                let wt = parse_cached_opt_id(&mut cached_wt, wt_str)?;
                let obs = if !wanted_strings.is_empty()
                    && wanted_strings.contains(&fields.source_observation_id)
                {
                    Some(
                        SourceObservationId::from_str(&fields.source_observation_id)
                            .map_err(|_| StoreError::StoreCorrupt)?,
                    )
                } else {
                    None
                };
                let is_msg = matches!(
                    fields.source_kind.as_str(),
                    "codex_session_jsonl" | "pi_session_jsonl" | "agy_session_jsonl"
                ) && fields.observation_role == "message";
                record_item(&mut summary, repo, wt, obs, fields.recorded_at_us, is_msg);
            }
            Ok(())
        })?;

        for (receipt, _) in self.overlay.values().flatten() {
            record_receipt(&mut summary, receipt)?;
        }
        Ok(summary)
    }
}

/// Resolves only `source_instance_id` for a set of `source_observation` IDs directly on an
/// open SQLite read connection without constructing full `ObjectRow`s or parsing correlation
/// arrays. Used by WebUI search authorization to resolve `WorkEpisode` observation sets.
pub(crate) fn query_observation_source_instances(
    conn: &Connection,
    obs_ids: &[SourceObservationId],
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<HashMap<SourceObservationId, String>, StoreError> {
    #[derive(Deserialize)]
    struct RawObsSource {
        source_instance_id: String,
    }
    #[derive(Deserialize)]
    struct Envelope {
        value: RawObsSource,
    }

    let mut out = HashMap::with_capacity(obs_ids.len());
    if obs_ids.is_empty() {
        return Ok(out);
    }
    let mut pending = obs_ids
        .iter()
        .map(|id| SourceObservation::row_id(*id))
        .collect::<Vec<_>>();
    pending.sort_unstable();
    pending.dedup();
    let completed = query_object_rows_in_chunks(
        conn,
        "row_id, payload_json",
        &pending,
        cancelled,
        deadline,
        |row| {
            let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
            let json = decode_payload_value(row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?)?;
            if let Some(obs_id) = SourceObservation::parse_row_id(&row_id) {
                let parsed: Envelope =
                    serde_json::from_str(&json).map_err(|_| StoreError::StoreCorrupt)?;
                out.insert(obs_id, parsed.value.source_instance_id);
            }
            Ok(true)
        },
    )?;
    if !completed {
        return Err(StoreError::Io);
    }
    Ok(out)
}

fn in_placeholders(count: usize) -> String {
    let mut out = String::with_capacity(count.saturating_mul(2));
    for idx in 0..count {
        if idx > 0 {
            out.push(',');
        }
        out.push('?');
    }
    out
}

/// Executes `SELECT {select_cols} FROM object_rows WHERE row_id IN (...)` in bounded
/// chunks while honoring `cancelled` and `deadline`. `on_row` returns `Ok(false)` to
/// stop early (treated the same as a deadline/limit stop, returning `Ok(false)`).
fn query_object_rows_in_chunks<F>(
    conn: &Connection,
    select_cols: &str,
    pending: &[String],
    cancelled: &AtomicBool,
    deadline: Instant,
    mut on_row: F,
) -> Result<bool, StoreError>
where
    F: FnMut(&rusqlite::Row<'_>) -> Result<bool, StoreError>,
{
    let full_sql = format!(
        "SELECT {select_cols} FROM object_rows WHERE row_id IN ({})",
        in_placeholders(COLD_IN_CHUNK_SIZE)
    );
    let mut full_stmt = None;
    for chunk in pending.chunks(COLD_IN_CHUNK_SIZE) {
        if cancelled.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        let mut tail_stmt;
        let stmt = if chunk.len() == COLD_IN_CHUNK_SIZE {
            if full_stmt.is_none() {
                full_stmt = Some(
                    conn.prepare_cached(&full_sql)
                        .map_err(|_| StoreError::StoreCorrupt)?,
                );
            }
            full_stmt.as_mut().expect("prepared above")
        } else {
            let sql = format!(
                "SELECT {select_cols} FROM object_rows WHERE row_id IN ({})",
                in_placeholders(chunk.len())
            );
            tail_stmt = conn
                .prepare_cached(&sql)
                .map_err(|_| StoreError::StoreCorrupt)?;
            &mut tail_stmt
        };
        let mut rows = stmt
            .query(params_from_iter(chunk.iter()))
            .map_err(|_| StoreError::StoreCorrupt)?;
        while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
            if !on_row(row)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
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
            let mut stmt = conn
                .prepare_cached(sql)
                .map_err(|_| StoreError::StoreCorrupt)?;
            let mut rows = stmt
                .query(params![bound_start, V::ROW_ID_END, COLD_SCAN_CHUNK_SIZE])
                .map_err(|_| StoreError::StoreCorrupt)?;
            while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                let json =
                    decode_payload_value(row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?)?;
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
                let mut stmt = conn
                    .prepare_cached(sql)
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![bound_start, end, COLD_SCAN_CHUNK_SIZE])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let json = decode_payload_value(
                        row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?,
                    )?;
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
        let mut stmt = conn
            .prepare_cached(
                "SELECT EXISTS(\
                   SELECT 1 FROM object_rows WHERE row_id >= ?1 AND row_id < ?2 \
                   UNION ALL \
                   SELECT 1 FROM object_rows WHERE row_id >= ?3 AND row_id < ?4 \
                   LIMIT 1\
                 )",
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
        let exists: bool = stmt
            .query_row(params![lo_start, obs_start, obs_end, hi_end], |row| {
                row.get(0)
            })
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
                .prepare_cached(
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
                let json =
                    decode_payload_value(row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?)?;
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
                    .prepare_cached(
                        "SELECT row_id, payload_json, source_event_seq FROM object_rows \
                         WHERE row_id >= ?1 AND row_id < ?2 ORDER BY row_id",
                    )
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let mut rows = stmt
                    .query(params![start, end])
                    .map_err(|_| StoreError::StoreCorrupt)?;
                while let Some(row) = rows.next().map_err(|_| StoreError::StoreCorrupt)? {
                    let row_id: String = row.get(0).map_err(|_| StoreError::StoreCorrupt)?;
                    let json = decode_payload_value(
                        row.get_ref(1).map_err(|_| StoreError::StoreCorrupt)?,
                    )?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_val() -> Arc<Mutex<SegReceiptsCacheVal>> {
        Arc::new(Mutex::new(SegReceiptsCacheVal {
            max_db_seq: 0,
            interner: ReceiptSummaryInterner::default(),
            receipts: Arc::new(Vec::new()),
        }))
    }

    #[test]
    fn seg_receipts_cache_enforces_total_receipt_budget_and_skips_oversized() {
        let epoch = AtomicU64::new(1);
        let cache = SegReceiptsCache::new(4, 10);
        cache.put_if_epoch("oversized".into(), 11, empty_val(), &epoch, 1);
        assert!(cache.get("oversized").is_none());

        cache.put_if_epoch("s1".into(), 6, empty_val(), &epoch, 1);
        cache.put_if_epoch("s2".into(), 4, empty_val(), &epoch, 1);
        assert!(cache.get("s1").is_some());
        assert!(cache.get("s2").is_some());

        // Inserting s3 (5 receipts) must evict LRU s1 (6) to stay within total budget 10.
        cache.put_if_epoch("s3".into(), 5, empty_val(), &epoch, 1);
        assert!(cache.get("s1").is_none());
        assert!(cache.get("s2").is_some());
        assert!(cache.get("s3").is_some());

        // Growing s2 past the single-entry budget evicts s2 cleanly.
        cache.update_weight("s2", 11);
        assert!(cache.get("s2").is_none());
        assert!(cache.get("s3").is_some());
    }
}
