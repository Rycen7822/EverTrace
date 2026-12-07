use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, Permissions},
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use evertrace_domain::query::MemoryVitalityState;
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};

use crate::StoreError;

const SCHEMA_VERSION: &str = "1";
const WRITE_CHANNEL_CAPACITY: usize = 1024;
const BUSY_TIMEOUT: Duration = Duration::from_millis(2_000);
pub const FULL_FADE_BPS: u16 = 10_000;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum VitalityObjectKind {
    Atom,
    Procedure,
}

impl VitalityObjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Atom => "atom",
            Self::Procedure => "procedure",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "atom" => Some(Self::Atom),
            "procedure" => Some(Self::Procedure),
            _ => None,
        }
    }
}

pub type VitalityKey = (VitalityObjectKind, String);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DormantReason {
    IdleExpired,
    ScopeClosed,
    ProbationaryIdle,
    ProbationaryNoPositive,
}

impl DormantReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdleExpired => "idle_expired",
            Self::ScopeClosed => "scope_closed",
            Self::ProbationaryIdle => "probationary_idle",
            Self::ProbationaryNoPositive => "probationary_no_positive",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "idle_expired" => Some(Self::IdleExpired),
            "scope_closed" => Some(Self::ScopeClosed),
            "probationary_idle" => Some(Self::ProbationaryIdle),
            "probationary_no_positive" => Some(Self::ProbationaryNoPositive),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VitalityEntry {
    pub state: MemoryVitalityState,
    pub last_strong_use_at_us: i64,
    pub strong_use_count: u32,
    pub last_weak_hit_at_us: i64,
    pub weak_streak: u8,
    pub last_corroborated_at_us: i64,
    pub manual_wake_at_us: i64,
    pub dormant_at_us: Option<i64>,
    pub dormant_reason: Option<DormantReason>,
    pub fade_multiplier_bps: u16,
    pub updated_at_us: i64,
}

impl VitalityEntry {
    pub fn fresh_active(now_us: i64) -> Self {
        Self {
            state: MemoryVitalityState::Active,
            last_strong_use_at_us: 0,
            strong_use_count: 0,
            last_weak_hit_at_us: 0,
            weak_streak: 0,
            last_corroborated_at_us: 0,
            manual_wake_at_us: 0,
            dormant_at_us: None,
            dormant_reason: None,
            fade_multiplier_bps: FULL_FADE_BPS,
            updated_at_us: now_us,
        }
    }

    pub fn fade_penalty_pct(&self) -> u8 {
        let diff = FULL_FADE_BPS.saturating_sub(self.fade_multiplier_bps);
        u8::try_from((u32::from(diff) + 50) / 100).unwrap_or(50)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VitalityOverlay {
    pub dormant_ids: BTreeSet<String>,
    pub fade_bps: BTreeMap<String, u16>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VitalitySweepStats {
    pub updated: usize,
    pub pruned: usize,
    pub dormant_total: usize,
    pub fading_total: usize,
}

#[derive(Clone, Debug, Default)]
struct ProposalAuditRecord {
    proposal_revision_id: String,
    deep_dream_ignore_count: u8,
    updated_at_us: i64,
}

#[derive(Default)]
struct VitalityMemState {
    entries: BTreeMap<VitalityKey, VitalityEntry>,
    proposal_audits: BTreeMap<String, ProposalAuditRecord>,
    last_sweep_at_us: i64,
}

enum WriteOp {
    UpsertBatch {
        entries: Vec<(VitalityKey, VitalityEntry)>,
        prune: Vec<VitalityKey>,
        sweep_at_us: Option<i64>,
        ack: Option<SyncSender<Result<(), StoreError>>>,
    },
    UpsertProposalAudit {
        proposal_id: String,
        record: ProposalAuditRecord,
        ack: Option<SyncSender<Result<(), StoreError>>>,
    },
    PruneProposalAudits {
        proposal_ids: Vec<String>,
        ack: Option<SyncSender<Result<(), StoreError>>>,
    },
    UpdateFrontier {
        frontier: u64,
    },
    Flush {
        ack: SyncSender<Result<(), StoreError>>,
    },
}

/// Sidecar vitality store at `<data_dir>/runtime/vitality.sqlite`.
///
/// Serves O(1) reads from an in-memory mirror and serializes all SQLite writes
/// onto one dedicated background writer thread so MCP reads/writes never block.
pub struct VitalityStore {
    state: Arc<RwLock<VitalityMemState>>,
    tx: Mutex<Option<SyncSender<WriteOp>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

pub fn vitality_db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("runtime").join("vitality.sqlite")
}

pub fn store_file_identity(data_dir: &Path) -> Result<(u64, u64), StoreError> {
    let path = crate::connection::native_root(data_dir).join("evertrace.sqlite");
    let meta = fs::symlink_metadata(&path).map_err(|_| StoreError::Io)?;
    if !meta.file_type().is_file() {
        return Err(StoreError::StoreCorrupt);
    }
    Ok((meta.dev(), meta.ino()))
}

impl VitalityStore {
    pub fn open(
        data_dir: &Path,
        db_file_identity: (u64, u64),
        current_frontier: u64,
    ) -> Result<Self, StoreError> {
        let conn = open_sidecar_connection(data_dir)?;
        let identity_str = format!("{}:{}", db_file_identity.0, db_file_identity.1);
        let mem = initialize_and_load(&conn, &identity_str, current_frontier)?;
        let state = Arc::new(RwLock::new(mem));
        let (tx, rx) = mpsc::sync_channel::<WriteOp>(WRITE_CHANNEL_CAPACITY);
        let handle = thread::Builder::new()
            .name("evertrace-vitality".into())
            .spawn(move || writer_loop(conn, rx))
            .map_err(|_| StoreError::Io)?;
        Ok(Self {
            state,
            tx: Mutex::new(Some(tx)),
            worker: Mutex::new(Some(handle)),
        })
    }

    pub fn last_sweep_at_us(&self) -> i64 {
        self.state.read().map(|s| s.last_sweep_at_us).unwrap_or(0)
    }

    pub fn entry(&self, kind: VitalityObjectKind, object_id: &str) -> Option<VitalityEntry> {
        let guard = self.state.read().ok()?;
        guard.entries.get(&(kind, object_id.to_owned())).cloned()
    }

    pub fn entries_snapshot(&self) -> BTreeMap<VitalityKey, VitalityEntry> {
        self.state
            .read()
            .map(|s| s.entries.clone())
            .unwrap_or_default()
    }

    pub fn overlay(&self) -> VitalityOverlay {
        let Ok(guard) = self.state.read() else {
            return VitalityOverlay::default();
        };
        let mut out = VitalityOverlay::default();
        for ((_, object_id), entry) in &guard.entries {
            match entry.state {
                MemoryVitalityState::Dormant => {
                    out.dormant_ids.insert(object_id.clone());
                }
                MemoryVitalityState::Fading if entry.fade_multiplier_bps < FULL_FADE_BPS => {
                    out.fade_bps
                        .insert(object_id.clone(), entry.fade_multiplier_bps);
                }
                _ => {}
            }
        }
        out
    }

    pub fn note_frontier(&self, frontier: u64) {
        self.try_enqueue(WriteOp::UpdateFrontier { frontier });
    }

    /// Weak refresh for MCP search top-3 hits: only extends active/fading items,
    /// capped at `max_streak`, and never wakes dormant items.
    pub fn record_weak_hits(
        &self,
        keys: impl IntoIterator<Item = VitalityKey>,
        max_streak: u8,
        now_us: i64,
    ) {
        if max_streak == 0 {
            return;
        }
        let mut updates = Vec::new();
        if let Ok(mut guard) = self.state.write() {
            for key in keys {
                let entry = guard
                    .entries
                    .entry(key.clone())
                    .or_insert_with(|| VitalityEntry::fresh_active(now_us));
                if entry.state == MemoryVitalityState::Dormant {
                    continue;
                }
                entry.weak_streak = entry.weak_streak.saturating_add(1).min(max_streak);
                entry.last_weak_hit_at_us = entry.last_weak_hit_at_us.max(now_us);
                entry.updated_at_us = entry.updated_at_us.max(now_us);
                updates.push((key, entry.clone()));
            }
        }
        if !updates.is_empty() {
            self.try_enqueue(WriteOp::UpsertBatch {
                entries: updates,
                prune: Vec::new(),
                sweep_at_us: None,
                ack: None,
            });
        }
    }

    /// Strong refresh from MCP `get` (wakes dormant) or WebUI detail view.
    pub fn record_strong_use(
        &self,
        kind: VitalityObjectKind,
        object_id: String,
        increment_count: bool,
        wake_dormant: bool,
        now_us: i64,
    ) {
        let key = (kind, object_id);
        let updated = {
            let Ok(mut guard) = self.state.write() else {
                return;
            };
            let entry = guard
                .entries
                .entry(key.clone())
                .or_insert_with(|| VitalityEntry::fresh_active(now_us));
            if entry.state == MemoryVitalityState::Dormant && !wake_dormant {
                return;
            }
            entry.state = MemoryVitalityState::Active;
            entry.last_strong_use_at_us = entry.last_strong_use_at_us.max(now_us);
            if increment_count {
                entry.strong_use_count = entry.strong_use_count.saturating_add(1);
            }
            entry.weak_streak = 0;
            entry.dormant_at_us = None;
            entry.dormant_reason = None;
            entry.fade_multiplier_bps = FULL_FADE_BPS;
            entry.updated_at_us = entry.updated_at_us.max(now_us);
            entry.clone()
        };
        self.try_enqueue(WriteOp::UpsertBatch {
            entries: vec![(key, updated)],
            prune: Vec::new(),
            sweep_at_us: None,
            ack: None,
        });
    }

    /// Corroboration refresh from extraction reconcile or Deep Dream; wakes dormant items.
    pub fn record_corroboration(
        &self,
        keys: impl IntoIterator<Item = VitalityKey>,
        now_us: i64,
    ) -> Result<usize, StoreError> {
        let mut updates = Vec::new();
        {
            let mut guard = self.state.write().map_err(|_| StoreError::Io)?;
            for key in keys {
                let entry = guard
                    .entries
                    .entry(key.clone())
                    .or_insert_with(|| VitalityEntry::fresh_active(now_us));
                entry.state = MemoryVitalityState::Active;
                entry.last_corroborated_at_us = entry.last_corroborated_at_us.max(now_us);
                entry.strong_use_count = entry.strong_use_count.saturating_add(1);
                entry.weak_streak = 0;
                entry.dormant_at_us = None;
                entry.dormant_reason = None;
                entry.fade_multiplier_bps = FULL_FADE_BPS;
                entry.updated_at_us = entry.updated_at_us.max(now_us);
                updates.push((key, entry.clone()));
            }
        }
        let count = updates.len();
        if !updates.is_empty() {
            self.send_sync(|ack| WriteOp::UpsertBatch {
                entries: updates,
                prune: Vec::new(),
                sweep_at_us: None,
                ack: Some(ack),
            })?;
        }
        Ok(count)
    }

    /// Manual WebUI/CLI 1-click wake with synchronous commit guarantee.
    pub fn wake_manual(
        &self,
        kind: VitalityObjectKind,
        object_id: String,
        now_us: i64,
    ) -> Result<VitalityEntry, StoreError> {
        let key = (kind, object_id);
        let entry = {
            let mut guard = self.state.write().map_err(|_| StoreError::Io)?;
            let entry = guard
                .entries
                .entry(key.clone())
                .or_insert_with(|| VitalityEntry::fresh_active(now_us));
            entry.state = MemoryVitalityState::Active;
            entry.manual_wake_at_us = entry.manual_wake_at_us.max(now_us);
            entry.last_strong_use_at_us = entry.last_strong_use_at_us.max(now_us);
            entry.strong_use_count = entry.strong_use_count.saturating_add(1);
            entry.weak_streak = 0;
            entry.dormant_at_us = None;
            entry.dormant_reason = None;
            entry.fade_multiplier_bps = FULL_FADE_BPS;
            entry.updated_at_us = entry.updated_at_us.max(now_us);
            entry.clone()
        };
        self.send_sync(|ack| WriteOp::UpsertBatch {
            entries: vec![(key, entry.clone())],
            prune: Vec::new(),
            sweep_at_us: None,
            ack: Some(ack),
        })?;
        Ok(entry)
    }

    pub fn apply_sweep_batch(
        &self,
        updates: Vec<(VitalityKey, VitalityEntry)>,
        prune: Vec<VitalityKey>,
        prune_proposals: Vec<String>,
        now_us: i64,
    ) -> Result<VitalitySweepStats, StoreError> {
        let updated_count = updates.len();
        let pruned_count = prune.len();
        let (dormant_total, fading_total) = {
            let mut guard = self.state.write().map_err(|_| StoreError::Io)?;
            for (key, entry) in &updates {
                guard.entries.insert(key.clone(), entry.clone());
            }
            for key in &prune {
                guard.entries.remove(key);
            }
            for proposal_id in &prune_proposals {
                guard.proposal_audits.remove(proposal_id);
            }
            guard.last_sweep_at_us = guard.last_sweep_at_us.max(now_us);
            let mut dormant = 0;
            let mut fading = 0;
            for entry in guard.entries.values() {
                match entry.state {
                    MemoryVitalityState::Dormant => dormant += 1,
                    MemoryVitalityState::Fading => fading += 1,
                    MemoryVitalityState::Active => {}
                }
            }
            (dormant, fading)
        };
        self.send_sync(|ack| WriteOp::UpsertBatch {
            entries: updates,
            prune,
            sweep_at_us: Some(now_us),
            ack: Some(ack),
        })?;
        if !prune_proposals.is_empty() {
            self.send_sync(|ack| WriteOp::PruneProposalAudits {
                proposal_ids: prune_proposals,
                ack: Some(ack),
            })?;
        }
        Ok(VitalitySweepStats {
            updated: updated_count,
            pruned: pruned_count,
            dormant_total,
            fading_total,
        })
    }

    pub fn proposal_ignore_count(&self, proposal_id: &str, proposal_revision_id: &str) -> u8 {
        let Ok(guard) = self.state.read() else {
            return 0;
        };
        guard
            .proposal_audits
            .get(proposal_id)
            .filter(|rec| rec.proposal_revision_id == proposal_revision_id)
            .map_or(0, |rec| rec.deep_dream_ignore_count)
    }

    pub fn increment_proposal_ignore(
        &self,
        proposal_id: String,
        proposal_revision_id: String,
        now_us: i64,
    ) -> Result<u8, StoreError> {
        let record = {
            let mut guard = self.state.write().map_err(|_| StoreError::Io)?;
            let entry = guard
                .proposal_audits
                .entry(proposal_id.clone())
                .or_default();
            if entry.proposal_revision_id != proposal_revision_id {
                entry.proposal_revision_id = proposal_revision_id;
                entry.deep_dream_ignore_count = 1;
            } else {
                entry.deep_dream_ignore_count = entry.deep_dream_ignore_count.saturating_add(1);
            }
            entry.updated_at_us = now_us;
            entry.clone()
        };
        let count = record.deep_dream_ignore_count;
        self.send_sync(|ack| WriteOp::UpsertProposalAudit {
            proposal_id,
            record,
            ack: Some(ack),
        })?;
        Ok(count)
    }

    pub fn flush(&self) -> Result<(), StoreError> {
        self.send_sync(|ack| WriteOp::Flush { ack })
    }

    pub fn shutdown(&self) {
        let _ = self.flush();
        if let Ok(mut tx) = self.tx.lock() {
            tx.take();
        }
        if let Ok(mut worker) = self.worker.lock()
            && let Some(handle) = worker.take()
        {
            let _ = handle.join();
        }
    }

    fn try_enqueue(&self, op: WriteOp) {
        if let Ok(guard) = self.tx.lock()
            && let Some(tx) = guard.as_ref()
        {
            let _ = tx.try_send(op);
        }
    }

    fn send_sync(
        &self,
        build: impl FnOnce(SyncSender<Result<(), StoreError>>) -> WriteOp,
    ) -> Result<(), StoreError> {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        let op = build(ack_tx);
        {
            let guard = self.tx.lock().map_err(|_| StoreError::Io)?;
            let tx = guard.as_ref().ok_or(StoreError::Io)?;
            tx.send(op).map_err(|_| StoreError::Io)?;
        }
        ack_rx.recv().map_err(|_| StoreError::Io)?
    }
}

impl Drop for VitalityStore {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn open_sidecar_connection(data_dir: &Path) -> Result<Connection, StoreError> {
    let runtime_dir = data_dir.join("runtime");
    match fs::symlink_metadata(&runtime_dir) {
        Ok(_) => {
            evertrace_capture::ConfinedRoot::open_owned_private(&runtime_dir)
                .map_err(|_| StoreError::StoreCorrupt)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(0o700)
                .create(&runtime_dir)
                .map_err(|_| StoreError::Io)?;
        }
        Err(_) => return Err(StoreError::Io),
    }
    let db_path = vitality_db_path(data_dir);
    if let Ok(meta) = fs::symlink_metadata(&db_path)
        && !meta.file_type().is_file()
    {
        return Err(StoreError::StoreCorrupt);
    }
    let conn = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| StoreError::Io)?;
    fs::set_permissions(&db_path, Permissions::from_mode(0o600)).map_err(|_| StoreError::Io)?;
    conn.busy_timeout(BUSY_TIMEOUT)
        .map_err(|_| StoreError::Io)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS vitality_meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS memory_vitality (
             object_kind TEXT NOT NULL,
             object_id TEXT NOT NULL,
             state TEXT NOT NULL,
             last_strong_use_at_us INTEGER NOT NULL DEFAULT 0,
             strong_use_count INTEGER NOT NULL DEFAULT 0,
             last_weak_hit_at_us INTEGER NOT NULL DEFAULT 0,
             weak_streak INTEGER NOT NULL DEFAULT 0,
             last_corroborated_at_us INTEGER NOT NULL DEFAULT 0,
             manual_wake_at_us INTEGER NOT NULL DEFAULT 0,
             dormant_at_us INTEGER,
             dormant_reason TEXT,
             fade_multiplier_bps INTEGER NOT NULL DEFAULT 10000,
             updated_at_us INTEGER NOT NULL,
             PRIMARY KEY (object_kind, object_id)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS idx_memory_vitality_state
             ON memory_vitality (state, object_kind);
         CREATE TABLE IF NOT EXISTS proposal_audit_counts (
             proposal_id TEXT PRIMARY KEY,
             proposal_revision_id TEXT NOT NULL,
             deep_dream_ignore_count INTEGER NOT NULL DEFAULT 0,
             updated_at_us INTEGER NOT NULL
         ) WITHOUT ROWID;",
    )
    .map_err(|_| StoreError::Io)?;
    Ok(conn)
}

fn read_meta(conn: &Connection, key: &str) -> Result<Option<String>, StoreError> {
    conn.query_row(
        "SELECT value FROM vitality_meta WHERE key = ?1",
        params![key],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| StoreError::Io)
}

fn set_meta(conn: &Connection, key: &str, value: &str) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO vitality_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map_err(|_| StoreError::Io)?;
    Ok(())
}

fn initialize_and_load(
    conn: &Connection,
    identity: &str,
    current_frontier: u64,
) -> Result<VitalityMemState, StoreError> {
    let saved_version = read_meta(conn, "schema_version")?;
    let saved_identity = read_meta(conn, "db_file_identity")?;
    let saved_frontier = read_meta(conn, "last_seen_frontier")?
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let needs_reset = saved_version.as_deref() != Some(SCHEMA_VERSION)
        || saved_identity.as_deref() != Some(identity)
        || current_frontier < saved_frontier;
    if needs_reset {
        conn.execute_batch("DELETE FROM memory_vitality; DELETE FROM proposal_audit_counts;")
            .map_err(|_| StoreError::Io)?;
        set_meta(conn, "schema_version", SCHEMA_VERSION)?;
        set_meta(conn, "db_file_identity", identity)?;
        set_meta(conn, "last_seen_frontier", &current_frontier.to_string())?;
        set_meta(conn, "last_sweep_at_us", "0")?;
        return Ok(VitalityMemState::default());
    }
    if current_frontier > saved_frontier {
        set_meta(conn, "last_seen_frontier", &current_frontier.to_string())?;
    }
    let last_sweep_at_us = read_meta(conn, "last_sweep_at_us")?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let mut mem = VitalityMemState {
        last_sweep_at_us,
        ..Default::default()
    };
    {
        let mut stmt = conn
            .prepare(
                "SELECT object_kind, object_id, state, last_strong_use_at_us, strong_use_count,
                        last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
                        dormant_at_us, dormant_reason, fade_multiplier_bps, updated_at_us
                 FROM memory_vitality",
            )
            .map_err(|_| StoreError::Io)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, u32>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, u8>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, Option<i64>>(9)?,
                    row.get::<_, Option<String>>(10)?,
                    row.get::<_, u16>(11)?,
                    row.get::<_, i64>(12)?,
                ))
            })
            .map_err(|_| StoreError::Io)?;
        for item in rows {
            let (
                kind_s,
                object_id,
                state_s,
                last_strong_use_at_us,
                strong_use_count,
                last_weak_hit_at_us,
                weak_streak,
                last_corroborated_at_us,
                manual_wake_at_us,
                dormant_at_us,
                dormant_reason_s,
                fade_multiplier_bps,
                updated_at_us,
            ) = item.map_err(|_| StoreError::Io)?;
            let Some(kind) = VitalityObjectKind::parse(&kind_s) else {
                continue;
            };
            let state = match state_s.as_str() {
                "active" => MemoryVitalityState::Active,
                "fading" => MemoryVitalityState::Fading,
                "dormant" => MemoryVitalityState::Dormant,
                _ => continue,
            };
            mem.entries.insert(
                (kind, object_id),
                VitalityEntry {
                    state,
                    last_strong_use_at_us,
                    strong_use_count,
                    last_weak_hit_at_us,
                    weak_streak,
                    last_corroborated_at_us,
                    manual_wake_at_us,
                    dormant_at_us,
                    dormant_reason: dormant_reason_s.as_deref().and_then(DormantReason::parse),
                    fade_multiplier_bps: fade_multiplier_bps.min(FULL_FADE_BPS),
                    updated_at_us,
                },
            );
        }
    }
    {
        let mut stmt = conn
            .prepare(
                "SELECT proposal_id, proposal_revision_id, deep_dream_ignore_count, updated_at_us
                 FROM proposal_audit_counts",
            )
            .map_err(|_| StoreError::Io)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    ProposalAuditRecord {
                        proposal_revision_id: row.get(1)?,
                        deep_dream_ignore_count: row.get(2)?,
                        updated_at_us: row.get(3)?,
                    },
                ))
            })
            .map_err(|_| StoreError::Io)?;
        for item in rows {
            let (id, rec) = item.map_err(|_| StoreError::Io)?;
            mem.proposal_audits.insert(id, rec);
        }
    }
    Ok(mem)
}

fn writer_loop(mut conn: Connection, rx: mpsc::Receiver<WriteOp>) {
    while let Ok(op) = rx.recv() {
        match op {
            WriteOp::UpsertBatch {
                entries,
                prune,
                sweep_at_us,
                ack,
            } => {
                let res = persist_batch(&mut conn, &entries, &prune, sweep_at_us);
                if let Some(ack) = ack {
                    let _ = ack.send(res);
                }
            }
            WriteOp::UpsertProposalAudit {
                proposal_id,
                record,
                ack,
            } => {
                let res = conn
                    .execute(
                        "INSERT INTO proposal_audit_counts
                         (proposal_id, proposal_revision_id, deep_dream_ignore_count, updated_at_us)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(proposal_id) DO UPDATE SET
                             proposal_revision_id = excluded.proposal_revision_id,
                             deep_dream_ignore_count = excluded.deep_dream_ignore_count,
                             updated_at_us = excluded.updated_at_us",
                        params![
                            proposal_id,
                            record.proposal_revision_id,
                            record.deep_dream_ignore_count,
                            record.updated_at_us,
                        ],
                    )
                    .map(|_| ())
                    .map_err(|_| StoreError::Io);
                if let Some(ack) = ack {
                    let _ = ack.send(res);
                }
            }
            WriteOp::PruneProposalAudits { proposal_ids, ack } => {
                let res = persist_prune_proposals(&mut conn, &proposal_ids);
                if let Some(ack) = ack {
                    let _ = ack.send(res);
                }
            }
            WriteOp::UpdateFrontier { frontier } => {
                let saved = read_meta(&conn, "last_seen_frontier")
                    .ok()
                    .flatten()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                if frontier > saved {
                    let _ = set_meta(&conn, "last_seen_frontier", &frontier.to_string());
                }
            }
            WriteOp::Flush { ack } => {
                let _ = ack.send(Ok(()));
            }
        }
    }
}

fn persist_batch(
    conn: &mut Connection,
    entries: &[(VitalityKey, VitalityEntry)],
    prune: &[VitalityKey],
    sweep_at_us: Option<i64>,
) -> Result<(), StoreError> {
    let tx = conn.transaction().map_err(|_| StoreError::Io)?;
    if !entries.is_empty() {
        let mut stmt = tx
            .prepare(
                "INSERT INTO memory_vitality (
                     object_kind, object_id, state, last_strong_use_at_us, strong_use_count,
                     last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
                     dormant_at_us, dormant_reason, fade_multiplier_bps, updated_at_us
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(object_kind, object_id) DO UPDATE SET
                     state = excluded.state,
                     last_strong_use_at_us = excluded.last_strong_use_at_us,
                     strong_use_count = excluded.strong_use_count,
                     last_weak_hit_at_us = excluded.last_weak_hit_at_us,
                     weak_streak = excluded.weak_streak,
                     last_corroborated_at_us = excluded.last_corroborated_at_us,
                     manual_wake_at_us = excluded.manual_wake_at_us,
                     dormant_at_us = excluded.dormant_at_us,
                     dormant_reason = excluded.dormant_reason,
                     fade_multiplier_bps = excluded.fade_multiplier_bps,
                     updated_at_us = excluded.updated_at_us",
            )
            .map_err(|_| StoreError::Io)?;
        for ((kind, object_id), e) in entries {
            stmt.execute(params![
                kind.as_str(),
                object_id,
                e.state.as_str(),
                e.last_strong_use_at_us,
                e.strong_use_count,
                e.last_weak_hit_at_us,
                e.weak_streak,
                e.last_corroborated_at_us,
                e.manual_wake_at_us,
                e.dormant_at_us,
                e.dormant_reason.map(DormantReason::as_str),
                e.fade_multiplier_bps,
                e.updated_at_us,
            ])
            .map_err(|_| StoreError::Io)?;
        }
    }
    if !prune.is_empty() {
        let mut del = tx
            .prepare("DELETE FROM memory_vitality WHERE object_kind = ?1 AND object_id = ?2")
            .map_err(|_| StoreError::Io)?;
        for (kind, object_id) in prune {
            del.execute(params![kind.as_str(), object_id])
                .map_err(|_| StoreError::Io)?;
        }
    }
    if let Some(sweep_at) = sweep_at_us {
        tx.execute(
            "INSERT INTO vitality_meta (key, value) VALUES ('last_sweep_at_us', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![sweep_at.to_string()],
        )
        .map_err(|_| StoreError::Io)?;
    }
    tx.commit().map_err(|_| StoreError::Io)
}

fn persist_prune_proposals(conn: &mut Connection, ids: &[String]) -> Result<(), StoreError> {
    let tx = conn.transaction().map_err(|_| StoreError::Io)?;
    {
        let mut del = tx
            .prepare("DELETE FROM proposal_audit_counts WHERE proposal_id = ?1")
            .map_err(|_| StoreError::Io)?;
        for id in ids {
            del.execute(params![id]).map_err(|_| StoreError::Io)?;
        }
    }
    tx.commit().map_err(|_| StoreError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vitality_store_persists_across_restarts_and_resets_on_db_identity_or_frontier_rollback() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();

        let store = VitalityStore::open(dir.path(), (10, 20), 50).unwrap();
        let meta = fs::symlink_metadata(vitality_db_path(dir.path())).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let atom_key = (VitalityObjectKind::Atom, "atom-1".to_owned());
        let mut dormant = VitalityEntry::fresh_active(1_000);
        dormant.state = MemoryVitalityState::Dormant;
        dormant.dormant_at_us = Some(1_000);
        dormant.dormant_reason = Some(DormantReason::IdleExpired);
        dormant.fade_multiplier_bps = 7_000;
        store
            .apply_sweep_batch(
                vec![(atom_key.clone(), dormant)],
                Vec::new(),
                Vec::new(),
                1_000,
            )
            .unwrap();
        assert!(store.overlay().dormant_ids.contains("atom-1"));

        // Weak hits must never wake a dormant item.
        store.record_weak_hits(vec![atom_key.clone()], 3, 2_000);
        store.flush().unwrap();
        assert_eq!(
            store
                .entry(VitalityObjectKind::Atom, "atom-1")
                .unwrap()
                .state,
            MemoryVitalityState::Dormant
        );

        // Proposal ignore count increments per unchanged revision and resets on new revision.
        assert_eq!(
            store
                .increment_proposal_ignore("prop-1".into(), "rev-1".into(), 2_000)
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .increment_proposal_ignore("prop-1".into(), "rev-1".into(), 2_100)
                .unwrap(),
            2
        );
        assert_eq!(store.proposal_ignore_count("prop-1", "rev-1"), 2);
        assert_eq!(store.proposal_ignore_count("prop-1", "rev-2"), 0);
        store.shutdown();

        // Normal restart with same (dev, ino) and advancing frontier preserves state.
        let reopened = VitalityStore::open(dir.path(), (10, 20), 60).unwrap();
        assert_eq!(reopened.last_sweep_at_us(), 1_000);
        assert_eq!(
            reopened
                .entry(VitalityObjectKind::Atom, "atom-1")
                .unwrap()
                .state,
            MemoryVitalityState::Dormant
        );
        assert_eq!(reopened.proposal_ignore_count("prop-1", "rev-1"), 2);
        reopened
            .wake_manual(VitalityObjectKind::Atom, "atom-1".into(), 3_000)
            .unwrap();
        assert_eq!(
            reopened
                .entry(VitalityObjectKind::Atom, "atom-1")
                .unwrap()
                .state,
            MemoryVitalityState::Active
        );
        reopened.shutdown();

        // Restoring a backup changes (dev, ino) -> cleanly resets sidecar state.
        let replaced = VitalityStore::open(dir.path(), (10, 99), 60).unwrap();
        assert!(replaced.entry(VitalityObjectKind::Atom, "atom-1").is_none());
        assert_eq!(replaced.last_sweep_at_us(), 0);
        replaced
            .wake_manual(VitalityObjectKind::Atom, "atom-2".into(), 4_000)
            .unwrap();
        replaced.shutdown();

        // Frontier rollback with same (dev, ino) also cleanly resets sidecar state.
        let rolled_back = VitalityStore::open(dir.path(), (10, 99), 10).unwrap();
        assert!(
            rolled_back
                .entry(VitalityObjectKind::Atom, "atom-2")
                .is_none()
        );
    }
}
