use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_capture::{
    CasDigest, ConfinedEntryType, ConfinedFileIdentity, ConfinedReadError, ConfinedRoot,
};
use evertrace_codex::{
    CodexCapabilities, QualifiedSessionCatalogRoot, SessionCatalogRootError,
    SessionCatalogRootKind, SessionCatalogRootState, policy::RepositoryTrustState,
    qualify_requested_session_root, source_time::source_timestamp_us,
};
use evertrace_domain::{
    evidence::SourceRevision,
    ids::{CommandId, JobId, RequestId},
};
use evertrace_store::{
    BodyStateReason, DurableJob, EventScope, JobBudget, JobStatus, JobTerminalAudit,
    JobTerminalOutcome, JobTerminalReason, JournalCommand, JournalEventDraft, JournalPayload,
    MetadataState, ProspectiveSourceOrigin, SessionAccessDecision, SessionBodyState,
    SessionImportCurrent, SessionImportCurrentView, SessionImportEvent, SessionImportEventKind,
    SessionMetadata, SourceKind, SourceObservationGuard, SourceObservationGuardInput,
    SourceObservationGuardSelector, SourceObservationProgress, SourceObservationRepositorySelector,
    SourceObservationS11Facts, SourceObservationS11Selector, WorkspaceResolutionKind,
    repository::RepositoryCurrentView,
};
use thiserror::Error;
use tokio::sync::{Mutex, OwnedMutexGuard, RwLock};
#[cfg(test)]
use tokio::sync::{Semaphore, mpsc};

use crate::{WriterActorError, WriterHandle};

pub(crate) use evertrace_codex::session_import::MAX_RECORD_BYTES;
const SOURCE_FORMAT: &str = "codex_rollout_jsonl_v1";
pub(crate) const PI_SOURCE_FORMAT: &str = evertrace_pi::PI_SOURCE_FORMAT;
pub(crate) const AGY_SOURCE_FORMAT: &str = evertrace_agy::AGY_SOURCE_FORMAT;

pub(crate) struct NormalizedSessionHeader {
    pub id: String,
    pub session_id: Option<String>,
    pub timestamp: String,
    pub cwd: Option<String>,
    pub originator: Option<String>,
    pub model_provider: Option<String>,
    pub git: SessionGit,
    pub has_parent_session: bool,
}

pub(crate) fn is_active_prospective_session(
    current: &SessionImportCurrent,
    ready_root_kinds: &[SessionCatalogRootKind],
) -> bool {
    session_root_kind_for_format(&current.metadata.source_format)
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

pub(crate) fn session_root_kind_for_format(format: &str) -> Option<SessionCatalogRootKind> {
    match format {
        SOURCE_FORMAT => Some(SessionCatalogRootKind::CodexSessions),
        PI_SOURCE_FORMAT => Some(SessionCatalogRootKind::PiSessions),
        AGY_SOURCE_FORMAT => Some(SessionCatalogRootKind::AgySessions),
        _ => None,
    }
}

pub(crate) fn parse_transcript_path(
    transcript: &str,
) -> Result<(SessionCatalogRootKind, PathBuf, PathBuf), SessionCatalogError> {
    if let Ok((root, relative)) = evertrace_codex::session_import::native_session_path(transcript) {
        return Ok((SessionCatalogRootKind::CodexSessions, root, relative));
    }
    if let Ok((root, relative)) = evertrace_pi::session_import::pi_session_path(transcript) {
        return Ok((SessionCatalogRootKind::PiSessions, root, relative));
    }
    if let Ok((root, relative)) = evertrace_agy::session_import::agy_session_path(transcript) {
        return Ok((SessionCatalogRootKind::AgySessions, root, relative));
    }
    Err(SessionCatalogError::Unsupported)
}

pub(crate) fn source_ids_from_name(
    root_kind: SessionCatalogRootKind,
    name: &str,
) -> Result<(String, String), SessionCatalogError> {
    match root_kind {
        SessionCatalogRootKind::CodexSessions => {
            let (thread, rollout) = evertrace_codex::session_import::rollout_ids_from_name(name)
                .map_err(|_| SessionCatalogError::Unsupported)?;
            let source_instance_id = format!("session-rollout:{thread}:{rollout}");
            Ok((thread, source_instance_id))
        }
        SessionCatalogRootKind::PiSessions => {
            let session_id = evertrace_pi::session_import::session_id_from_name(name)
                .map_err(|_| SessionCatalogError::Unsupported)?;
            let source_instance_id = format!("session-pi:{session_id}");
            Ok((session_id, source_instance_id))
        }
        SessionCatalogRootKind::AgySessions => Err(SessionCatalogError::Unsupported),
    }
}

pub(crate) fn source_ids_from_relative(
    root_kind: SessionCatalogRootKind,
    relative: &Path,
) -> Result<(String, String), SessionCatalogError> {
    match root_kind {
        SessionCatalogRootKind::AgySessions => {
            let session_id = evertrace_agy::session_import::conversation_id_from_relative(relative)
                .map_err(|_| SessionCatalogError::Unsupported)?;
            let source_instance_id = format!("session-agy:{session_id}");
            Ok((session_id, source_instance_id))
        }
        SessionCatalogRootKind::CodexSessions | SessionCatalogRootKind::PiSessions => {
            let name = relative
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or(SessionCatalogError::Unsupported)?;
            source_ids_from_name(root_kind, name)
        }
    }
}

pub(crate) fn qualified_roots_for_kind(
    report: &CodexCapabilities,
    root_kind: SessionCatalogRootKind,
) -> Vec<QualifiedSessionCatalogRoot> {
    report
        .session_catalog_roots()
        .iter()
        .filter(|root| root.root_kind == root_kind && root.state == SessionCatalogRootState::Ready)
        .filter_map(|root| root.canonical_absolute_path.as_deref())
        .filter_map(|path| qualify_requested_session_root(report, root_kind, Path::new(path)).ok())
        .collect()
}

pub(crate) enum ExternalSliceError {
    Limit,
    Unavailable,
}

/// Reads and re-protects an `ExternalIndexed` session transcript byte range on demand
/// from one of the confined external source roots, verifying the protected CAS digest
/// and revalidating file identity before returning.
pub(crate) fn read_external_indexed_protected_bytes(
    cas_dir: &Path,
    roots: &[PathBuf],
    relative: &Path,
    receipt: &evertrace_domain::evidence::SourceReceipt,
    max_bytes: Option<u64>,
    deadline: Instant,
    mut check: impl FnMut() -> Result<(), ExternalSliceError>,
) -> Result<Vec<u8>, ExternalSliceError> {
    let byte_range = receipt
        .source_byte_range
        .as_ref()
        .ok_or(ExternalSliceError::Unavailable)?;
    let raw_len = byte_range
        .end
        .checked_sub(byte_range.start)
        .filter(|&len| len > 0 && len <= MAX_RECORD_BYTES as u64 + 1)
        .ok_or(ExternalSliceError::Unavailable)?;
    if max_bytes.is_some_and(|limit| raw_len > limit) {
        return Err(ExternalSliceError::Limit);
    }
    let keys_dir = cas_dir
        .parent()
        .ok_or(ExternalSliceError::Unavailable)?
        .join("keys");
    let key = evertrace_capture::DeviceKeyStore::new(keys_dir)
        .load()
        .map_err(|_| ExternalSliceError::Unavailable)?;
    let expected_digest = evertrace_capture::CasStore::parse_digest(&receipt.cas_ref)
        .map_err(|_| ExternalSliceError::Unavailable)?;

    for root_path in roots {
        check()?;
        let Ok(root) = ConfinedRoot::open_external_source(root_path) else {
            continue;
        };
        let Ok(Some(identity)) = root.probe_regular_file(relative, deadline) else {
            continue;
        };
        if identity.size < byte_range.end {
            continue;
        }
        let Ok(chunk) = root.read_range(
            relative,
            identity,
            byte_range.start,
            raw_len as usize,
            deadline,
        ) else {
            continue;
        };
        if chunk.bytes.len() as u64 != raw_len {
            continue;
        }
        let raw_line = chunk.bytes.strip_suffix(b"\n").unwrap_or(&chunk.bytes);
        let Ok(protected) = evertrace_capture::protect(raw_line, &key) else {
            continue;
        };
        let bytes = protected.protected_bytes();
        if max_bytes.is_some_and(|limit| bytes.len() as u64 > limit) {
            return Err(ExternalSliceError::Limit);
        }
        if CasDigest::for_protected_bytes(bytes) != expected_digest {
            continue;
        }
        root.revalidate_file(relative, identity)
            .map_err(|_| ExternalSliceError::Unavailable)?;
        check()?;
        return Ok(bytes.to_vec());
    }
    Err(ExternalSliceError::Unavailable)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionCatalogBudget {
    pub max_entries: usize,
    pub max_metadata_bytes: usize,
    pub deadline: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogedSession {
    pub session_id: String,
    pub source_instance_id: String,
    pub metadata: SessionMetadata,
    pub has_parent_session: bool,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SessionCatalogError {
    #[error("session catalog authority is unavailable")]
    Unavailable,
    #[error("session catalog layout is unsupported")]
    Unsupported,
    #[error("session catalog budget is exhausted")]
    Budget,
    #[error("session catalog changed during the read")]
    Changed,
}

pub use evertrace_protocol::command::SessionImportAdminAction;
pub use evertrace_protocol::response::SessionImportAdminResponse as SessionImportAdminOutcome;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SessionImportServiceError {
    #[error("session import scope or authority is unavailable")]
    Unavailable,
    #[error("session import state is corrupt")]
    Corrupt,
    #[error("session import writer failed")]
    Writer,
    #[error("session import command is invalid")]
    InvalidCommand,
    #[error("session import frontier changed")]
    StaleFrontier,
}

#[derive(Clone)]
pub struct SessionImportAdminService {
    writer: WriterHandle,
    report: Arc<RwLock<Option<CodexCapabilities>>>,
    effective_config_hash: [u8; 32],
}

#[derive(Clone)]
pub struct SessionCatalogService {
    writer: WriterHandle,
    effective_config_hash: [u8; 32],
    cursor: Arc<Mutex<CatalogCursor>>,
    #[cfg(test)]
    observation_commit_seam: Option<Arc<ObservationCommitSeam>>,
}

pub struct SourceObservationPermit {
    _cursor: OwnedMutexGuard<CatalogCursor>,
    deadline: Instant,
}

#[cfg(test)]
#[derive(Clone)]
struct ObservationCommitSeam {
    prepared: mpsc::UnboundedSender<u64>,
    release: Arc<Semaphore>,
}

#[cfg(test)]
impl ObservationCommitSeam {
    async fn pause(&self, frontier: u64) {
        let _ = self.prepared.send(frontier);
        self.release
            .acquire()
            .await
            .expect("observation test seam remains open")
            .forget();
    }
}

const MAX_PENDING_FRESH_SESSIONS: usize = 64;
const PENDING_FRESH_TTL: Duration = Duration::from_secs(600);
const MAX_LIVE_TAIL_PROBES: usize = 64;
const MAX_CLOSED_FENCE_SCANS: usize = 64;
const TAIL_SCAN_CHUNK_BYTES: usize = 64 * 1024;
const MAX_NON_AGY_TAIL_SCAN_BYTES: usize = 16 * 1024 * 1024 + 1;

#[derive(Clone, Debug)]
struct PendingFreshSession {
    cwd: String,
    has_parent_session: bool,
    registered_at: Instant,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum TailProbeKind {
    ProspectiveStart,
    LiveAppend,
}

#[derive(Clone, Debug)]
struct LiveTailProbe {
    source_revision: SourceRevision,
    file_identity: (u64, u64),
    start: u64,
    scanned_to: u64,
    touched_at: Instant,
}

#[derive(Clone, Debug)]
pub(crate) struct ClosedFenceScanState {
    source_instance_id: Option<String>,
    source_revision: SourceRevision,
    file_identity: (u64, u64),
    observed_end: u64,
    scanned_to: u64,
    touched_at: Instant,
}

#[derive(Default)]
pub(crate) struct ClosedFenceScanCache {
    entries: BTreeMap<String, ClosedFenceScanState>,
}

impl ClosedFenceScanCache {
    pub(crate) fn remove(&mut self, source_key: &str) {
        self.entries.remove(source_key);
    }

    fn valid_scanned_to(
        &mut self,
        source_key: &str,
        current: &SessionImportCurrent,
        identity: ConfinedFileIdentity,
        observed_end: u64,
    ) -> Option<u64> {
        let file_identity = (identity.device, identity.inode);
        let valid = self.entries.get(source_key).and_then(|state| {
            (state.source_instance_id == current.source_instance_id
                && state.source_revision == current.metadata.source_revision
                && state.file_identity == file_identity
                && state.observed_end == observed_end
                && identity.size >= state.scanned_to
                && state.scanned_to >= observed_end)
                .then_some(state.scanned_to)
        });
        if valid.is_none() {
            self.entries.remove(source_key);
        }
        valid
    }

    fn save(
        &mut self,
        source_key: &str,
        current: &SessionImportCurrent,
        identity: ConfinedFileIdentity,
        observed_end: u64,
        scanned_to: u64,
    ) {
        if !self.entries.contains_key(source_key)
            && self.entries.len() >= MAX_CLOSED_FENCE_SCANS
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.touched_at)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            source_key.to_owned(),
            ClosedFenceScanState {
                source_instance_id: current.source_instance_id.clone(),
                source_revision: current.metadata.source_revision.clone(),
                file_identity: (identity.device, identity.inode),
                observed_end,
                scanned_to,
                touched_at: Instant::now(),
            },
        );
    }
}

#[derive(Clone, Default)]
struct CatalogCursor {
    roots: BTreeMap<(SessionCatalogRootKind, PathBuf), RootCatalogCursor>,
    live_after: Option<String>,
    pending_fresh: BTreeMap<(SessionCatalogRootKind, String, String), PendingFreshSession>,
    live_tail_probes: BTreeMap<(String, TailProbeKind), LiveTailProbe>,
}

impl CatalogCursor {
    fn prune_expired_fresh(&mut self) -> Instant {
        let now = Instant::now();
        self.pending_fresh.retain(|_, entry| {
            now.saturating_duration_since(entry.registered_at) < PENDING_FRESH_TTL
        });
        now
    }

    fn register_fresh(
        &mut self,
        root_kind: SessionCatalogRootKind,
        session_id: &str,
        canonical_transcript_path: &str,
        cwd: &str,
        has_parent_session: bool,
    ) {
        let now = self.prune_expired_fresh();
        let key = (
            root_kind,
            session_id.to_owned(),
            canonical_transcript_path.to_owned(),
        );
        let sticky_parent = self
            .pending_fresh
            .get(&key)
            .is_some_and(|entry| entry.has_parent_session)
            || has_parent_session;
        if !self.pending_fresh.contains_key(&key)
            && self.pending_fresh.len() >= MAX_PENDING_FRESH_SESSIONS
            && let Some(oldest_key) = self
                .pending_fresh
                .iter()
                .min_by_key(|(_, entry)| entry.registered_at)
                .map(|(k, _)| k.clone())
        {
            self.pending_fresh.remove(&oldest_key);
        }
        self.pending_fresh.insert(
            key,
            PendingFreshSession {
                cwd: cwd.to_owned(),
                has_parent_session: sticky_parent,
                registered_at: now,
            },
        );
    }

    fn is_pending_fresh_child(
        &mut self,
        root_kind: SessionCatalogRootKind,
        session_id: &str,
        canonical_transcript_path: &str,
    ) -> bool {
        self.prune_expired_fresh();
        let key = (
            root_kind,
            session_id.to_owned(),
            canonical_transcript_path.to_owned(),
        );
        self.pending_fresh
            .get(&key)
            .is_some_and(|entry| entry.has_parent_session)
    }

    fn has_matching_fresh(
        &mut self,
        root_kind: SessionCatalogRootKind,
        session_id: &str,
        canonical_transcript_path: &str,
        cwd: &str,
        has_parent_session: bool,
    ) -> bool {
        self.prune_expired_fresh();
        let key = (
            root_kind,
            session_id.to_owned(),
            canonical_transcript_path.to_owned(),
        );
        self.pending_fresh.get(&key).is_some_and(|entry| {
            !entry.has_parent_session
                && !has_parent_session
                && (entry.cwd == cwd
                    || (root_kind == SessionCatalogRootKind::AgySessions
                        && Path::new(&entry.cwd).starts_with(Path::new(cwd))))
        })
    }

    fn remove_fresh(
        &mut self,
        root_kind: SessionCatalogRootKind,
        session_id: &str,
        canonical_transcript_path: &str,
    ) {
        self.pending_fresh.remove(&(
            root_kind,
            session_id.to_owned(),
            canonical_transcript_path.to_owned(),
        ));
    }

    fn agy_fresh_cwds(&mut self) -> BTreeMap<String, String> {
        self.prune_expired_fresh();
        self.pending_fresh
            .iter()
            .filter_map(|((kind, _, transcript_path), entry)| {
                (*kind == SessionCatalogRootKind::AgySessions)
                    .then(|| (transcript_path.clone(), entry.cwd.clone()))
            })
            .collect()
    }
}

#[derive(Clone, Default)]
struct RootCatalogCursor {
    after: Option<String>,
    round_root: Option<(u64, u64)>,
    recovery: BTreeMap<String, SourceObservation>,
    recovery_after: Option<String>,
}

impl CatalogCursor {
    fn root_mut(
        &mut self,
        root_kind: SessionCatalogRootKind,
        path: &Path,
    ) -> &mut RootCatalogCursor {
        self.roots
            .entry((root_kind, path.to_path_buf()))
            .or_default()
    }

    fn invalidate_root(&mut self, root_kind: SessionCatalogRootKind, path: &Path) {
        if let Some(cursor) = self.roots.get_mut(&(root_kind, path.to_path_buf())) {
            cursor.invalidate();
        }
    }

    fn invalidate_all(&mut self) {
        for cursor in self.roots.values_mut() {
            cursor.invalidate();
        }
        self.live_tail_probes.clear();
    }

    fn take_valid_tail_probe(
        &mut self,
        source_key: &str,
        kind: TailProbeKind,
        source_revision: &SourceRevision,
        identity: ConfinedFileIdentity,
        start: u64,
    ) -> Option<u64> {
        let key = (source_key.to_owned(), kind);
        let file_identity = (identity.device, identity.inode);
        let valid_scanned_to = self.live_tail_probes.get(&key).and_then(|probe| {
            (probe.source_revision == *source_revision
                && probe.file_identity == file_identity
                && probe.start == start
                && identity.size >= probe.scanned_to)
                .then_some(probe.scanned_to)
        });
        if valid_scanned_to.is_none() {
            self.live_tail_probes.remove(&key);
        }
        valid_scanned_to
    }

    fn set_tail_probe(
        &mut self,
        source_key: &str,
        kind: TailProbeKind,
        source_revision: &SourceRevision,
        identity: ConfinedFileIdentity,
        start: u64,
        scanned_to: u64,
    ) {
        let key = (source_key.to_owned(), kind);
        if !self.live_tail_probes.contains_key(&key)
            && self.live_tail_probes.len() >= MAX_LIVE_TAIL_PROBES
            && let Some(oldest_key) = self
                .live_tail_probes
                .iter()
                .min_by_key(|(_, entry)| entry.touched_at)
                .map(|(k, _)| k.clone())
        {
            self.live_tail_probes.remove(&oldest_key);
        }
        self.live_tail_probes.insert(
            key,
            LiveTailProbe {
                source_revision: source_revision.clone(),
                file_identity: (identity.device, identity.inode),
                start,
                scanned_to,
                touched_at: Instant::now(),
            },
        );
    }

    fn clear_tail_probe(&mut self, source_key: &str, kind: TailProbeKind) {
        self.live_tail_probes.remove(&(source_key.to_owned(), kind));
    }

    fn clear_source_tail_probes(&mut self, source_key: &str) {
        self.clear_tail_probe(source_key, TailProbeKind::ProspectiveStart);
        self.clear_tail_probe(source_key, TailProbeKind::LiveAppend);
    }
}

#[derive(Clone, Default)]
struct SourceObservation {
    unique: Option<CatalogedSession>,
    conflicting: bool,
}

impl SourceObservation {
    fn observe(&mut self, item: &CatalogedSession) {
        if let Some(previous) = &self.unique {
            if previous.metadata.source_path != item.metadata.source_path
                || previous.metadata.source_fingerprint != item.metadata.source_fingerprint
            {
                self.conflicting = true;
            }
        } else {
            self.unique = Some(item.clone());
        }
    }
}

impl RootCatalogCursor {
    fn begin_round(
        &mut self,
        root_kind: SessionCatalogRootKind,
        current: &SessionImportCurrentView,
        root: ConfinedFileIdentity,
    ) {
        let identity = (root.device, root.inode);
        if self.after.is_some() {
            if self.round_root != Some(identity) {
                self.invalidate();
            }
            return;
        }
        self.round_root = Some(identity);
        self.recovery.clear();
        let eligible = current.sessions.iter().filter(|(_, source)| {
            source.metadata.workspace_resolution_kind == WorkspaceResolutionKind::Unavailable
                && session_root_kind_for_format(&source.metadata.source_format) == Some(root_kind)
        });
        let mut last = None;
        for (key, _) in eligible
            .clone()
            .filter(|(key, _)| {
                self.recovery_after
                    .as_ref()
                    .is_none_or(|after| *key > after)
            })
            .chain(eligible.filter(|(key, _)| {
                self.recovery_after
                    .as_ref()
                    .is_some_and(|after| *key <= after)
            }))
            .take(16)
        {
            self.recovery
                .insert(key.clone(), SourceObservation::default());
            last = Some(key.clone());
        }
        if last.is_some() {
            self.recovery_after = last;
        }
    }

    fn invalidate(&mut self) {
        self.recovery.clear();
        self.round_root = None;
    }
}

impl SessionCatalogService {
    pub fn for_config(&self, config: &evertrace_domain::config::EffectiveConfig) -> Self {
        let mut operation = self.clone();
        operation.effective_config_hash = config.hash();
        operation
    }

    pub fn new(writer: WriterHandle, effective_config_hash: [u8; 32]) -> Self {
        Self {
            writer,
            effective_config_hash,
            cursor: Arc::new(Mutex::new(CatalogCursor::default())),
            #[cfg(test)]
            observation_commit_seam: None,
        }
    }

    #[cfg(test)]
    fn with_observation_commit_seam(mut self, seam: ObservationCommitSeam) -> Self {
        self.observation_commit_seam = Some(Arc::new(seam));
        self
    }

    pub async fn acquire_source_observation_permit(
        &self,
        deadline: Instant,
    ) -> Result<SourceObservationPermit, SessionImportServiceError> {
        tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            Arc::clone(&self.cursor).lock_owned(),
        )
        .await
        .map(|cursor| SourceObservationPermit {
            _cursor: cursor,
            deadline,
        })
        .map_err(|_| SessionImportServiceError::Unavailable)
    }

    pub async fn observe_native_session_source(
        &self,
        request_id: RequestId,
        report: &CodexCapabilities,
        session_id: &str,
        transcript_path: &str,
        source_reference: &str,
        deadline: Instant,
    ) -> Result<bool, SessionImportServiceError> {
        let permit = self.acquire_source_observation_permit(deadline).await?;
        self.observe_native_session_source_with_permit(
            request_id,
            report,
            session_id,
            transcript_path,
            source_reference,
            None,
            false,
            permit,
        )
        .await
    }

    pub async fn register_pending_fresh_session(
        &self,
        report: &CodexCapabilities,
        session_id: &str,
        transcript_path: &str,
        cwd: &str,
        deadline: Instant,
    ) -> Result<bool, SessionImportServiceError> {
        let mut permit = self.acquire_source_observation_permit(deadline).await?;
        self.register_pending_fresh_session_with_permit(
            report,
            session_id,
            transcript_path,
            cwd,
            false,
            &mut permit,
        )
    }

    pub fn register_pending_fresh_session_with_permit(
        &self,
        report: &CodexCapabilities,
        session_id: &str,
        transcript_path: &str,
        cwd: &str,
        has_parent_session: bool,
        permit: &mut SourceObservationPermit,
    ) -> Result<bool, SessionImportServiceError> {
        let deadline = permit.deadline;
        if Instant::now() >= deadline {
            return Err(SessionImportServiceError::Unavailable);
        }
        let (root_kind, root, relative) = parse_transcript_path(transcript_path)
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        if !matches!(
            root_kind,
            SessionCatalogRootKind::PiSessions | SessionCatalogRootKind::AgySessions
        ) {
            return Err(SessionImportServiceError::Unavailable);
        }
        let (parsed_id, _) = source_ids_from_relative(root_kind, &relative)
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        if parsed_id != session_id {
            return Err(SessionImportServiceError::Unavailable);
        }
        let canonical_path = root.join(&relative);
        let canonical_str = canonical_path
            .to_str()
            .ok_or(SessionImportServiceError::Unavailable)?;
        // Only pre-register when the transcript file genuinely does not exist yet on disk.
        match std::fs::symlink_metadata(&canonical_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Ok(false),
        }
        if !safe_pending_session_ancestor(&canonical_path) {
            return Err(SessionImportServiceError::Unavailable);
        }
        let Some(location) = crate::repository::workspace_git_location(Path::new(cwd), deadline)
            .map_err(|_| SessionImportServiceError::Unavailable)?
        else {
            return Ok(false);
        };
        let trusted = crate::repository::read_report_path_trust_before(
            report,
            location.worktree_path.to_str(),
            deadline,
        )
        .state
            == RepositoryTrustState::Trusted;
        if !trusted {
            return Ok(false);
        }
        permit._cursor.register_fresh(
            root_kind,
            session_id,
            canonical_str,
            cwd,
            has_parent_session,
        );
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn observe_native_session_source_with_permit(
        &self,
        request_id: RequestId,
        report: &CodexCapabilities,
        session_id: &str,
        transcript_path: &str,
        source_reference: &str,
        fresh_session_cwd: Option<&str>,
        hint_has_parent_session: bool,
        mut permit: SourceObservationPermit,
    ) -> Result<bool, SessionImportServiceError> {
        let deadline = permit.deadline;
        if Instant::now() >= deadline {
            return Err(SessionImportServiceError::Unavailable);
        }
        let validated_fresh_cwd = match fresh_session_cwd {
            Some(cwd) if evertrace_codex::binding::valid_lexical_absolute_path(cwd) => Some(cwd),
            Some(_) => return Err(SessionImportServiceError::Unavailable),
            None => None,
        };
        let budget = SessionCatalogBudget {
            max_entries: 8,
            max_metadata_bytes: 4 * 1024 * 1024,
            deadline,
        };
        let (root_kind, expected_root, relative) = parse_transcript_path(transcript_path)
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        let qualified = qualify_requested_session_root(report, root_kind, &expected_root)
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        let catalog = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.writer.session_catalog_current_context(),
        )
        .await
        .map_err(|_| SessionImportServiceError::Unavailable)?
        .map_err(map_writer)?;
        let frontier = catalog.frontier;
        let mut repositories = catalog.repositories;
        let relative = relative.to_string_lossy().into_owned();
        let canonical_transcript = qualified
            .path()
            .join(&relative)
            .to_string_lossy()
            .into_owned();
        let agy_config_dir = (root_kind == SessionCatalogRootKind::AgySessions)
            .then(|| agy_config_dir_for_brain_root(report, qualified.path()))
            .flatten();
        let mut agy_fresh_cwds = if root_kind == SessionCatalogRootKind::AgySessions {
            permit._cursor.agy_fresh_cwds()
        } else {
            BTreeMap::new()
        };
        if root_kind == SessionCatalogRootKind::AgySessions
            && let Some(cwd) = validated_fresh_cwd
        {
            agy_fresh_cwds
                .entry(canonical_transcript.clone())
                .or_insert_with(|| cwd.to_owned());
        }
        let mut page = CatalogPage::new(
            root_kind,
            qualified.path().to_path_buf(),
            agy_config_dir,
            agy_fresh_cwds,
            ConfinedRoot::open_external_source(qualified.path())
                .map_err(|_| SessionImportServiceError::Unavailable)?,
            budget,
        );
        let item = page
            .probe(&relative, &repositories)
            .map_err(|_| SessionImportServiceError::Unavailable)?
            .filter(|candidate| {
                candidate.session_id == session_id
                    && Path::new(&candidate.metadata.source_path) == Path::new(&relative)
            })
            .ok_or(SessionImportServiceError::Unavailable)?;
        let had_catalog_source = current_catalog_source(&catalog.sessions, &item).is_some();
        drop(catalog.sessions);
        let source_instance_id =
            evertrace_domain::evidence::SourceInstanceId::parse(item.source_instance_id.clone())
                .map_err(|_| SessionImportServiceError::Unavailable)?;
        let mut source_revision = item.metadata.source_revision.clone();
        let source_keys =
            BTreeSet::from([item.session_id.clone(), item.source_instance_id.clone()]);
        let mut raw_contexts = BTreeMap::new();
        let mut source_slots = BTreeMap::new();
        let mut source_progress = Vec::new();
        for key in source_keys {
            let context = tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.writer.session_import_context(&key),
            )
            .await
            .map_err(|_| SessionImportServiceError::Unavailable)?
            .map_err(map_writer)?;
            let Some(context) = context else {
                source_slots.insert(key, None);
                continue;
            };
            if context.current.source_key() != key {
                return Err(SessionImportServiceError::Corrupt);
            }
            let current = context.current.clone();
            let source = evertrace_domain::evidence::SourceInstanceId::parse(
                current.source_instance().to_owned(),
            )
            .map_err(|_| SessionImportServiceError::Corrupt)?;
            source_progress.push(SourceObservationProgress {
                source_instance_id: source,
                source_revision: current.metadata.source_revision.clone(),
                watermark: context.watermark.clone(),
                recorded_prefix_end: context.recorded_prefix_end,
            });
            source_slots.insert(key.clone(), Some(current));
            raw_contexts.insert(key, context);
        }
        let raw_sources = SessionImportCurrentView {
            frontier,
            sessions: raw_contexts
                .keys()
                .filter_map(|key| {
                    source_slots
                        .get(key)
                        .and_then(Option::as_ref)
                        .map(|current| (key.clone(), current.clone()))
                })
                .collect(),
        };
        let old = current_catalog_source(&raw_sources, &item).cloned();
        drop(raw_sources);
        if had_catalog_source && old.is_none() {
            return Err(SessionImportServiceError::Unavailable);
        }
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        if let Some(committed) = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.writer.committed_command(command_id),
        )
        .await
        .map_err(|_| SessionImportServiceError::Unavailable)?
        .map_err(map_writer)?
        {
            return if compatible_source_observation_replay(
                &committed,
                command_id,
                session_id,
                &source_instance_id,
                source_reference,
            ) {
                Ok(false)
            } else {
                Err(SessionImportServiceError::Corrupt)
            };
        }
        let mut retained_repository_ids = BTreeSet::new();
        if let Some(old) = &old {
            let context = raw_contexts
                .get(&old.source_key())
                .ok_or(SessionImportServiceError::Corrupt)?;
            if !matches!(
                old.body_state,
                SessionBodyState::NotImported | SessionBodyState::SourceReplaced
            ) || old.access_decision == Some(SessionAccessDecision::Revoked)
                || old.metadata.prospective_origin.is_some()
            {
                return Ok(false);
            }
            retained_repository_ids.extend(old.metadata.read_restrictions());
            if let Some(id) = old.metadata.resolved_repository_instance_id {
                retained_repository_ids.insert(id);
            }
            if context.watermark.is_some() || context.recorded_prefix_end.is_some() {
                return Ok(false);
            }
        }
        drop(raw_contexts);

        let mut metadata = item.metadata.clone();
        let location = workspace_location(&metadata, deadline)
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        let trusted = location.as_ref().is_some_and(|location| {
            crate::repository::read_report_path_trust_before(
                report,
                location.worktree_path.to_str(),
                deadline,
            )
            .state
                == RepositoryTrustState::Trusted
        });
        let effective_has_parent = item.has_parent_session
            || hint_has_parent_session
            || permit
                ._cursor
                .is_pending_fresh_child(root_kind, session_id, &canonical_transcript);
        let agy_child_session =
            root_kind == SessionCatalogRootKind::AgySessions && effective_has_parent;
        if !trusted || agy_child_session {
            return self
                .observe_source_metadata(
                    request_id,
                    &item,
                    location.as_ref(),
                    deadline,
                    budget.max_entries,
                )
                .await;
        }
        let location = location.ok_or(SessionImportServiceError::Corrupt)?;

        let mut workspace_hints = BTreeSet::new();
        if let Some(workspace) = metadata.workspace_hint.as_ref() {
            workspace_hints.insert(workspace.clone());
        }
        if let Some(old_workspace) = old
            .as_ref()
            .and_then(|current| current.metadata.workspace_hint.as_ref())
        {
            workspace_hints.insert(old_workspace.clone());
        }
        let repository_selector = SourceObservationRepositorySelector {
            identity: location.common_dir_filesystem,
            root_path: location.worktree_path.to_string_lossy().into_owned(),
            workspace_hints,
            retained_repository_ids,
        };
        let raw_repositories = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.writer
                .source_observation_authority_context(repository_selector.clone()),
        )
        .await
        .map_err(|_| SessionImportServiceError::Unavailable)?
        .map_err(map_writer)?;
        if repository_selector
            .retained_repository_ids
            .iter()
            .any(|id| !raw_repositories.repositories.contains_key(id))
        {
            return Err(SessionImportServiceError::Unavailable);
        }
        for (id, repository) in &raw_repositories.repositories {
            if !crate::repository::repository_read_gate(
                repository,
                raw_repositories.purged.contains(id),
            ) {
                return Ok(false);
            }
        }

        let occurred_at_us = now_us().map_err(|_| SessionImportServiceError::Corrupt)?;
        let mut payloads = Vec::new();
        let mut s11_preimage = None;
        crate::repository::with_probe_deadline(deadline, || {
            discover_source_repository(
                &metadata,
                &item.source_instance_id,
                RepositoryDiscoveryContext {
                    current: &mut repositories,
                    incomplete_history: &[],
                    occurred_at_us,
                    deadline,
                    payloads: &mut payloads,
                    location: Some(&location),
                    source_reference: Some(source_reference),
                    source_observation: Some(RepositoryDiscoverySourceObservation {
                        repository: &repository_selector,
                        selected: &mut s11_preimage,
                    }),
                },
            )
        })?;
        let snapshot = payloads.iter().find_map(|payload| match payload {
            JournalPayload::WorktreeSnapshotRecorded(snapshot)
                if snapshot.captured_at_us == occurred_at_us
                    && snapshot
                        .evidence_refs
                        .iter()
                        .any(|reference| reference == source_reference) =>
            {
                Some(snapshot.as_ref().clone())
            }
            _ => None,
        });
        let Some(snapshot) = snapshot else {
            return Ok(false);
        };
        let Some(snapshot_worktree) = repositories
            .worktrees
            .get(&snapshot.worktree_instance_id)
            .filter(|worktree| {
                worktree.lifecycle == evertrace_domain::repository::WorktreeLifecycle::Active
                    && worktree.current_path.as_deref() == location.worktree_path.to_str()
            })
            .cloned()
        else {
            return Ok(false);
        };
        if crate::repository::read_report_path_trust_before(
            report,
            location.worktree_path.to_str(),
            deadline,
        )
        .state
            != RepositoryTrustState::Trusted
        {
            return Ok(false);
        }
        let expected_source_instance = item.source_instance_id.clone();
        let final_item = page
            .probe(&relative, &repositories)
            .map_err(|_| SessionImportServiceError::Unavailable)?
            .filter(|candidate| {
                candidate.session_id == session_id
                    && candidate.source_instance_id == expected_source_instance
            })
            .ok_or(SessionImportServiceError::Unavailable)?;
        if final_item.source_instance_id != item.source_instance_id
            || final_item.metadata.source_path != item.metadata.source_path
        {
            return Err(SessionImportServiceError::Unavailable);
        }
        qualified
            .revalidate()
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        let identity = page
            .root
            .probe_regular_file(Path::new(&relative), deadline)
            .map_err(|_| SessionImportServiceError::Unavailable)?
            .ok_or(SessionImportServiceError::Unavailable)?;
        if final_item.metadata.source_revision != item.metadata.source_revision
            || final_item.metadata.workspace_hint != item.metadata.workspace_hint
            || final_item.has_parent_session != item.has_parent_session
            || (root_kind == SessionCatalogRootKind::AgySessions
                && (final_item.has_parent_session
                    || permit._cursor.is_pending_fresh_child(
                        root_kind,
                        session_id,
                        &canonical_transcript,
                    )))
            || final_item.metadata.source_fingerprint
                != session_source_fingerprint(identity).to_string()
        {
            return Err(SessionImportServiceError::Unavailable);
        }
        metadata = final_item.metadata;
        metadata.source_fingerprint = session_source_fingerprint(identity).to_string();
        metadata.source_revision = session_source_revision(identity)
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        if metadata.source_revision != source_revision {
            return Err(SessionImportServiceError::Unavailable);
        }
        metadata.file_size = identity.size;
        metadata.file_mtime_us = identity
            .mtime_seconds
            .checked_mul(1_000_000)
            .and_then(|value| {
                value.checked_add(i64::try_from(identity.mtime_nanoseconds / 1_000).ok()?)
            })
            .ok_or(SessionImportServiceError::Unavailable)?;
        if let Some(old) = &old {
            reconcile_source_revision(&old.metadata, &mut metadata)
                .map_err(|_| SessionImportServiceError::Unavailable)?;
            if metadata.source_revision == old.metadata.source_revision
                && workspace_resolution_inputs_agree(&old.metadata, &metadata)
                && (old.metadata.workspace_resolution_kind == WorkspaceResolutionKind::Repository
                    || !matches!(
                        metadata.source_format.as_str(),
                        PI_SOURCE_FORMAT | AGY_SOURCE_FORMAT
                    ))
            {
                metadata.workspace_resolution_kind = old.metadata.workspace_resolution_kind;
                metadata.resolved_repository_instance_id =
                    old.metadata.resolved_repository_instance_id;
                metadata.resolved_worktree_instance_id = old.metadata.resolved_worktree_instance_id;
            }
        }
        source_revision = metadata.source_revision.clone();
        retain_read_restrictions(
            &mut metadata,
            old.as_ref().map(|current| &current.metadata),
            &repositories,
            Some(&location),
        )?;
        let fresh_origin = old.as_ref().is_none_or(|current| {
            current.body_state == SessionBodyState::NotImported
                && current.metadata.prospective_origin.is_none()
        }) && matches!(
            root_kind,
            SessionCatalogRootKind::PiSessions | SessionCatalogRootKind::AgySessions
        ) && item.metadata.workspace_hint.as_deref().is_some_and(|cwd| {
            permit._cursor.has_matching_fresh(
                root_kind,
                session_id,
                &canonical_transcript,
                cwd,
                effective_has_parent,
            ) || (root_kind == SessionCatalogRootKind::AgySessions
                && old.is_none()
                && !effective_has_parent
                && validated_fresh_cwd.is_some_and(|fresh| {
                    fresh == cwd || Path::new(fresh).starts_with(Path::new(cwd))
                })
                && is_single_step_zero_agy_transcript(&page.root, &relative, identity, deadline))
        });
        let (observed_end, record_start) = if fresh_origin {
            (0_u64, Some(0_u64))
        } else {
            (
                identity.size,
                prospective_record_start(
                    &page.root,
                    &relative,
                    &metadata.source_format,
                    identity,
                    identity.size,
                    deadline,
                )?,
            )
        };
        metadata.prospective_origin = Some(ProspectiveSourceOrigin {
            snapshot_ref: snapshot.worktree_snapshot_id,
            observed_end,
            record_start,
            closed: false,
        });
        let final_location = workspace_location(&metadata, deadline)
            .map_err(|_| SessionImportServiceError::Unavailable)?
            .ok_or(SessionImportServiceError::Unavailable)?;
        let selected_repository = repositories
            .repositories
            .get(&snapshot_worktree.repository_instance_id)
            .ok_or(SessionImportServiceError::Unavailable)?;
        if crate::repository::read_report_path_trust_before(
            report,
            final_location.worktree_path.to_str(),
            deadline,
        )
        .state
            != RepositoryTrustState::Trusted
            || final_location.common_dir_filesystem != location.common_dir_filesystem
            || final_location.git_dir != location.git_dir
            || final_location.worktree_path != location.worktree_path
            || selected_repository.common_dir_filesystem
                != Some(final_location.common_dir_filesystem)
            || snapshot_worktree
                .git_admin_path_history
                .last()
                .is_none_or(|path| Path::new(&path.path) != final_location.git_dir)
        {
            return Err(SessionImportServiceError::Unavailable);
        }
        page.root
            .revalidate_file(Path::new(&relative), identity)
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        if old.as_ref().is_some_and(|old| old.metadata == metadata) {
            return Ok(false);
        }
        let target_revision_has_facts = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.writer.source_observation_revision_has_facts(
                source_instance_id.clone(),
                source_revision.clone(),
            ),
        )
        .await
        .map_err(|_| SessionImportServiceError::Unavailable)?
        .map_err(map_writer)?;
        if target_revision_has_facts {
            return Ok(false);
        }
        metadata_events(
            old.as_ref(),
            item.session_id.clone(),
            Some(item.source_instance_id.clone()),
            metadata.clone(),
            occurred_at_us,
            &mut payloads,
        )?;
        let command = command(
            request_id,
            &item.session_id,
            occurred_at_us,
            self.effective_config_hash,
            SourceKind::System,
            payloads,
        )?;
        let (s11_selector, s11_facts) =
            s11_preimage.ok_or(SessionImportServiceError::Unavailable)?;
        let guard = SourceObservationGuard::from_preparation(
            SourceObservationGuardInput {
                selector: SourceObservationGuardSelector {
                    session_id: item.session_id.clone(),
                    source_instance_id,
                    source_revision,
                    command_id,
                    s11: s11_selector,
                },
                source_slots,
                source_progress,
                target_revision_has_facts,
                raw_repositories,
            },
            s11_facts,
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?;
        let agy_root_check = (root_kind == SessionCatalogRootKind::AgySessions
            && metadata.prospective_origin.is_some())
        .then(|| (qualified.path().to_path_buf(), session_id.to_owned()));
        drop(repositories);
        drop(page);
        drop(qualified);
        #[cfg(test)]
        if let Some(seam) = &self.observation_commit_seam {
            seam.pause(frontier).await;
        }
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(SessionImportServiceError::Unavailable);
            }
            match tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.writer.commit_source_observation(
                    command.clone(),
                    occurred_at_us,
                    guard.clone(),
                    agy_root_check.clone(),
                ),
            )
            .await
            .map_err(|_| SessionImportServiceError::Unavailable)?
            .map_err(map_writer)?
            {
                crate::jobs::SourceObservationCommit::Committed(_) => break,
                crate::jobs::SourceObservationCommit::AgySummaryReadUnavailable => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(SessionImportServiceError::Unavailable);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(15).min(remaining)).await;
                }
            }
        }
        permit
            ._cursor
            .remove_fresh(root_kind, session_id, &canonical_transcript);
        Ok(true)
    }

    async fn observe_source_metadata(
        &self,
        request_id: RequestId,
        item: &CatalogedSession,
        location: Option<&crate::repository::WorkspaceGitLocation>,
        deadline: Instant,
        attempts: usize,
    ) -> Result<bool, SessionImportServiceError> {
        for _ in 0..attempts {
            let current = tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.writer.session_catalog_current_context(),
            )
            .await
            .map_err(|_| SessionImportServiceError::Unavailable)?
            .map_err(map_writer)?;
            let mut contexts = BTreeMap::new();
            for key in BTreeSet::from([item.session_id.clone(), item.source_instance_id.clone()]) {
                let context = tokio::time::timeout_at(
                    tokio::time::Instant::from_std(deadline),
                    self.writer.session_import_context(&key),
                )
                .await
                .map_err(|_| SessionImportServiceError::Unavailable)?
                .map_err(map_writer)?;
                if let Some(context) = context {
                    if context.current.source_key() != key {
                        return Err(SessionImportServiceError::Corrupt);
                    }
                    contexts.insert(key, context);
                }
            }
            let sources = SessionImportCurrentView {
                frontier: current.frontier,
                sessions: contexts
                    .iter()
                    .map(|(key, context)| (key.clone(), context.current.clone()))
                    .collect(),
            };
            let old = current_catalog_source(&sources, item);
            if let Some(source) = old {
                let context = contexts
                    .get(&source.source_key())
                    .ok_or(SessionImportServiceError::Corrupt)?;
                if context.repository_purged
                    || context.watermark.is_some()
                    || context.recorded_prefix_end.is_some()
                    || source.access_decision == Some(SessionAccessDecision::Revoked)
                    || source.metadata.prospective_origin.is_some()
                    || !matches!(
                        source.body_state,
                        SessionBodyState::NotImported | SessionBodyState::SourceReplaced
                    )
                {
                    return Ok(false);
                }
            }
            let mut metadata = item.metadata.clone();
            apply_native_workspace_resolution(&mut metadata, &current.repositories);
            retain_read_restrictions(
                &mut metadata,
                old.map(|source| &source.metadata),
                &current.repositories,
                location,
            )?;
            if old.is_some_and(|source| source.metadata == metadata) {
                return Ok(false);
            }
            let occurred_at_us = now_us().map_err(|_| SessionImportServiceError::Corrupt)?;
            let mut payloads = Vec::new();
            metadata_events(
                old,
                item.session_id.clone(),
                old.map_or_else(
                    || Some(item.source_instance_id.clone()),
                    |source| source.source_instance_id.clone(),
                ),
                metadata,
                occurred_at_us,
                &mut payloads,
            )?;
            let command = command(
                request_id,
                &item.session_id,
                occurred_at_us,
                self.effective_config_hash,
                SourceKind::System,
                payloads,
            )?;
            let result = tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.writer
                    .commit_if_frontier(command, occurred_at_us, current.frontier),
            )
            .await
            .map_err(|_| SessionImportServiceError::Unavailable)?;
            match result {
                Ok(_) => return Ok(true),
                Err(WriterActorError::StaleFrontier) => continue,
                Err(error) => return Err(map_writer(error)),
            }
        }
        Err(SessionImportServiceError::Unavailable)
    }

    pub async fn native_session_source_observed(
        &self,
        session_id: &str,
        transcript_path: &str,
        report: Option<&CodexCapabilities>,
        deadline: Instant,
    ) -> Result<bool, SessionImportServiceError> {
        let (root_kind, root, relative) = parse_transcript_path(transcript_path)
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        let Some(report) = report else {
            return Ok(false);
        };
        let qualified = match qualify_requested_session_root(report, root_kind, &root) {
            Ok(qualified) => qualified,
            Err(_) => return Ok(false),
        };
        let (thread, source_key) = source_ids_from_relative(root_kind, &relative)
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        if thread != session_id {
            return Ok(false);
        }
        let context = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.writer.session_import_context(&source_key),
        )
        .await
        .map_err(|_| SessionImportServiceError::Unavailable)?
        .map_err(map_writer)?;
        let Some(context) = context else {
            return Ok(false);
        };
        qualified
            .revalidate()
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        Ok(context.current.session_id == session_id
            && Path::new(&context.current.metadata.source_path) == relative
            && context.current.metadata.prospective_origin.is_some()
            && source_header_current(
                report,
                &context.current,
                deadline.min(Instant::now() + std::time::Duration::from_millis(250)),
            )
            .is_some())
    }

    pub async fn refresh(
        &self,
        report: &CodexCapabilities,
    ) -> Result<usize, SessionImportServiceError> {
        let mut cursor = self
            .cursor
            .try_lock()
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        let catalog = self
            .writer
            .session_catalog_current_context()
            .await
            .map_err(map_writer)?;
        let frontier = catalog.frontier;
        let mut repositories = catalog.repositories;
        let current = catalog.sessions;
        let roots = report
            .session_catalog_roots()
            .iter()
            .filter(|root| root.state == SessionCatalogRootState::Ready)
            .filter_map(|root| {
                let path = root.canonical_absolute_path.as_deref()?;
                Some((root.root_kind, PathBuf::from(path)))
            })
            .collect::<Vec<_>>();
        if roots.is_empty() {
            return Err(SessionImportServiceError::Unavailable);
        }
        let mut next_cursor = cursor.clone();
        let mut pages: BTreeMap<(SessionCatalogRootKind, PathBuf), CatalogPage> = BTreeMap::new();
        let mut updates: Vec<((SessionCatalogRootKind, PathBuf), String, CatalogedSession)> =
            Vec::new();
        let mut seen_keys: BTreeMap<String, usize> = BTreeMap::new();
        let mut any_has_more = false;
        let mut any_unavailable = false;
        let mut any_page_unavailable = false;
        let mut healthy_roots = 0usize;
        let agy_fresh_cwds = next_cursor.agy_fresh_cwds();
        for (root_kind, path) in roots {
            let root_key = (root_kind, path.clone());
            let root_cursor = next_cursor.root_mut(root_kind, &path);
            let Ok(mut page) = catalog_sessions_after(
                report,
                root_kind,
                &path,
                &repositories,
                &agy_fresh_cwds,
                SessionCatalogBudget {
                    max_entries: 4096,
                    max_metadata_bytes: 4 * 1024 * 1024,
                    deadline: Instant::now() + std::time::Duration::from_millis(250),
                },
                root_cursor.after.as_deref(),
                64,
            ) else {
                cursor.invalidate_root(root_kind, &path);
                next_cursor.invalidate_root(root_kind, &path);
                any_unavailable = true;
                continue;
            };
            let Ok(root_updates) =
                reconcile_catalog_page(&mut page, &repositories, &current, root_cursor)
            else {
                cursor.invalidate_root(root_kind, &path);
                next_cursor.invalidate_root(root_kind, &path);
                any_unavailable = true;
                continue;
            };
            healthy_roots += 1;
            any_has_more |= page.has_more;
            any_page_unavailable |= page.unavailable;
            for (source_key, item) in root_updates {
                if let Some(&existing_idx) = seen_keys.get(&source_key) {
                    let old = current.sessions.get(&source_key);
                    let existing = &mut updates[existing_idx].2;
                    existing.metadata =
                        unavailable_metadata(old.map_or(&existing.metadata, |old| &old.metadata));
                    continue;
                }
                seen_keys.insert(source_key.clone(), updates.len());
                updates.push((root_key.clone(), source_key, item));
            }
            pages.insert(root_key, page);
        }
        let occurred_at_us = now_us().map_err(|_| SessionImportServiceError::Corrupt)?;
        let mut payloads = Vec::new();
        let preflight_deadline = Instant::now() + std::time::Duration::from_millis(250);
        for (root_key, source_key, mut item) in updates {
            let page = pages
                .get(&root_key)
                .ok_or(SessionImportServiceError::Unavailable)?;
            let old = current.sessions.get(&source_key);
            let mut agy_authority_ok = true;
            if let Some(old) = old {
                if old.metadata.source_revision == item.metadata.source_revision {
                    let Ok(authority_ok) = reconcile_same_revision_item(
                        &page.root,
                        &source_key,
                        old,
                        &mut item,
                        &repositories,
                        report,
                        false,
                        &mut next_cursor,
                        preflight_deadline,
                    ) else {
                        any_unavailable = true;
                        continue;
                    };
                    agy_authority_ok = authority_ok;
                } else {
                    next_cursor.clear_source_tail_probes(&source_key);
                }
            }
            let location = workspace_location(&item.metadata, preflight_deadline)
                .ok()
                .flatten();
            discover_source_repository(
                &item.metadata,
                &item.source_instance_id,
                RepositoryDiscoveryContext {
                    current: &mut repositories,
                    incomplete_history: &[],
                    occurred_at_us,
                    deadline: preflight_deadline,
                    payloads: &mut payloads,
                    location: location.as_ref(),
                    source_reference: None,
                    source_observation: None,
                },
            )?;
            retain_read_restrictions(
                &mut item.metadata,
                old.map(|old| &old.metadata),
                &repositories,
                location.as_ref(),
            )?;
            let existing_context = if let Some(old) = old {
                self.writer
                    .session_import_context(&old.source_key())
                    .await
                    .map_err(map_writer)?
            } else {
                None
            };
            let queue_live = agy_authority_ok
                && old.is_some_and(|old| {
                    should_queue_live_append(
                        &page.root,
                        old,
                        &item.metadata,
                        existing_context.as_ref(),
                        &mut next_cursor,
                        preflight_deadline,
                    )
                });
            if old.is_some_and(|old| old.metadata == item.metadata) && !queue_live {
                continue;
            }
            let before_payloads = payloads.len();
            metadata_events_internal(
                old,
                item.session_id,
                old.map_or_else(
                    || Some(item.source_instance_id),
                    |old| old.source_instance_id.clone(),
                ),
                item.metadata,
                occurred_at_us,
                queue_live,
                &mut payloads,
            )?;
            if payloads_replaced_source(&payloads[before_payloads..]) {
                next_cursor.clear_source_tail_probes(&source_key);
            }
        }
        if payloads.is_empty() {
            *cursor = next_cursor;
            return if any_page_unavailable || (any_unavailable && healthy_roots == 0) {
                Err(SessionImportServiceError::Unavailable)
            } else {
                Ok(usize::from(any_has_more))
            };
        }
        self.fail_terminal_session_jobs(&mut payloads, true, false)
            .await?;
        append_queued_import_jobs(
            &mut payloads,
            &current,
            frontier,
            self.effective_config_hash,
        )?;
        let count = distinct_updated_sessions(&payloads);
        let request_id = RequestId::new_v7();
        let command = command(
            request_id,
            "session_catalog_refresh",
            occurred_at_us,
            self.effective_config_hash,
            SourceKind::System,
            payloads,
        )?;
        self.writer
            .commit_if_frontier(command, occurred_at_us, frontier)
            .await
            .map_err(|error| {
                cursor.invalidate_all();
                map_writer(error)
            })?;
        *cursor = next_cursor;
        if any_page_unavailable {
            Err(SessionImportServiceError::Unavailable)
        } else {
            Ok(count)
        }
    }

    pub async fn refresh_active(
        &self,
        report: &CodexCapabilities,
    ) -> Result<usize, SessionImportServiceError> {
        let mut cursor = self
            .cursor
            .try_lock()
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        let catalog = self
            .writer
            .session_catalog_current_context()
            .await
            .map_err(map_writer)?;
        let frontier = catalog.frontier;
        let deadline = Instant::now() + std::time::Duration::from_millis(250);
        let mut pages: Vec<(
            SessionCatalogRootKind,
            QualifiedSessionCatalogRoot,
            CatalogPage,
        )> = Vec::new();
        let agy_fresh_cwds = cursor.agy_fresh_cwds();
        for root in report
            .session_catalog_roots()
            .iter()
            .filter(|root| root.state == SessionCatalogRootState::Ready)
        {
            let Some(root_path) = root.canonical_absolute_path.as_deref() else {
                continue;
            };
            let Ok(qualified) =
                qualify_requested_session_root(report, root.root_kind, Path::new(root_path))
            else {
                continue;
            };
            let Ok(confined) = ConfinedRoot::open_external_source(qualified.path()) else {
                continue;
            };
            let agy_config_dir = (root.root_kind == SessionCatalogRootKind::AgySessions)
                .then(|| agy_config_dir_for_brain_root(report, qualified.path()))
                .flatten();
            let page = CatalogPage::new(
                root.root_kind,
                qualified.path().to_path_buf(),
                agy_config_dir,
                if root.root_kind == SessionCatalogRootKind::AgySessions {
                    agy_fresh_cwds.clone()
                } else {
                    BTreeMap::new()
                },
                confined,
                SessionCatalogBudget {
                    max_entries: 4096,
                    max_metadata_bytes: 4 * 1024 * 1024,
                    deadline,
                },
            );
            pages.push((root.root_kind, qualified, page));
        }
        if pages.is_empty() {
            return Err(SessionImportServiceError::Unavailable);
        }
        let ready_kinds = pages.iter().map(|(kind, _, _)| *kind).collect::<Vec<_>>();
        let eligible = catalog
            .sessions
            .sessions
            .iter()
            .filter(|(_, current)| is_active_prospective_session(current, &ready_kinds));
        let live_after = cursor.live_after.clone();
        let selected = eligible
            .clone()
            .filter(|(key, _)| live_after.as_ref().is_none_or(|after| *key > after))
            .chain(
                eligible.filter(|(key, _)| live_after.as_ref().is_some_and(|after| *key <= after)),
            )
            .take(64)
            .map(|(key, current)| (key.clone(), current.clone()))
            .collect::<Vec<_>>();
        let mut page_payloads: Vec<Vec<JournalPayload>> = vec![Vec::new(); pages.len()];
        let occurred_at_us = now_us().map_err(|_| SessionImportServiceError::Corrupt)?;
        for (source_key, old) in selected {
            if Instant::now() >= deadline {
                break;
            }
            cursor.live_after = Some(source_key.clone());
            let context = self
                .writer
                .session_import_context(&source_key)
                .await
                .map_err(map_writer)?;
            let Some(context) = context else {
                continue;
            };
            if context.repository_purged
                || context.current != old
                || context.current.access_decision == Some(SessionAccessDecision::Revoked)
            {
                continue;
            }
            let Some(root_kind) = session_root_kind_for_format(&old.metadata.source_format) else {
                continue;
            };
            let mut matched: Vec<(usize, CatalogedSession)> = Vec::new();
            for (idx, (page_kind, _, page)) in pages.iter_mut().enumerate() {
                if *page_kind != root_kind {
                    continue;
                }
                if let Ok(Some(candidate)) =
                    page.probe(&old.metadata.source_path, &catalog.repositories)
                    && candidate.source_instance_id == old.source_instance()
                {
                    matched.push((idx, candidate));
                }
            }
            let selected_match = if matched.len() == 1 {
                matched.pop()
            } else {
                let mut exact = matched.into_iter().filter(|(_, c)| {
                    c.metadata.source_fingerprint == old.metadata.source_fingerprint
                });
                let first = exact.next();
                if exact.next().is_none() { first } else { None }
            };
            let Some((page_idx, mut item)) = selected_match else {
                continue;
            };
            let page = &mut pages[page_idx].2;
            reconcile_source_revision(&old.metadata, &mut item.metadata)
                .map_err(|_| SessionImportServiceError::Unavailable)?;
            let same_revision = old.metadata.source_revision == item.metadata.source_revision;
            let mut agy_authority_ok = true;
            if same_revision {
                let Ok(authority_ok) = reconcile_same_revision_item(
                    &page.root,
                    &source_key,
                    &old,
                    &mut item,
                    &catalog.repositories,
                    report,
                    true,
                    &mut cursor,
                    deadline,
                ) else {
                    continue;
                };
                agy_authority_ok = authority_ok;
            } else {
                cursor.clear_source_tail_probes(&source_key);
                let location = workspace_location(&item.metadata, deadline).ok().flatten();
                retain_read_restrictions(
                    &mut item.metadata,
                    Some(&old.metadata),
                    &catalog.repositories,
                    location.as_ref(),
                )?;
            }
            let queue_live = same_revision
                && agy_authority_ok
                && should_queue_live_append(
                    &page.root,
                    &old,
                    &item.metadata,
                    Some(&context),
                    &mut cursor,
                    deadline,
                );
            if old.metadata == item.metadata && !queue_live {
                continue;
            }
            let before_payloads = page_payloads[page_idx].len();
            metadata_events_internal(
                Some(&old),
                item.session_id,
                old.source_instance_id.clone(),
                item.metadata,
                occurred_at_us,
                queue_live,
                &mut page_payloads[page_idx],
            )?;
            if payloads_replaced_source(&page_payloads[page_idx][before_payloads..]) {
                cursor.clear_source_tail_probes(&source_key);
            }
        }
        let mut payloads = Vec::new();
        let mut any_revalidated_root = false;
        for (idx, (_, qualified, _)) in pages.iter().enumerate() {
            if qualified.revalidate().is_ok() {
                any_revalidated_root = true;
                payloads.append(&mut page_payloads[idx]);
            }
        }
        if !any_revalidated_root {
            return Err(SessionImportServiceError::Unavailable);
        }
        if payloads.is_empty() {
            return Ok(0);
        }
        append_queued_import_jobs(
            &mut payloads,
            &catalog.sessions,
            frontier,
            self.effective_config_hash,
        )?;
        self.fail_terminal_session_jobs(&mut payloads, false, true)
            .await?;
        let count = distinct_updated_sessions(&payloads);
        let command = command(
            RequestId::new_v7(),
            "session_catalog_live_refresh",
            occurred_at_us,
            self.effective_config_hash,
            SourceKind::System,
            payloads,
        )?;
        self.writer
            .commit_if_frontier(command, occurred_at_us, frontier)
            .await
            .map_err(map_writer)?;
        Ok(count)
    }

    async fn fail_terminal_session_jobs(
        &self,
        payloads: &mut Vec<JournalPayload>,
        include_blocked_scope: bool,
        only_active_jobs: bool,
    ) -> Result<(), SessionImportServiceError> {
        let terminal_sessions = payloads
            .iter()
            .filter_map(|payload| match payload {
                JournalPayload::SessionImportEventRecorded(event) => match &event.event {
                    SessionImportEventKind::BodyStateAdvanced {
                        body_state: SessionBodyState::SourceReplaced,
                        ..
                    } => Some((event.source_key(), JobTerminalReason::SourceReplaced)),
                    SessionImportEventKind::BodyStateAdvanced {
                        body_state: SessionBodyState::BlockedScopeUnresolved,
                        ..
                    } if include_blocked_scope => {
                        Some((event.source_key(), JobTerminalReason::SourceUnavailable))
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect::<BTreeMap<_, _>>();
        for (session_id, reason) in terminal_sessions {
            let current = self
                .writer
                .session_import_context(&session_id)
                .await
                .map_err(map_writer)?;
            let job = if only_active_jobs {
                current
                    .and_then(|ctx| ctx.job)
                    .filter(|job| matches!(job.state, JobStatus::Queued | JobStatus::Leased))
            } else {
                current
                    .filter(|ctx| !ctx.repository_purged)
                    .and_then(|ctx| ctx.job)
            };
            if let Some(mut job) = job {
                job.state = JobStatus::Failed;
                job.lease_until_us = None;
                job.terminal = Some(Box::new(JobTerminalAudit {
                    outcome: JobTerminalOutcome::Failed,
                    reason,
                    result_ref: Some(format!("session_import:{session_id}")),
                }));
                payloads.push(JournalPayload::JobState(job));
            }
        }
        Ok(())
    }
}

impl SessionImportAdminService {
    pub fn for_config(&self, config: &evertrace_domain::config::EffectiveConfig) -> Self {
        let mut operation = self.clone();
        operation.effective_config_hash = config.hash();
        operation
    }

    pub const fn new(
        writer: WriterHandle,
        report: Arc<RwLock<Option<CodexCapabilities>>>,
        effective_config_hash: [u8; 32],
    ) -> Self {
        Self {
            writer,
            report,
            effective_config_hash,
        }
    }

    pub async fn handle(
        &self,
        request_id: RequestId,
        session_id: &str,
        action: SessionImportAdminAction,
        occurred_at_us: i64,
    ) -> Result<SessionImportAdminOutcome, SessionImportServiceError> {
        if !valid_session_id(session_id) || occurred_at_us < 0 {
            return Err(SessionImportServiceError::Unavailable);
        }
        let command_id = CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        if let Some(committed) = self
            .writer
            .committed_command(command_id)
            .await
            .map_err(map_writer)?
        {
            let matches = committed.payloads.iter().any(|payload| {
                let JournalPayload::SessionImportEventRecorded(event) = payload else {
                    return false;
                };
                event.session_id == session_id
                    && matches!(
                        (&event.event, action),
                        (
                            SessionImportEventKind::BodyStateAdvanced {
                                body_state: SessionBodyState::Queued,
                                ..
                            },
                            SessionImportAdminAction::QueueImport
                        ) | (
                            SessionImportEventKind::AccessDecision {
                                decision: SessionAccessDecision::Revoked,
                                ..
                            },
                            SessionImportAdminAction::RevokeAccess
                        )
                    )
            });
            return if matches {
                Ok(SessionImportAdminOutcome::NoDelta)
            } else {
                Err(SessionImportServiceError::Corrupt)
            };
        }
        let report = Arc::clone(&self.report).read_owned().await;
        let facts = self
            .writer
            .project_current(true)
            .await
            .map_err(map_writer)?;
        let sessions = SessionImportCurrentView::from_rows(facts.frontier(), facts.other_rows())
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        if !sessions
            .sessions
            .values()
            .any(|current| current.session_id == session_id)
        {
            return Err(SessionImportServiceError::Unavailable);
        }
        let sources = sessions.sessions.values().filter(|current| {
            current.session_id == session_id
                && match action {
                    SessionImportAdminAction::QueueImport => {
                        !matches!(
                            current.body_state,
                            SessionBodyState::Queued
                                | SessionBodyState::Importing
                                | SessionBodyState::Imported
                        ) || manual_agy_requeue_eligible(current)
                    }
                    SessionImportAdminAction::RevokeAccess => {
                        current.access_decision != Some(SessionAccessDecision::Revoked)
                    }
                }
        });
        let repositories = RepositoryCurrentView::from_rows(facts.frontier(), facts.other_rows())
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        let purges = evertrace_store::purge::ScopePurgeCurrentView::from_rows(
            facts.frontier(),
            facts.other_rows(),
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?;
        let mut events = Vec::new();
        let mut unavailable = 0;
        let mut changed = 0;
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        let mut remaining = 0_u32;
        for current in sources {
            if changed == 16 || Instant::now() >= deadline {
                remaining = remaining.saturating_add(1);
                continue;
            }
            let prepared = match action {
                SessionImportAdminAction::QueueImport => {
                    if matches!(
                        current.body_state,
                        SessionBodyState::Queued | SessionBodyState::Importing
                    ) || (current.body_state == SessionBodyState::Imported
                        && !manual_agy_requeue_eligible(current))
                    {
                        continue;
                    }
                    let existing_context = self
                        .writer
                        .session_import_context(&current.source_key())
                        .await
                        .map_err(map_writer)?;
                    if existing_context
                        .as_ref()
                        .and_then(|context| context.job.as_ref())
                        .is_some_and(|job| {
                            matches!(job.state, JobStatus::Queued | JobStatus::Leased)
                        })
                    {
                        continue;
                    }
                    if current.body_state == SessionBodyState::Imported {
                        let fence = current
                            .metadata
                            .prospective_origin
                            .as_ref()
                            .and_then(|origin| origin.record_start)
                            .unwrap_or(0);
                        let durable_end = existing_context
                            .as_ref()
                            .and_then(|context| context.watermark.as_ref())
                            .filter(|wm| wm.source_revision == current.metadata.source_revision)
                            .filter(|wm| wm.confirmed_prefix_digest.is_some())
                            .map_or(fence, |wm| wm.source_sequence.max(fence));
                        if current.metadata.file_size <= durable_end {
                            continue;
                        }
                    }
                    let mut prepared_current = current.clone();
                    let location = workspace_location(&current.metadata, deadline)
                        .ok()
                        .flatten();
                    if current.metadata.repository_read_restrictions.is_none() {
                        prepared_current.metadata.workspace_resolution_kind =
                            WorkspaceResolutionKind::Ambiguous;
                        prepared_current.metadata.resolved_repository_instance_id = None;
                        prepared_current.metadata.resolved_worktree_instance_id = None;
                    }
                    apply_native_workspace_resolution(
                        &mut prepared_current.metadata,
                        &repositories,
                    );
                    retain_read_restrictions(
                        &mut prepared_current.metadata,
                        Some(&current.metadata),
                        &repositories,
                        location.as_ref(),
                    )?;
                    if current.body_state == SessionBodyState::Imported
                        && (prepared_current.metadata.source_format != AGY_SOURCE_FORMAT
                            || prepared_current.metadata.prospective_origin.is_some())
                        && (prepared_current.metadata.workspace_resolution_kind
                            != WorkspaceResolutionKind::Repository
                            || prepared_current.metadata.metadata_state != MetadataState::Indexed)
                    {
                        unavailable += 1;
                        continue;
                    }
                    if prepared_current.metadata.source_format == AGY_SOURCE_FORMAT
                        && prepared_current.metadata.workspace_resolution_kind
                            != WorkspaceResolutionKind::Repository
                        && (prepared_current.metadata.metadata_state != MetadataState::Indexed
                            || prepared_current
                                .metadata
                                .read_restrictions()
                                .next()
                                .is_none()
                            || prepared_current
                                .metadata
                                .prospective_origin
                                .as_ref()
                                .is_some_and(|origin| {
                                    origin.closed && origin.record_start == Some(0)
                                }))
                    {
                        unavailable += 1;
                        continue;
                    }
                    if prepared_current.metadata.read_restrictions().any(|id| {
                        repositories
                            .repositories
                            .get(&id)
                            .zip(report.as_ref())
                            .is_none_or(|(repository, report)| {
                                crate::repository::read_report_path_trust_before(
                                    report,
                                    Some(repository_trust_path(
                                        &prepared_current.metadata,
                                        repository,
                                        location.as_ref(),
                                        repositories.worktrees.values(),
                                    )),
                                    deadline,
                                )
                                .state
                                    != RepositoryTrustState::Trusted
                            })
                    }) || purges.events.keys().any(|id| {
                        prepared_current
                            .metadata
                            .read_restrictions()
                            .any(|restriction| restriction == *id)
                    }) {
                        unavailable += 1;
                        continue;
                    }
                    if prepared_current.metadata != current.metadata {
                        prepared_current.revision += 1;
                        events.push(JournalEventDraft::runtime(
                            occurred_at_us,
                            self.effective_config_hash,
                            "session_import_preflight",
                            JournalPayload::SessionImportEventRecorded(Box::new(
                                SessionImportEvent {
                                    source_instance_id: current.source_instance_id.clone(),
                                    session_id: current.session_id.clone(),
                                    revision: prepared_current.revision,
                                    predecessor_revision: Some(current.revision),
                                    occurred_at_us,
                                    event: SessionImportEventKind::MetadataObserved {
                                        metadata: Box::new(prepared_current.metadata.clone()),
                                    },
                                },
                            )),
                        ));
                    }
                    queue_command(
                        request_id,
                        &prepared_current,
                        occurred_at_us,
                        self.effective_config_hash,
                    )?
                }
                SessionImportAdminAction::RevokeAccess => {
                    if current.access_decision.is_none() {
                        let has_prospective_admission =
                            current.metadata.prospective_origin.is_some();
                        let archived = has_prospective_admission
                            || self
                                .writer
                                .session_import_context(&current.source_key())
                                .await
                                .map_err(map_writer)?
                                .is_some_and(|context| {
                                    context.watermark.is_some()
                                        || context.previous_revision.is_some()
                                });
                        if !archived {
                            unavailable += 1;
                            continue;
                        }
                    }
                    if current.access_decision == Some(SessionAccessDecision::Revoked) {
                        continue;
                    }
                    let mut prepared_current = current.clone();
                    if current.metadata.repository_read_restrictions.is_none() {
                        retain_read_restrictions(
                            &mut prepared_current.metadata,
                            Some(&current.metadata),
                            &repositories,
                            None,
                        )?;
                        prepared_current.revision += 1;
                        events.push(JournalEventDraft::runtime(
                            occurred_at_us,
                            self.effective_config_hash,
                            "session_import_preflight",
                            JournalPayload::SessionImportEventRecorded(Box::new(
                                SessionImportEvent {
                                    session_id: current.session_id.clone(),
                                    source_instance_id: current.source_instance_id.clone(),
                                    revision: prepared_current.revision,
                                    predecessor_revision: Some(current.revision),
                                    occurred_at_us,
                                    event: SessionImportEventKind::MetadataObserved {
                                        metadata: Box::new(prepared_current.metadata.clone()),
                                    },
                                },
                            )),
                        ));
                    }
                    revoke_command(
                        request_id,
                        &prepared_current,
                        active_import_job(facts.other_rows(), &current.source_key())?,
                        occurred_at_us,
                        self.effective_config_hash,
                    )?
                }
            };
            events.extend_from_slice(prepared.events());
            changed += 1;
        }
        if !events.is_empty() {
            let command = JournalCommand::new(
                CommandId::from_uuid(request_id.as_uuid())
                    .map_err(|_| SessionImportServiceError::Corrupt)?,
                events,
            )
            .map_err(|_| SessionImportServiceError::Corrupt)?;
            self.writer
                .commit_if_frontier(command, occurred_at_us, facts.frontier())
                .await
                .map_err(map_writer)?;
        }
        if unavailable > 0 && changed == 0 && remaining == 0 {
            return Err(SessionImportServiceError::Unavailable);
        }
        if unavailable > 0 || remaining > 0 {
            return Ok(SessionImportAdminOutcome::Partial {
                changed,
                unavailable,
                remaining,
            });
        }
        if changed == 0 {
            return Ok(SessionImportAdminOutcome::NoDelta);
        }
        Ok(match action {
            SessionImportAdminAction::QueueImport => SessionImportAdminOutcome::Queued,
            SessionImportAdminAction::RevokeAccess => SessionImportAdminOutcome::Revoked,
        })
    }
}

#[cfg(test)]
fn catalog_codex_sessions(
    report: &CodexCapabilities,
    requested_root: &Path,
    repositories: &RepositoryCurrentView,
    budget: SessionCatalogBudget,
) -> Result<Vec<CatalogedSession>, SessionCatalogError> {
    let empty_fresh = BTreeMap::new();
    let page = catalog_sessions_after(
        report,
        SessionCatalogRootKind::CodexSessions,
        requested_root,
        repositories,
        &empty_fresh,
        budget,
        None,
        256,
    )?;
    if page.unavailable {
        return Err(SessionCatalogError::Unsupported);
    }
    let mut sources: BTreeMap<String, CatalogedSession> = BTreeMap::new();
    for item in page.sessions {
        if let Some(old) = sources.get_mut(&item.source_instance_id) {
            old.metadata = unavailable_metadata(&old.metadata);
        } else {
            sources.insert(item.source_instance_id.clone(), item);
        }
    }
    let mut sessions = sources.into_values().collect::<Vec<_>>();
    sessions.sort_by(|left, right| left.metadata.source_path.cmp(&right.metadata.source_path));
    Ok(sessions)
}

struct CatalogPage {
    root_kind: SessionCatalogRootKind,
    root_path: PathBuf,
    agy_config_dir: Option<PathBuf>,
    agy_fresh_cwds: BTreeMap<String, String>,
    root: ConfinedRoot,
    sessions: Vec<CatalogedSession>,
    last_scanned: Option<String>,
    has_more: bool,
    unavailable: bool,
    remaining: SessionCatalogBudget,
}

impl CatalogPage {
    fn new(
        root_kind: SessionCatalogRootKind,
        root_path: PathBuf,
        agy_config_dir: Option<PathBuf>,
        agy_fresh_cwds: BTreeMap<String, String>,
        root: ConfinedRoot,
        remaining: SessionCatalogBudget,
    ) -> Self {
        Self {
            root_kind,
            root_path,
            agy_config_dir,
            agy_fresh_cwds,
            root,
            sessions: Vec::new(),
            last_scanned: None,
            has_more: false,
            unavailable: false,
            remaining,
        }
    }
}

#[cfg(test)]
fn catalog_codex_sessions_after(
    report: &CodexCapabilities,
    requested_root: &Path,
    repositories: &RepositoryCurrentView,
    budget: SessionCatalogBudget,
    after: Option<&str>,
    max_sessions: usize,
) -> Result<CatalogPage, SessionCatalogError> {
    let empty_fresh = BTreeMap::new();
    catalog_sessions_after(
        report,
        SessionCatalogRootKind::CodexSessions,
        requested_root,
        repositories,
        &empty_fresh,
        budget,
        after,
        max_sessions,
    )
}

#[allow(clippy::too_many_arguments)]
fn catalog_sessions_after(
    report: &CodexCapabilities,
    root_kind: SessionCatalogRootKind,
    requested_root: &Path,
    repositories: &RepositoryCurrentView,
    agy_fresh_cwds: &BTreeMap<String, String>,
    budget: SessionCatalogBudget,
    after: Option<&str>,
    max_sessions: usize,
) -> Result<CatalogPage, SessionCatalogError> {
    if budget.max_entries == 0 || budget.max_metadata_bytes == 0 {
        return Err(SessionCatalogError::Budget);
    }
    let qualified =
        qualify_requested_session_root(report, root_kind, requested_root).map_err(map_root)?;
    let root_path = qualified.path().to_path_buf();
    let agy_config_dir = (root_kind == SessionCatalogRootKind::AgySessions)
        .then(|| agy_config_dir_for_brain_root(report, &root_path))
        .flatten();
    let root = ConfinedRoot::open_external_source(&root_path).map_err(map_read)?;
    let mut reader = CatalogReader {
        root_kind,
        root_path: &root_path,
        agy_config_dir: agy_config_dir.as_deref(),
        agy_fresh_cwds,
        root: &root,
        repositories,
        budget,
        seen_entries: 0,
        read_bytes: 0,
        sessions: Vec::new(),
        after,
        max_sessions,
        last_scanned: None,
        has_more: false,
        unavailable: false,
    };
    reader.walk()?;
    qualified.revalidate().map_err(map_root)?;
    let CatalogReader {
        mut sessions,
        seen_entries,
        read_bytes,
        last_scanned,
        has_more,
        unavailable,
        ..
    } = reader;
    sessions.sort_by(|left, right| left.metadata.source_path.cmp(&right.metadata.source_path));
    Ok(CatalogPage {
        root_kind,
        root_path,
        agy_config_dir,
        agy_fresh_cwds: if root_kind == SessionCatalogRootKind::AgySessions {
            agy_fresh_cwds.clone()
        } else {
            BTreeMap::new()
        },
        sessions,
        last_scanned,
        has_more,
        unavailable,
        remaining: SessionCatalogBudget {
            max_entries: budget.max_entries - seen_entries,
            max_metadata_bytes: budget.max_metadata_bytes - read_bytes,
            deadline: budget.deadline,
        },
        root,
    })
}

struct CatalogReader<'a> {
    root_kind: SessionCatalogRootKind,
    root_path: &'a Path,
    agy_config_dir: Option<&'a Path>,
    agy_fresh_cwds: &'a BTreeMap<String, String>,
    root: &'a ConfinedRoot,
    repositories: &'a RepositoryCurrentView,
    budget: SessionCatalogBudget,
    seen_entries: usize,
    read_bytes: usize,
    sessions: Vec<CatalogedSession>,
    after: Option<&'a str>,
    max_sessions: usize,
    last_scanned: Option<String>,
    has_more: bool,
    unavailable: bool,
}

fn current_catalog_source<'a>(
    current: &'a SessionImportCurrentView,
    item: &CatalogedSession,
) -> Option<&'a SessionImportCurrent> {
    current
        .sessions
        .get(&item.session_id)
        .filter(|old| {
            session_root_kind_for_format(&old.metadata.source_format)
                .and_then(|kind| {
                    source_ids_from_relative(kind, Path::new(&old.metadata.source_path)).ok()
                })
                .is_some_and(|(_, source_instance_id)| {
                    item.source_instance_id == source_instance_id
                })
        })
        .or_else(|| current.sessions.get(&item.source_instance_id))
}

fn compatible_source_observation_replay(
    committed: &evertrace_store::CommittedCommand,
    command_id: CommandId,
    session_id: &str,
    source: &evertrace_domain::evidence::SourceInstanceId,
    source_reference: &str,
) -> bool {
    if committed.command_id != command_id {
        return false;
    }
    if let [JournalPayload::SessionImportEventRecorded(event)] = committed.payloads.as_slice() {
        return event.session_id == session_id
            && event.source_instance_id.as_deref() == Some(source.as_str())
            && matches!(&event.event, SessionImportEventKind::MetadataObserved { metadata }
                if metadata.prospective_origin.is_none());
    }
    let mut origin_ref = None;
    let mut metadata_events = 0;
    let mut boundary_snapshots = 0;
    let mut replacement_transition = None;
    let mut metadata_revision = None;
    let mut metadata_predecessor_revision = None;
    for payload in &committed.payloads {
        match payload {
            JournalPayload::SessionImportEventRecorded(event) => {
                if event.session_id != session_id
                    || event.source_instance_id.as_deref() != Some(source.as_str())
                {
                    return false;
                }
                let SessionImportEventKind::MetadataObserved { metadata } = &event.event else {
                    if matches!(
                        &event.event,
                        SessionImportEventKind::BodyStateAdvanced {
                            body_state: SessionBodyState::SourceReplaced,
                            reason: BodyStateReason::SourceReplaced,
                        }
                    ) && replacement_transition.is_none()
                    {
                        replacement_transition = Some((event.revision, event.predecessor_revision));
                        continue;
                    }
                    return false;
                };
                let Some(origin) = metadata.prospective_origin.as_ref() else {
                    return false;
                };
                if origin.closed
                    || origin_ref.is_some_and(|snapshot| snapshot != origin.snapshot_ref)
                {
                    return false;
                }
                origin_ref = Some(origin.snapshot_ref);
                metadata_events += 1;
                metadata_revision = Some(event.revision);
                metadata_predecessor_revision = event.predecessor_revision;
            }
            JournalPayload::WorktreeSnapshotRecorded(snapshot) => {
                if snapshot
                    .evidence_refs
                    .iter()
                    .any(|reference| reference == source_reference)
                {
                    boundary_snapshots += 1;
                    if origin_ref.is_some_and(|origin| origin != snapshot.worktree_snapshot_id) {
                        return false;
                    }
                    origin_ref = Some(snapshot.worktree_snapshot_id);
                }
            }
            JournalPayload::RepositoryInstanceRecorded(_)
            | JournalPayload::WorktreeInstanceRecorded(_)
            | JournalPayload::WorktreeTransitionRecorded(_)
            | JournalPayload::IntegrationEventRecorded(_) => {}
            _ => return false,
        }
    }
    let replacement_transition_matches =
        replacement_transition.is_none_or(|(transition_revision, predecessor)| {
            predecessor
                .is_some_and(|predecessor| predecessor.checked_add(1) == Some(transition_revision))
                && metadata_predecessor_revision == Some(transition_revision)
                && transition_revision.checked_add(1) == metadata_revision
        });
    metadata_events == 1
        && boundary_snapshots == 1
        && origin_ref.is_some()
        && replacement_transition_matches
}

fn unavailable_metadata(metadata: &SessionMetadata) -> SessionMetadata {
    let mut metadata = metadata.clone();
    metadata.workspace_resolution_kind = WorkspaceResolutionKind::Unavailable;
    metadata.resolved_repository_instance_id = None;
    metadata.resolved_worktree_instance_id = None;
    metadata.metadata_state = MetadataState::Partial;
    metadata
}

impl CatalogPage {
    fn probe(
        &mut self,
        relative: &str,
        repositories: &RepositoryCurrentView,
    ) -> Result<Option<CatalogedSession>, SessionCatalogError> {
        self.remaining.max_entries = self
            .remaining
            .max_entries
            .checked_sub(1)
            .ok_or(SessionCatalogError::Budget)?;
        let Some(identity) = self
            .root
            .probe_regular_file(Path::new(relative), self.remaining.deadline)
            .map_err(map_read)?
        else {
            return Ok(None);
        };
        let mut reader = CatalogReader {
            root_kind: self.root_kind,
            root_path: &self.root_path,
            agy_config_dir: self.agy_config_dir.as_deref(),
            agy_fresh_cwds: &self.agy_fresh_cwds,
            root: &self.root,
            repositories,
            budget: self.remaining,
            seen_entries: 0,
            read_bytes: 0,
            sessions: Vec::new(),
            after: None,
            max_sessions: 1,
            last_scanned: None,
            has_more: false,
            unavailable: false,
        };
        let result = reader.read_header(PathBuf::from(relative), identity);
        self.remaining.max_metadata_bytes -= reader.read_bytes;
        result.map(Some)
    }
}

fn manual_agy_requeue_eligible(current: &SessionImportCurrent) -> bool {
    current.body_state == SessionBodyState::Imported
        && current.metadata.source_format == AGY_SOURCE_FORMAT
        && current
            .metadata
            .prospective_origin
            .as_ref()
            .is_none_or(|origin| origin.closed && origin.record_start.is_some())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NewlineScan {
    Found { newline_end: u64 },
    Pending { scanned_to: u64 },
}

fn tail_scan_cap(source_format: &str, start: u64, scan_from: u64) -> Option<usize> {
    if source_format == AGY_SOURCE_FORMAT {
        None
    } else {
        let already = usize::try_from(scan_from.saturating_sub(start)).unwrap_or(usize::MAX);
        Some(MAX_NON_AGY_TAIL_SCAN_BYTES.saturating_sub(already))
    }
}

fn check_observed_boundary(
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

fn scan_for_newline(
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
    while remaining > 0 && Instant::now() < deadline {
        let count = remaining.min(TAIL_SCAN_CHUNK_BYTES);
        let chunk = match root.read_range(Path::new(relative), identity, offset, count, deadline) {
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

fn prospective_record_start(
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

fn has_complete_record_after(
    root: &ConfinedRoot,
    source_key: &str,
    metadata: &SessionMetadata,
    identity: ConfinedFileIdentity,
    start: u64,
    cursor: &mut CatalogCursor,
    deadline: Instant,
) -> bool {
    let scan_from = cursor
        .take_valid_tail_probe(
            source_key,
            TailProbeKind::LiveAppend,
            &metadata.source_revision,
            identity,
            start,
        )
        .unwrap_or(start);
    let Ok(scan) = scan_newline_with_cap(
        root,
        &metadata.source_path,
        &metadata.source_format,
        identity,
        start,
        scan_from,
        deadline,
    ) else {
        return false;
    };
    match scan {
        NewlineScan::Found { .. } => {
            cursor.clear_tail_probe(source_key, TailProbeKind::LiveAppend);
            true
        }
        NewlineScan::Pending { scanned_to } => {
            cursor.set_tail_probe(
                source_key,
                TailProbeKind::LiveAppend,
                &metadata.source_revision,
                identity,
                start,
                scanned_to,
            );
            false
        }
    }
}

fn is_single_step_zero_agy_transcript(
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

fn reconcile_catalog_page(
    page: &mut CatalogPage,
    repositories: &RepositoryCurrentView,
    current: &SessionImportCurrentView,
    cursor: &mut RootCatalogCursor,
) -> Result<BTreeMap<String, CatalogedSession>, SessionCatalogError> {
    cursor.begin_round(page.root_kind, current, page.root.identity());
    if page.unavailable {
        cursor.invalidate();
    }
    let mut updates: BTreeMap<String, CatalogedSession> = BTreeMap::new();
    for mut item in std::mem::take(&mut page.sessions) {
        let old = current_catalog_source(current, &item);
        let key = old.map_or_else(
            || item.source_instance_id.clone(),
            |old| old.source_key().to_owned(),
        );
        if let Some(observation) = cursor.recovery.get_mut(&key) {
            observation.observe(&item);
        }
        if let Some(previous) = updates.get_mut(&key) {
            if previous.metadata.source_path != item.metadata.source_path {
                previous.metadata =
                    unavailable_metadata(old.map_or(&previous.metadata, |old| &old.metadata));
            }
            continue;
        }
        if let Some(old) = old {
            let mut unavailable =
                old.metadata.workspace_resolution_kind == WorkspaceResolutionKind::Unavailable;
            if old.metadata.source_path != item.metadata.source_path {
                match page.probe(&old.metadata.source_path, repositories) {
                    Ok(None) => {}
                    Ok(Some(_)) => unavailable = true,
                    Err(_) => {
                        unavailable = true;
                        page.unavailable = true;
                        cursor.invalidate();
                    }
                }
            }
            if unavailable {
                item.metadata = unavailable_metadata(&old.metadata);
            }
        }
        updates.insert(key, item);
    }
    if !page.has_more && !page.unavailable {
        let mut recovered = Vec::new();
        for (key, observation) in &cursor.recovery {
            let Some(item) = &observation.unique else {
                continue;
            };
            if observation.conflicting
                || (updates.len() + recovered.len() >= 64 && !updates.contains_key(key))
            {
                continue;
            }
            let old = &current.sessions[key];
            let result = (|| {
                let confirmed = page
                    .probe(&item.metadata.source_path, repositories)?
                    .ok_or(SessionCatalogError::Changed)?;
                if confirmed.source_instance_id != item.source_instance_id
                    || confirmed.metadata.source_fingerprint != item.metadata.source_fingerprint
                {
                    return Err(SessionCatalogError::Changed);
                }
                if old.metadata.source_path != item.metadata.source_path
                    && page
                        .probe(&old.metadata.source_path, repositories)?
                        .is_some()
                {
                    return Ok(None);
                }
                Ok(Some(confirmed))
            })();
            match result {
                Ok(Some(item)) => recovered.push((key.clone(), item)),
                Ok(None) => {}
                Err(_) => {
                    page.unavailable = true;
                    break;
                }
            }
        }
        if !page.unavailable {
            updates.extend(recovered);
        }
    }
    for (key, item) in &mut updates {
        if let Some(old) = current.sessions.get(key) {
            let metadata = &mut item.metadata;
            if metadata.source_format == AGY_SOURCE_FORMAT
                && !page.unavailable
                && metadata.workspace_resolution_kind == WorkspaceResolutionKind::Unavailable
                && metadata.workspace_hint.is_none()
                && old.metadata.source_path == metadata.source_path
                && old.metadata.workspace_hint.is_some()
                && old.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Unavailable
            {
                reconcile_source_revision(&old.metadata, metadata)?;
                if metadata.source_revision == old.metadata.source_revision {
                    metadata.workspace_hint = old.metadata.workspace_hint.clone();
                    metadata.workspace_resolution_kind = old.metadata.workspace_resolution_kind;
                    metadata.resolved_repository_instance_id =
                        old.metadata.resolved_repository_instance_id;
                    metadata.resolved_worktree_instance_id =
                        old.metadata.resolved_worktree_instance_id;
                    metadata.metadata_state = old.metadata.metadata_state;
                    continue;
                }
            }
            if metadata.workspace_resolution_kind == WorkspaceResolutionKind::Unavailable {
                *metadata = unavailable_metadata(&old.metadata);
            } else {
                reconcile_source_revision(&old.metadata, metadata)?;
            }
        }
    }
    page.root.revalidate().map_err(map_read)?;
    cursor.after = if page.has_more {
        page.last_scanned.clone()
    } else {
        None
    };
    if page.unavailable || !page.has_more {
        cursor.invalidate();
    }
    Ok(updates)
}

fn reconcile_source_revision(
    old: &SessionMetadata,
    candidate: &mut SessionMetadata,
) -> Result<(), SessionCatalogError> {
    if candidate.source_fingerprint == old.source_fingerprint
        || candidate.file_size > old.file_size
        || (candidate.source_path != old.source_path && candidate.file_size == old.file_size)
    {
        candidate.source_revision = old.source_revision.clone();
    } else {
        candidate.source_revision = SourceRevision::parse(candidate.source_fingerprint.clone())
            .map_err(|_| SessionCatalogError::Unsupported)?;
    }
    Ok(())
}

impl CatalogReader<'_> {
    fn walk(&mut self) -> Result<(), SessionCatalogError> {
        match self.root_kind {
            SessionCatalogRootKind::CodexSessions => self.walk_codex(),
            SessionCatalogRootKind::PiSessions => self.walk_pi(),
            SessionCatalogRootKind::AgySessions => self.walk_agy(),
        }
    }

    fn walk_codex(&mut self) -> Result<(), SessionCatalogError> {
        for year in self.directory(None)? {
            require_directory_component(&year.name, 4, &year.entry_type)?;
            if self.completed_directory(&year.name) {
                continue;
            }
            let year_path = PathBuf::from(&year.name);
            for month in self.directory(Some(&year_path))? {
                require_directory_component(&month.name, 2, &month.entry_type)?;
                let month_path = year_path.join(&month.name);
                if self.completed_directory(&month_path.to_string_lossy()) {
                    continue;
                }
                for day in self.directory(Some(&month_path))? {
                    require_directory_component(&day.name, 2, &day.entry_type)?;
                    let day_path = month_path.join(&day.name);
                    if self.completed_directory(&day_path.to_string_lossy()) {
                        continue;
                    }
                    let mut files = self.directory(Some(&day_path))?.into_iter().peekable();
                    while let Some(file) = files.next() {
                        if file.entry_type != ConfinedEntryType::File {
                            return Err(SessionCatalogError::Unsupported);
                        }
                        let done_dir = files.peek().is_none().then_some(day_path.as_path());
                        if self.visit_session_file(
                            day_path.join(&file.name),
                            file.identity,
                            done_dir,
                        )? {
                            return Ok(());
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn walk_pi(&mut self) -> Result<(), SessionCatalogError> {
        for entry in self.directory(None)? {
            if entry.entry_type == ConfinedEntryType::Directory {
                if entry.name.ends_with("-blobs") {
                    continue;
                }
                if !evertrace_pi::session_import::valid_encoded_cwd_dir(&entry.name) {
                    return Err(SessionCatalogError::Unsupported);
                }
                if self.completed_directory(&entry.name) {
                    continue;
                }
                let workspace_path = PathBuf::from(&entry.name);
                let mut entries = self
                    .directory(Some(&workspace_path))?
                    .into_iter()
                    .peekable();
                while let Some(child) = entries.next() {
                    if child.entry_type == ConfinedEntryType::Directory
                        && child.name.ends_with("-blobs")
                    {
                        continue;
                    }
                    if child.entry_type != ConfinedEntryType::File {
                        return Err(SessionCatalogError::Unsupported);
                    }
                    let done_dir = entries.peek().is_none().then_some(workspace_path.as_path());
                    if self.visit_session_file(
                        workspace_path.join(&child.name),
                        child.identity,
                        done_dir,
                    )? {
                        return Ok(());
                    }
                }
            } else if entry.entry_type == ConfinedEntryType::File {
                if self.visit_session_file(PathBuf::from(&entry.name), entry.identity, None)? {
                    return Ok(());
                }
            } else {
                return Err(SessionCatalogError::Unsupported);
            }
        }
        Ok(())
    }

    fn walk_agy(&mut self) -> Result<(), SessionCatalogError> {
        let mut candidates: Vec<(String, PathBuf, ConfinedFileIdentity, PathBuf)> = Vec::new();
        let mut more_after_page = false;
        let mut window_after = self
            .after
            .and_then(|after| after.split_once('/').map(|(dir, _)| dir.to_owned()));
        while candidates.len() < self.max_sessions {
            let remaining = self.budget.max_entries.saturating_sub(self.seen_entries);
            if remaining < 2 {
                if candidates.is_empty() && self.last_scanned.is_none() {
                    return Err(SessionCatalogError::Budget);
                }
                more_after_page = true;
                break;
            }
            let needed = (self.max_sessions - candidates.len()).saturating_add(1);
            let window_limit = (remaining / 2).clamp(1, needed.min(256));
            let (entries, window_has_more) = self
                .root
                .list_directory_window(
                    None,
                    window_after.as_deref(),
                    window_limit,
                    self.budget.deadline,
                    evertrace_agy::session_import::valid_conversation_uuid,
                )
                .map_err(map_read)?;
            self.seen_entries = self
                .seen_entries
                .checked_add(entries.len())
                .ok_or(SessionCatalogError::Budget)?;
            let last_window_name = entries.last().map(|entry| entry.name.clone());
            for entry in entries {
                if entry.entry_type != ConfinedEntryType::Directory {
                    if entry.entry_type == ConfinedEntryType::Unsupported {
                        self.last_scanned = Some(format!("{}/", entry.name));
                        self.unavailable = true;
                    }
                    continue;
                }
                if self.completed_directory(&entry.name) {
                    continue;
                }
                let conv_dir = PathBuf::from(&entry.name);
                let relative = conv_dir
                    .join(".system_generated")
                    .join("logs")
                    .join("transcript.jsonl");
                let key = relative.to_string_lossy().into_owned();
                if self.after.is_some_and(|after| key.as_str() <= after) {
                    continue;
                }
                if self.budget.max_entries <= self.seen_entries {
                    more_after_page = true;
                    break;
                }
                self.seen_entries += 1;
                let identity = match self
                    .root
                    .probe_regular_file(&relative, self.budget.deadline)
                {
                    Ok(Some(identity)) => identity,
                    Ok(None) => continue,
                    Err(ConfinedReadError::UnsupportedType) => {
                        self.last_scanned = Some(key);
                        self.unavailable = true;
                        continue;
                    }
                    Err(error) => return Err(map_read(error)),
                };
                if candidates.len() == self.max_sessions {
                    more_after_page = true;
                    break;
                }
                candidates.push((entry.name, relative, identity, conv_dir));
            }
            if more_after_page || !window_has_more {
                if window_has_more {
                    more_after_page = true;
                }
                break;
            }
            let Some(last_name) = last_window_name else {
                break;
            };
            self.last_scanned = Some(format!("{last_name}/"));
            window_after = Some(last_name);
        }
        if candidates.is_empty() {
            if more_after_page {
                self.has_more = true;
            }
            return Ok(());
        }
        let conv_ids: Vec<&str> = candidates.iter().map(|(id, _, _, _)| id.as_str()).collect();
        let (summaries, db_unavailable) = load_agy_summaries(self.root_path, &conv_ids);
        if db_unavailable {
            return Err(SessionCatalogError::Unavailable);
        }
        let window_cursor = self.last_scanned.clone();
        let mut processed_any = false;
        for (conv_id, relative, identity, conv_dir) in candidates {
            let key = relative.to_string_lossy().into_owned();
            match self.read_header_with_agy_summary(relative, identity, summaries.get(&conv_id)) {
                Ok(item) => {
                    processed_any = true;
                    self.last_scanned = Some(key);
                    self.sessions.push(item);
                }
                Err(SessionCatalogError::Unsupported) => {
                    processed_any = true;
                    self.last_scanned = Some(key);
                    self.unavailable = true;
                }
                Err(SessionCatalogError::Budget) if processed_any => {
                    self.has_more = true;
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
            if self.sessions.len() == self.max_sessions {
                self.has_more = true;
                self.last_scanned = Some(format!("{}/", conv_dir.to_string_lossy()));
                return Ok(());
            }
        }
        if window_cursor > self.last_scanned {
            self.last_scanned = window_cursor;
        }
        if more_after_page {
            self.has_more = true;
        }
        Ok(())
    }

    fn visit_session_file(
        &mut self,
        relative: PathBuf,
        identity: ConfinedFileIdentity,
        completed_dir_if_done: Option<&Path>,
    ) -> Result<bool, SessionCatalogError> {
        let key = relative.to_string_lossy().into_owned();
        if self.after.is_some_and(|after| key.as_str() <= after) {
            return Ok(false);
        }
        self.last_scanned = Some(key);
        match self.read_header(relative, identity) {
            Ok(item) => self.sessions.push(item),
            Err(SessionCatalogError::Unsupported) => self.unavailable = true,
            Err(error) => return Err(error),
        }
        if self.sessions.len() == self.max_sessions {
            self.has_more = true;
            if let Some(dir) = completed_dir_if_done {
                self.last_scanned = Some(format!("{}/", dir.to_string_lossy()));
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn completed_directory(&self, path: &str) -> bool {
        self.after.is_some_and(|after| {
            path < after
                && after
                    .strip_prefix(path)
                    .is_none_or(|tail| tail == "/" || !tail.starts_with('/'))
        })
    }

    fn directory(
        &mut self,
        relative: Option<&Path>,
    ) -> Result<Vec<evertrace_capture::ConfinedDirectoryEntry>, SessionCatalogError> {
        let remaining = self
            .budget
            .max_entries
            .checked_sub(self.seen_entries)
            .filter(|value| *value != 0)
            .ok_or(SessionCatalogError::Budget)?;
        let entries = self
            .root
            .list_directory(relative, remaining, self.budget.deadline)
            .map_err(map_read)?;
        self.seen_entries = self
            .seen_entries
            .checked_add(entries.len())
            .ok_or(SessionCatalogError::Budget)?;
        Ok(entries)
    }

    fn read_header(
        &mut self,
        relative: PathBuf,
        identity: ConfinedFileIdentity,
    ) -> Result<CatalogedSession, SessionCatalogError> {
        if self.root_kind == SessionCatalogRootKind::AgySessions {
            let (session_id, _) = source_ids_from_relative(self.root_kind, &relative)?;
            let (summaries, db_unavailable) =
                load_agy_summaries(self.root_path, &[session_id.as_str()]);
            if db_unavailable {
                return Err(SessionCatalogError::Unavailable);
            }
            return self.read_header_with_agy_summary(
                relative,
                identity,
                summaries.get(&session_id),
            );
        }
        self.read_header_with_agy_summary(relative, identity, None)
    }

    fn read_header_with_agy_summary(
        &mut self,
        relative: PathBuf,
        identity: ConfinedFileIdentity,
        agy_summary: Option<&evertrace_agy::session_import::AgyConversationSummary>,
    ) -> Result<CatalogedSession, SessionCatalogError> {
        let (session_id, source_instance_id) = source_ids_from_relative(self.root_kind, &relative)?;
        let mut remaining = self
            .budget
            .max_metadata_bytes
            .checked_sub(self.read_bytes)
            .filter(|value| *value != 0)
            .ok_or(SessionCatalogError::Budget)?;
        let result = read_normalized_session_header(
            self.root_kind,
            self.root,
            &relative,
            identity,
            &mut remaining,
            self.budget.deadline,
        );
        self.read_bytes = self.budget.max_metadata_bytes - remaining;
        let header = result?;
        let started_at_us = source_timestamp_us(&header.timestamp);
        let (
            source_format,
            has_parent_session,
            workspace_hint,
            resolution,
            repository_id,
            worktree_id,
            repository_read_restrictions,
            metadata_state,
        ) = match self.root_kind {
            SessionCatalogRootKind::CodexSessions => {
                let workspace = header.cwd.as_deref();
                let (resolution, repository_id, worktree_id) = resolve_workspace(
                    workspace,
                    &header.git,
                    started_at_us.map(|time| (source_instance_id.as_str(), time)),
                    self.repositories,
                )?;
                (
                    SOURCE_FORMAT,
                    header.has_parent_session,
                    workspace.map(ToOwned::to_owned),
                    resolution,
                    repository_id,
                    worktree_id,
                    None,
                    MetadataState::Indexed,
                )
            }
            SessionCatalogRootKind::PiSessions => {
                let workspace = header.cwd.as_deref();
                let (resolution, repository_id, worktree_id) =
                    resolve_pi_workspace(workspace, self.repositories);
                (
                    PI_SOURCE_FORMAT,
                    header.has_parent_session,
                    workspace.map(ToOwned::to_owned),
                    resolution,
                    repository_id,
                    worktree_id,
                    None,
                    MetadataState::Indexed,
                )
            }
            SessionCatalogRootKind::AgySessions => {
                let has_parent_session = agy_summary.is_some_and(|item| item.has_parent_session());
                let mut paths = agy_summary
                    .map(|item| {
                        evertrace_agy::session_import::resolve_summary_workspace_paths(
                            item,
                            self.agy_config_dir,
                        )
                    })
                    .unwrap_or_default();
                if paths.is_empty() {
                    let canonical = self
                        .root_path
                        .join(&relative)
                        .to_string_lossy()
                        .into_owned();
                    if let Some(cwd) = self.agy_fresh_cwds.get(&canonical) {
                        paths.push(PathBuf::from(cwd));
                    }
                }
                let resolved = resolve_agy_workspace(&paths, self.repositories);
                if resolved.candidate_repository_ids.len()
                    > evertrace_store::MAX_REPOSITORY_READ_RESTRICTIONS
                {
                    return Err(SessionCatalogError::Unsupported);
                }
                let metadata_state = if resolved.resolution == WorkspaceResolutionKind::Unavailable
                    || resolved.has_unaccounted_path
                {
                    MetadataState::Partial
                } else {
                    MetadataState::Indexed
                };
                let restrictions = (!resolved.candidate_repository_ids.is_empty())
                    .then_some(resolved.candidate_repository_ids);
                (
                    AGY_SOURCE_FORMAT,
                    has_parent_session,
                    resolved.workspace_hint,
                    resolved.resolution,
                    resolved.repository_id,
                    resolved.worktree_id,
                    restrictions,
                    metadata_state,
                )
            }
        };
        let fingerprint = session_source_fingerprint(identity);
        let source_revision =
            session_source_revision(identity).map_err(|_| SessionCatalogError::Unsupported)?;
        Ok(CatalogedSession {
            source_instance_id,
            session_id,
            has_parent_session,
            metadata: SessionMetadata {
                source_path: relative.to_string_lossy().into_owned(),
                source_format: source_format.into(),
                started_at_us,
                ended_at_us: None,
                host: header.originator,
                model_profile: header.model_provider,
                workspace_hint,
                repository_hint: None,
                worktree_hint: None,
                workspace_resolution_kind: resolution,
                resolved_repository_instance_id: repository_id,
                resolved_worktree_instance_id: worktree_id,
                repository_read_restrictions,
                prospective_origin: None,
                file_size: identity.size,
                file_mtime_us: identity_mtime_us(identity)?,
                source_fingerprint: fingerprint.to_string(),
                source_revision,
                parser_version: 1,
                metadata_state,
            },
        })
    }
}

fn identity_mtime_us(identity: ConfinedFileIdentity) -> Result<i64, SessionCatalogError> {
    identity
        .mtime_seconds
        .checked_mul(1_000_000)
        .and_then(|value| {
            value.checked_add(i64::try_from(identity.mtime_nanoseconds / 1_000).ok()?)
        })
        .ok_or(SessionCatalogError::Unsupported)
}

use evertrace_codex::session_import::SessionGit;
#[cfg(test)]
use evertrace_codex::session_import::{SessionGitObject, SessionMetaPayload, SessionMetaRecord};

fn retain_read_restrictions(
    metadata: &mut SessionMetadata,
    old: Option<&SessionMetadata>,
    repositories: &RepositoryCurrentView,
    location: Option<&crate::repository::WorkspaceGitLocation>,
) -> Result<(), SessionImportServiceError> {
    let mut restrictions = metadata
        .read_restrictions()
        .collect::<std::collections::BTreeSet<_>>();
    if restrictions.len() > evertrace_store::MAX_REPOSITORY_READ_RESTRICTIONS {
        return Err(SessionImportServiceError::Unavailable);
    }
    let candidates = old
        .into_iter()
        .flat_map(SessionMetadata::read_restrictions)
        .chain(repositories.repositories.values().filter_map(|repository| {
            repository_candidate_at(metadata, repository, location)
                .then_some(repository.repository_id)
        }))
        .chain(repositories.worktrees.values().filter_map(|worktree| {
            worktree
                .path_history
                .iter()
                .any(|path| {
                    location.map_or_else(
                        || metadata.workspace_matches_path(&path.path),
                        |location| Path::new(&path.path) == location.worktree_path,
                    )
                })
                .then_some(worktree.repository_instance_id)
        }));
    for id in candidates {
        restrictions.insert(id);
        if restrictions.len() > evertrace_store::MAX_REPOSITORY_READ_RESTRICTIONS {
            return Err(SessionImportServiceError::Unavailable);
        }
    }
    metadata.repository_read_restrictions = Some(restrictions.into_iter().collect());
    Ok(())
}

fn workspace_location(
    metadata: &SessionMetadata,
    deadline: Instant,
) -> Result<
    Option<crate::repository::WorkspaceGitLocation>,
    evertrace_domain::repository::ProbeUnavailableReason,
> {
    metadata
        .workspace_hint
        .as_deref()
        .map(|workspace| crate::repository::workspace_git_location(Path::new(workspace), deadline))
        .unwrap_or(Ok(None))
}

fn repository_candidate_at(
    metadata: &SessionMetadata,
    repository: &evertrace_domain::repository::RepositoryInstance,
    location: Option<&crate::repository::WorkspaceGitLocation>,
) -> bool {
    location.map_or_else(
        || metadata.repository_candidate(repository),
        |location| {
            repository.common_dir_filesystem == Some(location.common_dir_filesystem)
                || Path::new(&repository.current_path) == location.worktree_path
                || repository
                    .path_history
                    .iter()
                    .any(|path| Path::new(&path.path) == location.worktree_path)
        },
    )
}

fn workspace_registered<'a>(
    location: &crate::repository::WorkspaceGitLocation,
    repository: &evertrace_domain::repository::RepositoryInstance,
    mut worktrees: impl Iterator<Item = &'a evertrace_domain::repository::WorktreeInstance>,
) -> bool {
    repository.common_dir_filesystem == Some(location.common_dir_filesystem)
        && worktrees.any(|worktree| {
            worktree.repository_instance_id == repository.repository_id
                && worktree.current_path.as_deref().map(Path::new)
                    == Some(location.worktree_path.as_path())
                && worktree
                    .git_admin_path_history
                    .last()
                    .is_some_and(|path| Path::new(&path.path) == location.git_dir)
        })
}

fn prospective_origin_matches_current_instance<'a>(
    metadata: &SessionMetadata,
    location: &crate::repository::WorkspaceGitLocation,
    repository: impl Fn(
        &evertrace_domain::ids::RepositoryId,
    ) -> Option<&'a evertrace_domain::repository::RepositoryInstance>,
    worktree: impl Fn(
        &evertrace_domain::ids::WorktreeId,
    ) -> Option<&'a evertrace_domain::repository::WorktreeInstance>,
    snapshot: impl Fn(
        &evertrace_domain::ids::WorktreeSnapshotId,
    ) -> Option<&'a evertrace_domain::repository::WorktreeSnapshot>,
    worktrees: impl Iterator<Item = &'a evertrace_domain::repository::WorktreeInstance>,
) -> Option<bool> {
    let origin = metadata.prospective_origin.as_ref()?;
    let snapshot = snapshot(&origin.snapshot_ref)?;
    let saved_worktree = worktree(&snapshot.worktree_instance_id)?;
    let saved_repository = repository(&saved_worktree.repository_instance_id)?;
    if saved_repository.common_dir_filesystem != Some(location.common_dir_filesystem) {
        return Some(false);
    }
    let mut current = worktrees.filter(|worktree| {
        worktree.lifecycle == evertrace_domain::repository::WorktreeLifecycle::Active
            && worktree.current_path.as_deref().map(Path::new)
                == Some(location.worktree_path.as_path())
            && worktree
                .git_admin_path_history
                .last()
                .is_some_and(|path| Path::new(&path.path) == location.git_dir)
            && repository(&worktree.repository_instance_id).is_some_and(|repository| {
                repository.common_dir_filesystem == Some(location.common_dir_filesystem)
            })
    });
    let actual = current.next()?;
    if current.next().is_some() {
        return None;
    }
    Some(
        actual.worktree_instance_id == snapshot.worktree_instance_id
            && actual.repository_instance_id == saved_worktree.repository_instance_id,
    )
}

fn repository_trust_path<'a>(
    metadata: &SessionMetadata,
    repository: &'a evertrace_domain::repository::RepositoryInstance,
    location: Option<&'a crate::repository::WorkspaceGitLocation>,
    worktrees: impl Iterator<Item = &'a evertrace_domain::repository::WorktreeInstance>,
) -> &'a str {
    if let Some(location) = location
        .filter(|location| repository.common_dir_filesystem == Some(location.common_dir_filesystem))
        && let Some(path) = location.worktree_path.to_str()
    {
        return path;
    }
    worktrees
        .filter(|worktree| worktree.repository_instance_id == repository.repository_id)
        .flat_map(|worktree| worktree.path_history.iter())
        .filter(|path| metadata.workspace_matches_path(&path.path))
        .max_by_key(|path| path.path.len())
        .map_or(repository.current_path.as_str(), |path| path.path.as_str())
}

struct RepositoryDiscoveryContext<'a> {
    current: &'a mut RepositoryCurrentView,
    incomplete_history: &'a [evertrace_domain::ids::RepositoryId],
    occurred_at_us: i64,
    deadline: Instant,
    payloads: &'a mut Vec<JournalPayload>,
    location: Option<&'a crate::repository::WorkspaceGitLocation>,
    source_reference: Option<&'a str>,
    source_observation: Option<RepositoryDiscoverySourceObservation<'a>>,
}

struct RepositoryDiscoverySourceObservation<'a> {
    repository: &'a SourceObservationRepositorySelector,
    selected: &'a mut Option<(SourceObservationS11Selector, SourceObservationS11Facts)>,
}

fn discover_source_repository(
    metadata: &SessionMetadata,
    source: &str,
    context: RepositoryDiscoveryContext<'_>,
) -> Result<(), SessionImportServiceError> {
    let RepositoryDiscoveryContext {
        current: repositories,
        incomplete_history,
        occurred_at_us,
        deadline,
        payloads,
        location,
        source_reference,
        mut source_observation,
    } = context;
    let Some(workspace) = metadata.workspace_hint.as_deref() else {
        return Ok(());
    };
    let Some(location) = location else {
        return Ok(());
    };
    if Instant::now() >= deadline
        || (source_reference.is_none()
            && repositories.repositories.values().any(|repository| {
                workspace_registered(location, repository, repositories.worktrees.values())
            }))
    {
        return Ok(());
    }
    let Ok(root) = ConfinedRoot::open_external_source(Path::new(workspace)) else {
        return Ok(());
    };
    let identity_candidates = repositories
        .repositories
        .values()
        .filter(|repository| {
            repository.common_dir_filesystem == Some(location.common_dir_filesystem)
        })
        .map(|repository| repository.repository_id)
        .collect::<std::collections::BTreeSet<_>>();
    let heads = repositories
        .worktrees
        .values()
        .filter(|tree| identity_candidates.contains(&tree.repository_instance_id))
        .filter_map(|tree| tree.current_snapshot_id)
        .filter_map(|id| repositories.snapshots.get(&id))
        .filter_map(|snapshot| snapshot.head_oid.as_ref())
        .filter_map(|head| crate::repository::GitOid::parse(head).ok())
        .take(64)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let mut incomplete_history = incomplete_history
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    for snapshot in repositories.snapshots.values() {
        if let Some(head) = snapshot.head_oid.as_ref()
            && !heads.iter().any(|probed| probed.as_str() == head)
            && let Some(tree) = repositories.worktrees.get(&snapshot.worktree_instance_id)
        {
            incomplete_history.insert(tree.repository_instance_id);
        }
    }
    let evidence_refs = source_reference.map_or_else(
        || vec![format!("session_import_preflight:{source}")],
        |reference| vec![reference.to_owned()],
    );
    let known_admin_paths = if let Some(observation) = source_observation.as_ref() {
        let selector = SourceObservationS11Selector {
            repository: observation.repository.clone(),
            source_reference: source_reference.unwrap_or_default().to_owned(),
            worktree_entry_paths: BTreeSet::new(),
        };
        SourceObservationS11Facts::select(repositories, &selector)
            .worktrees
            .values()
            .filter(|worktree| !worktree.lifecycle.is_terminal())
            .filter_map(|worktree| {
                worktree
                    .git_admin_path_history
                    .last()
                    .map(|path| path.path.clone())
            })
            .collect::<Vec<_>>()
    } else {
        repositories.known_admin_paths()
    };
    let evidence = if source_reference.is_some() {
        crate::repository::probe_repository(
            Path::new(workspace),
            crate::repository::HostTrustDecision::Trusted,
            &evidence_refs,
            occurred_at_us,
            &crate::repository::ProbeLimits::default(),
            &known_admin_paths,
            &heads,
        )
    } else {
        crate::repository::probe_repository_identity(
            Path::new(workspace),
            &evidence_refs,
            occurred_at_us,
            deadline,
            &heads,
        )
    }
    .map_err(|_| SessionImportServiceError::Unavailable)?;
    if root.revalidate().is_err()
        || evidence.unavailable_reason.is_some()
        || evidence.common_dir_filesystem != Some(location.common_dir_filesystem)
        || evidence.git_dir.as_deref().map(Path::new) != Some(location.git_dir.as_path())
    {
        return Ok(());
    }
    if let Some(observation) = source_observation.as_mut() {
        let selector = SourceObservationS11Selector {
            repository: observation.repository.clone(),
            source_reference: source_reference.unwrap_or_default().to_owned(),
            worktree_entry_paths: evidence
                .worktree_entries
                .iter()
                .map(|entry| entry.path.clone())
                .collect(),
        };
        let facts = SourceObservationS11Facts::select(repositories, &selector);
        *observation.selected = Some((selector, facts));
    }
    let input = crate::repository::RepositoryResolveInput {
        view: repositories,
        evidence: &evidence,
        derived_from_hint: None,
    };
    let resolution = if let Some(reference) = source_reference {
        crate::repository::resolve_repository_source_start(&input, reference)
    } else {
        input.resolve_with_incomplete_history(&incomplete_history)
    }
    .map_err(|_| SessionImportServiceError::Unavailable)?;
    payloads.extend(resolution.payloads());
    for repository in resolution.repositories {
        repositories
            .repositories
            .insert(repository.repository_id, repository);
    }
    for worktree in resolution.worktrees {
        repositories
            .worktrees
            .insert(worktree.worktree_instance_id, worktree);
    }
    for snapshot in resolution.snapshots {
        repositories
            .snapshots
            .insert(snapshot.worktree_snapshot_id, snapshot);
    }
    for transition in resolution.transitions {
        repositories
            .transitions
            .insert(transition.worktree_transition_id, transition);
    }
    for integration in resolution.integrations {
        repositories
            .integrations
            .insert(integration.integration_event_id, integration);
    }
    Ok(())
}

pub(crate) fn source_read_allowed(
    report: &CodexCapabilities,
    context: &evertrace_store::SessionImportContext,
    deadline: Instant,
) -> bool {
    source_read_decision(
        &crate::repository::RepositoryReadAuthority::observed(Some(report)),
        context,
        deadline,
    )
    .0
}

fn source_read_decision(
    authority: &crate::repository::RepositoryReadAuthority<'_>,
    context: &evertrace_store::SessionImportContext,
    deadline: Instant,
) -> (bool, Vec<evertrace_domain::repository::RepositoryInstance>) {
    let current = &context.current;
    let restrictions = current
        .metadata
        .read_restrictions()
        .collect::<std::collections::BTreeSet<_>>();
    let Ok(location) = workspace_location(&current.metadata, deadline) else {
        return (false, Vec::new());
    };
    let owner = location.as_ref().and_then(|location| {
        let mut matches = context.read_repositories.iter().filter(|repository| {
            workspace_registered(location, repository, context.read_worktrees.iter())
        });
        let owner = matches.next()?;
        matches.next().is_none().then_some(owner.repository_id)
    });
    let mut allowed = !(location.is_some() && owner.is_none())
        && !context.repository_purged
        && current.access_decision != Some(SessionAccessDecision::Revoked);
    let mut revoked = Vec::new();
    for repository in context.read_repositories.iter().filter(|repository| {
        restrictions.contains(&repository.repository_id)
            || repository_candidate_at(&current.metadata, repository, location.as_ref())
            || (location.is_none()
                && context.read_worktrees.iter().any(|worktree| {
                    worktree.repository_instance_id == repository.repository_id
                        && worktree
                            .path_history
                            .iter()
                            .any(|path| current.metadata.workspace_matches_path(&path.path))
                }))
    }) {
        let trust_path = repository_trust_path(
            &current.metadata,
            repository,
            location.as_ref(),
            context.read_worktrees.iter(),
        );
        let trust = authority.trust(Some(trust_path), deadline).state;
        if trust == RepositoryTrustState::Untrusted
            && !context.repository_purged
            && !repository
                .capability_state
                .as_ref()
                .is_some_and(|state| state.trust_revoked)
        {
            revoked.push(repository.clone());
        }
        if !restrictions.contains(&repository.repository_id)
            || !crate::repository::repository_read_gate(repository, context.repository_purged)
            || trust != RepositoryTrustState::Trusted
        {
            allowed = false;
        }
    }
    (allowed && Instant::now() < deadline, revoked)
}

pub(crate) fn source_ingest_read_allowed(
    report: &CodexCapabilities,
    context: &evertrace_store::SessionImportContext,
    deadline: Instant,
) -> bool {
    let current = &context.current;
    if current.metadata.repository_read_restrictions.is_none()
        || current.metadata.metadata_state != MetadataState::Indexed
        || (current.metadata.source_format == AGY_SOURCE_FORMAT
            && current.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Repository
            && current.metadata.read_restrictions().next().is_none())
        || (current.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Repository
            && current.access_decision != Some(SessionAccessDecision::Approved)
            && !current
                .metadata
                .prospective_origin
                .as_ref()
                .is_some_and(|origin| !origin.closed && origin.record_start.is_some()))
        || !source_read_allowed(report, context, deadline)
    {
        return false;
    }
    if current
        .metadata
        .prospective_origin
        .as_ref()
        .is_some_and(|origin| !origin.closed)
    {
        let Ok(Some(location)) = workspace_location(&current.metadata, deadline) else {
            return false;
        };
        if prospective_origin_matches_current_instance(
            &current.metadata,
            &location,
            |id| {
                context
                    .read_repositories
                    .iter()
                    .find(|value| &value.repository_id == id)
            },
            |id| {
                context
                    .read_worktrees
                    .iter()
                    .find(|value| &value.worktree_instance_id == id)
            },
            |id| {
                context
                    .read_snapshots
                    .iter()
                    .find(|value| &value.worktree_snapshot_id == id)
            },
            context.read_worktrees.iter(),
        ) != Some(true)
        {
            return false;
        }
    }
    source_header_current(report, current, deadline).is_some_and(|header| {
        !matches!(header.git, SessionGit::Object(_)) || !context.read_repositories.is_empty()
    })
}

fn open_matching_session_source(
    report: &CodexCapabilities,
    current: &SessionImportCurrent,
    deadline: Instant,
) -> Option<(ConfinedRoot, ConfinedFileIdentity, NormalizedSessionHeader)> {
    let root_kind = session_root_kind_for_format(&current.metadata.source_format)?;
    let relative = Path::new(&current.metadata.source_path);
    let mut matched = None;
    for qualified in qualified_roots_for_kind(report, root_kind) {
        let Ok(root) = ConfinedRoot::open_external_source(qualified.path()) else {
            continue;
        };
        let Ok(Some(identity)) = root.probe_regular_file(relative, deadline) else {
            continue;
        };
        if session_source_fingerprint(identity).to_string() != current.metadata.source_fingerprint {
            continue;
        }
        let mut remaining = MAX_RECORD_BYTES;
        let Ok(header) = read_normalized_session_header(
            root_kind,
            &root,
            relative,
            identity,
            &mut remaining,
            deadline,
        ) else {
            continue;
        };
        if header.id != current.session_id || Instant::now() >= deadline {
            continue;
        }
        if matched.is_some() {
            return None;
        }
        matched = Some((root, identity, header));
    }
    matched
}

fn source_header_current(
    report: &CodexCapabilities,
    current: &SessionImportCurrent,
    deadline: Instant,
) -> Option<NormalizedSessionHeader> {
    open_matching_session_source(report, current, deadline).map(|(_, _, header)| header)
}

async fn clear_closed_fence_scan(
    fence_scans: Option<&Mutex<ClosedFenceScanCache>>,
    source_key: &str,
) {
    if let Some(cache) = fence_scans {
        cache.lock().await.remove(source_key);
    }
}

pub(crate) async fn preflight_import_context_with_fence_scans(
    writer: &WriterHandle,
    report: &CodexCapabilities,
    context: &evertrace_store::SessionImportContext,
    config_hash: [u8; 32],
    fence_scans: Option<&Mutex<ClosedFenceScanCache>>,
) -> Result<bool, SessionImportServiceError> {
    let prepare_started = Instant::now();
    let allowance = std::time::Duration::from_millis(250);
    let location = workspace_location(&context.current.metadata, prepare_started + allowance)
        .map_err(|_| SessionImportServiceError::Unavailable)?;
    let needs_discovery = location.as_ref().is_some_and(|location| {
        !context.read_repositories.iter().any(|repository| {
            workspace_registered(location, repository, context.read_worktrees.iter())
        })
    });
    let preparation_time = prepare_started.elapsed();
    let located_context = if needs_discovery {
        let location = location
            .as_ref()
            .ok_or(SessionImportServiceError::Unavailable)?;
        let fresh = writer
            .session_import_context_with_repository(
                &context.current.source_key(),
                location.common_dir_filesystem,
                location
                    .common_dir
                    .to_str()
                    .ok_or(SessionImportServiceError::Unavailable)?,
            )
            .await
            .map_err(map_writer)?
            .ok_or(SessionImportServiceError::Unavailable)?;
        if fresh.current != context.current || fresh.job != context.job {
            return Ok(true);
        }
        Some(fresh)
    } else {
        None
    };
    let context = located_context.as_ref().unwrap_or(context);
    let current = &context.current;
    let source_key = current.source_key();
    let (_, revoked) = source_read_decision(
        &crate::repository::RepositoryReadAuthority::observed(Some(report)),
        context,
        Instant::now() + allowance.saturating_sub(preparation_time),
    );
    if crate::repository::record_trust_revocations(writer, revoked, config_hash)
        .await
        .map_err(map_writer)?
    {
        return Ok(true);
    }
    if context.repository_purged || current.access_decision == Some(SessionAccessDecision::Revoked)
    {
        clear_closed_fence_scan(fence_scans, &source_key).await;
        return Ok(false);
    }
    let mut repositories = RepositoryCurrentView {
        frontier: context.frontier,
        repositories: context
            .read_repositories
            .iter()
            .cloned()
            .map(|value| (value.repository_id, value))
            .collect(),
        worktrees: context
            .read_worktrees
            .iter()
            .cloned()
            .map(|value| (value.worktree_instance_id, value))
            .collect(),
        snapshots: context
            .read_snapshots
            .iter()
            .cloned()
            .map(|value| (value.worktree_snapshot_id, value))
            .collect(),
        ..RepositoryCurrentView::default()
    };
    let deadline = Instant::now() + allowance.saturating_sub(preparation_time);
    let mut metadata = current.metadata.clone();
    retain_read_restrictions(
        &mut metadata,
        Some(&current.metadata),
        &repositories,
        location.as_ref(),
    )?;
    let has_historical_permission = (current.metadata.workspace_resolution_kind
        == WorkspaceResolutionKind::Repository
        || current.access_decision == Some(SessionAccessDecision::Approved))
        && source_read_allowed(report, context, deadline);
    let resolve_closed_fence = has_historical_permission
        && metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed && origin.record_start.is_none());
    if !resolve_closed_fence {
        clear_closed_fence_scan(fence_scans, &source_key).await;
    }
    let origin_discontinued = metadata
        .prospective_origin
        .as_ref()
        .is_some_and(|origin| !origin.closed)
        && location.as_ref().is_some_and(|location| {
            prospective_origin_matches_current_instance(
                &metadata,
                location,
                |id| repositories.repositories.get(id),
                |id| repositories.worktrees.get(id),
                |id| repositories.snapshots.get(id),
                repositories.worktrees.values(),
            ) == Some(false)
        });
    if !needs_discovery
        && metadata == current.metadata
        && !resolve_closed_fence
        && !origin_discontinued
    {
        return Ok(false);
    }
    let (source_root, identity, header) = open_matching_session_source(report, current, deadline)
        .ok_or(SessionImportServiceError::Unavailable)?;
    if resolve_closed_fence {
        let relative = Path::new(&current.metadata.source_path);
        let relative_str = current.metadata.source_path.as_str();
        let origin = metadata
            .prospective_origin
            .as_mut()
            .ok_or(SessionImportServiceError::Unavailable)?;
        let cached_scanned_to = if let Some(cache) = fence_scans {
            cache
                .lock()
                .await
                .valid_scanned_to(&source_key, current, identity, origin.observed_end)
        } else {
            None
        };
        let boundary_fence = if cached_scanned_to.is_none() {
            check_observed_boundary(
                &source_root,
                relative_str,
                identity,
                origin.observed_end,
                deadline,
            )?
        } else {
            None
        };
        if let Some(fence) = boundary_fence {
            clear_closed_fence_scan(fence_scans, &source_key).await;
            source_root
                .revalidate_file(relative, identity)
                .map_err(|_| SessionImportServiceError::Unavailable)?;
            origin.record_start = Some(fence);
        } else {
            let scan_from = cached_scanned_to.unwrap_or(origin.observed_end);
            match scan_newline_with_cap(
                &source_root,
                relative_str,
                &current.metadata.source_format,
                identity,
                origin.observed_end,
                scan_from,
                deadline,
            )? {
                NewlineScan::Found { newline_end } => {
                    clear_closed_fence_scan(fence_scans, &source_key).await;
                    source_root
                        .revalidate_file(relative, identity)
                        .map_err(|_| SessionImportServiceError::Unavailable)?;
                    origin.record_start = Some(newline_end);
                }
                NewlineScan::Pending { scanned_to } => {
                    if let Some(cache) = fence_scans {
                        cache.lock().await.save(
                            &source_key,
                            current,
                            identity,
                            origin.observed_end,
                            scanned_to,
                        );
                    }
                    return Ok(false);
                }
            }
        }
    }
    let occurred = now_us().map_err(|_| SessionImportServiceError::Corrupt)?;
    let mut payloads = Vec::new();
    discover_source_repository(
        &metadata,
        &current.source_instance(),
        RepositoryDiscoveryContext {
            current: &mut repositories,
            incomplete_history: &context.incomplete_repository_history,
            occurred_at_us: occurred,
            deadline,
            payloads: &mut payloads,
            location: location.as_ref(),
            source_reference: None,
            source_observation: None,
        },
    )?;
    if let Some(location) = location.as_ref()
        && prospective_origin_matches_current_instance(
            &metadata,
            location,
            |id| repositories.repositories.get(id),
            |id| repositories.worktrees.get(id),
            |id| repositories.snapshots.get(id),
            repositories.worktrees.values(),
        ) == Some(false)
        && let Some(origin) = metadata.prospective_origin.as_mut()
    {
        origin.closed = true;
    }
    if current.metadata.repository_read_restrictions.is_none() {
        metadata.started_at_us = source_timestamp_us(&header.timestamp);
        let source = current.source_instance();
        let (kind, repository, worktree) = if matches!(
            current.metadata.source_format.as_str(),
            PI_SOURCE_FORMAT | AGY_SOURCE_FORMAT
        ) {
            resolve_pi_workspace(metadata.workspace_hint.as_deref(), &repositories)
        } else {
            resolve_workspace(
                metadata.workspace_hint.as_deref(),
                &header.git,
                metadata.started_at_us.map(|at| (source.as_str(), at)),
                &repositories,
            )
            .map_err(|_| SessionImportServiceError::Unavailable)?
        };
        metadata.workspace_resolution_kind = kind;
        metadata.resolved_repository_instance_id = repository;
        metadata.resolved_worktree_instance_id = worktree;
    } else {
        apply_native_workspace_resolution(&mut metadata, &repositories);
    }
    retain_read_restrictions(
        &mut metadata,
        Some(&current.metadata),
        &repositories,
        location.as_ref(),
    )?;
    let closed_partial_route = current.body_state == SessionBodyState::Partial
        && metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed)
        && metadata.workspace_resolution_kind != WorkspaceResolutionKind::Repository
        && current.access_decision != Some(SessionAccessDecision::Approved);
    if metadata != current.metadata {
        metadata_events(
            Some(current),
            current.session_id.clone(),
            current.source_instance_id.clone(),
            metadata,
            occurred,
            &mut payloads,
        )?;
    }
    if payloads.is_empty() {
        return Ok(false);
    }
    if (closed_partial_route || payloads.iter().any(|payload| matches!(payload, JournalPayload::SessionImportEventRecorded(event)
        if matches!(event.event, SessionImportEventKind::BodyStateAdvanced { body_state: SessionBodyState::BlockedScopeUnresolved, .. }))))
        && let Some(mut job) = context.job.clone()
    {
        job.state = JobStatus::Failed;
        job.lease_until_us = None;
        job.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Failed,
            reason: JobTerminalReason::SourceUnavailable,
            result_ref: Some(format!("session_import:{}", current.source_key())),
        }));
        payloads.push(JournalPayload::JobState(job));
    }
    let command = command(
        RequestId::new_v7(),
        "session_import_preflight",
        occurred,
        config_hash,
        SourceKind::System,
        payloads,
    )?;
    writer
        .commit_if_frontier(command, occurred, context.frontier)
        .await
        .map_err(map_writer)?;
    Ok(true)
}

pub(crate) fn source_summary_receipts(
    current: &evertrace_store::projections::CurrentFacts,
    source: &evertrace_domain::semantic::SemanticSourceTarget,
    after_sequence: u64,
    through_sequence: u64,
    refs: &[String],
) -> Result<Vec<evertrace_domain::evidence::SourceReceipt>, SessionImportServiceError> {
    if refs.is_empty()
        || refs.len() > 64
        || !refs.windows(2).all(|pair| pair[0] < pair[1])
        || !evertrace_store::is_session_import_source(source.source_instance_id.as_str())
    {
        return Err(SessionImportServiceError::Corrupt);
    }
    let mut observations = BTreeMap::new();
    let mut receipts = Vec::with_capacity(refs.len());
    for reference in refs {
        let observation_id = reference
            .parse::<evertrace_domain::ids::SourceObservationId>()
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        let (observation, _) = current
            .source_observation(observation_id)
            .ok_or(SessionImportServiceError::Corrupt)?;
        let receipt_id = observation.source_receipt_ref;
        observations.insert(
            receipt_id.to_string(),
            Box::new(observation.as_ref().clone()),
        );
        let (receipt, _) = current
            .source_receipt(receipt_id)
            .ok_or(SessionImportServiceError::Corrupt)?;
        receipts.push(receipt.as_ref().clone());
    }
    let suppressed =
        evertrace_store::ObjectDeletionCandidateAdmissionView::for_source_refs_current(
            current, refs,
        )
        .and_then(|view| view.source_refs_suppressed(refs))
        .map_err(|_| SessionImportServiceError::Corrupt)?;
    validate_source_summary_receipts(
        source,
        after_sequence,
        through_sequence,
        refs,
        observations,
        receipts,
        suppressed,
    )
}

pub(crate) fn source_summary_receipts_rows(
    rows: &[evertrace_store::ObjectRow],
    source: &evertrace_domain::semantic::SemanticSourceTarget,
    after_sequence: u64,
    through_sequence: u64,
    refs: &[String],
) -> Result<Vec<evertrace_domain::evidence::SourceReceipt>, SessionImportServiceError> {
    if refs.is_empty()
        || refs.len() > 64
        || !refs.windows(2).all(|pair| pair[0] < pair[1])
        || !evertrace_store::is_session_import_source(source.source_instance_id.as_str())
    {
        return Err(SessionImportServiceError::Corrupt);
    }
    let mut observations = BTreeMap::new();
    for row in rows.iter().filter(|row| {
        row.object_kind.as_deref() == Some("source_observation")
            && row
                .object_id
                .as_ref()
                .is_some_and(|id| refs.binary_search(id).is_ok())
    }) {
        let JournalPayload::SourceObservationRecorded(observation) = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionImportServiceError::Corrupt)?,
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?
        else {
            return Err(SessionImportServiceError::Corrupt);
        };
        observations.insert(observation.source_receipt_ref.to_string(), observation);
    }
    let mut receipts = Vec::new();
    for row in rows.iter().filter(|row| {
        row.object_kind.as_deref() == Some("source_receipt")
            && row
                .object_id
                .as_ref()
                .is_some_and(|id| observations.contains_key(id))
    }) {
        let JournalPayload::SourceReceiptRecorded(receipt) = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionImportServiceError::Corrupt)?,
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?
        else {
            return Err(SessionImportServiceError::Corrupt);
        };
        receipts.push(*receipt);
    }
    let suppressed =
        evertrace_store::ObjectDeletionCandidateAdmissionView::for_source_refs_rows(rows, refs)
            .and_then(|view| view.source_refs_suppressed(refs))
            .map_err(|_| SessionImportServiceError::Corrupt)?;
    validate_source_summary_receipts(
        source,
        after_sequence,
        through_sequence,
        refs,
        observations,
        receipts,
        suppressed,
    )
}

pub(crate) fn validate_source_summary_receipts(
    source: &evertrace_domain::semantic::SemanticSourceTarget,
    after_sequence: u64,
    through_sequence: u64,
    refs: &[String],
    observations: BTreeMap<String, Box<evertrace_domain::evidence::SourceObservation>>,
    mut receipts: Vec<evertrace_domain::evidence::SourceReceipt>,
    suppressed: bool,
) -> Result<Vec<evertrace_domain::evidence::SourceReceipt>, SessionImportServiceError> {
    if refs.is_empty()
        || refs.len() > 64
        || !refs.windows(2).all(|pair| pair[0] < pair[1])
        || !evertrace_store::is_session_import_source(source.source_instance_id.as_str())
    {
        return Err(SessionImportServiceError::Corrupt);
    }
    for receipt in &receipts {
        let observation = observations
            .get(&receipt.source_receipt_id.to_string())
            .ok_or(SessionImportServiceError::Corrupt)?;
        if refs
            .binary_search(&observation.source_observation_id.to_string())
            .is_err()
            || !source.contains_message(receipt, observation, after_sequence, through_sequence)
        {
            return Err(SessionImportServiceError::Corrupt);
        }
    }
    receipts.sort_by_key(|receipt| receipt.source_sequence);
    if receipts.len() != refs.len()
        || receipts.last().map(|receipt| receipt.source_sequence) != Some(through_sequence)
        || !receipts
            .windows(2)
            .all(|pair| pair[0].source_sequence < pair[1].source_sequence)
    {
        return Err(SessionImportServiceError::Corrupt);
    }
    if suppressed {
        return Err(SessionImportServiceError::Unavailable);
    }
    Ok(receipts)
}

pub(crate) async fn blocked_source_observations(
    writer: &WriterHandle,
    report: Option<&CodexCapabilities>,
    current: &evertrace_store::projections::CurrentFacts,
    refs: &[String],
    config_hash: [u8; 32],
) -> Result<std::collections::BTreeSet<String>, SessionImportServiceError> {
    let (blocked, revoked) = source_observations_read_assessment(
        writer,
        &crate::repository::RepositoryReadAuthority::retained(report),
        current,
        refs,
    )
    .await?;
    crate::repository::record_trust_revocations(writer, revoked, config_hash)
        .await
        .map_err(map_writer)?;
    Ok(blocked)
}

pub(crate) async fn source_observations_read_assessment(
    writer: &WriterHandle,
    authority: &crate::repository::RepositoryReadAuthority<'_>,
    current: &evertrace_store::projections::CurrentFacts,
    refs: &[String],
) -> Result<
    (
        BTreeSet<String>,
        Vec<evertrace_domain::repository::RepositoryInstance>,
    ),
    SessionImportServiceError,
> {
    if refs.len() > 64 || !refs.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(SessionImportServiceError::Unavailable);
    }
    let mut sources = BTreeMap::new();
    for reference in refs {
        let id = reference
            .parse::<evertrace_domain::ids::SourceObservationId>()
            .map_err(|_| SessionImportServiceError::Corrupt)?;
        let (observation, _) = current
            .source_observation(id)
            .ok_or(SessionImportServiceError::Corrupt)?;
        sources.insert(
            reference.clone(),
            observation.source_instance_id.as_str().to_owned(),
        );
    }
    source_instance_read_assessment(writer, authority, sources, None).await
}

pub(crate) async fn blocked_source_rows_from_rows_before(
    writer: &WriterHandle,
    report: Option<&CodexCapabilities>,
    all_rows: &[evertrace_store::ObjectRow],
    rows: &[&evertrace_store::ObjectRow],
    config_hash: [u8; 32],
    lookup: Option<&BTreeMap<&str, &evertrace_store::ObjectRow>>,
    deadline: Option<Instant>,
) -> Result<std::collections::BTreeSet<String>, SessionImportServiceError> {
    let (blocked, revoked) = source_rows_read_assessment(
        writer,
        &crate::repository::RepositoryReadAuthority::observed(report),
        all_rows,
        rows,
        lookup,
        deadline,
    )
    .await?;
    crate::repository::record_trust_revocations(writer, revoked, config_hash)
        .await
        .map_err(map_writer)?;
    Ok(blocked)
}

pub(crate) async fn source_rows_read_assessment(
    writer: &WriterHandle,
    authority: &crate::repository::RepositoryReadAuthority<'_>,
    all_rows: &[evertrace_store::ObjectRow],
    rows: &[&evertrace_store::ObjectRow],
    lookup: Option<&BTreeMap<&str, &evertrace_store::ObjectRow>>,
    deadline: Option<Instant>,
) -> Result<
    (
        std::collections::BTreeSet<String>,
        Vec<evertrace_domain::repository::RepositoryInstance>,
    ),
    SessionImportServiceError,
> {
    let mut row_sources: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut surface_observations: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut derived_observations: BTreeMap<
        String,
        Vec<(evertrace_domain::ids::SourceObservationId, bool)>,
    > = BTreeMap::new();
    let mut episode_digests: Vec<(String, evertrace_domain::ids::WorkEpisodeId, Vec<String>)> =
        Vec::new();
    let mut physical_sources: BTreeMap<String, Vec<evertrace_domain::ids::SourceObservationId>> =
        BTreeMap::new();
    let mut blocked = std::collections::BTreeSet::new();
    for row in rows {
        if !matches!(
            row.object_kind.as_deref(),
            Some(
                "source_receipt"
                    | "source_observation"
                    | "evidence_surface"
                    | "semantic_digest"
                    | "work_episode"
            )
        ) {
            continue;
        }
        let payload: JournalPayload = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionImportServiceError::Corrupt)?,
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?;
        match payload {
            JournalPayload::SemanticDigestRecorded(digest) => {
                digest
                    .validate()
                    .map_err(|_| SessionImportServiceError::Corrupt)?;
                if let Some(source) = &digest.source_target {
                    if source_summary_receipts_rows(
                        all_rows,
                        source,
                        digest.from_watermark,
                        digest.to_watermark,
                        &digest.selected_direct_refs,
                    )
                    .is_err()
                    {
                        blocked.insert(row.row_id.clone());
                        continue;
                    }
                    row_sources
                        .entry(row.row_id.clone())
                        .or_default()
                        .insert(source.source_instance_id.as_str().to_owned());
                } else if let Some(episode_id) = digest.episode_id {
                    episode_digests.push((
                        row.row_id.clone(),
                        episode_id,
                        digest.selected_direct_refs.clone(),
                    ));
                }
            }
            JournalPayload::WorkEpisodeRecorded(episode) => {
                if !episode.source_observation_refs.is_empty() {
                    let entry = derived_observations.entry(row.row_id.clone()).or_default();
                    let phys = physical_sources.entry(row.row_id.clone()).or_default();
                    for obs_id in episode.source_observation_refs {
                        entry.push((obs_id, true));
                        phys.push(obs_id);
                    }
                }
            }
            JournalPayload::SourceReceiptRecorded(receipt) => {
                physical_sources
                    .entry(row.row_id.clone())
                    .or_default()
                    .push(receipt.source_observation_id);
                row_sources
                    .entry(row.row_id.clone())
                    .or_default()
                    .insert(receipt.source_instance_id.as_str().to_owned());
            }
            JournalPayload::SourceObservationRecorded(observation) => {
                physical_sources
                    .entry(row.row_id.clone())
                    .or_default()
                    .push(observation.source_observation_id);
                row_sources
                    .entry(row.row_id.clone())
                    .or_default()
                    .insert(observation.source_instance_id.as_str().to_owned());
            }
            JournalPayload::EvidenceSurfaceRecorded(surface) => {
                physical_sources
                    .entry(row.row_id.clone())
                    .or_default()
                    .push(surface.source_observation_revision_ref);
                surface_observations
                    .entry(format!(
                        "object:evidence:source_observation:{}",
                        surface.source_observation_revision_ref
                    ))
                    .or_default()
                    .push(row.row_id.clone());
            }
            _ => return Err(SessionImportServiceError::Corrupt),
        }
    }
    if !episode_digests.is_empty() {
        let ep_id_strings = episode_digests
            .iter()
            .map(|(_, ep_id, _)| ep_id.to_string())
            .collect::<BTreeSet<_>>();
        let mut episode_by_id: BTreeMap<
            evertrace_domain::ids::WorkEpisodeId,
            evertrace_domain::work::WorkEpisode,
        > = BTreeMap::new();
        for row in all_rows.iter().filter(|row| {
            row.object_kind.as_deref() == Some("work_episode")
                && row
                    .object_id
                    .as_deref()
                    .is_some_and(|id| ep_id_strings.contains(id))
        }) {
            let JournalPayload::WorkEpisodeRecorded(episode) = serde_json::from_str(
                row.payload_json
                    .as_deref()
                    .ok_or(SessionImportServiceError::Corrupt)?,
            )
            .map_err(|_| SessionImportServiceError::Corrupt)?
            else {
                return Err(SessionImportServiceError::Corrupt);
            };
            match episode_by_id.get(&episode.episode_id) {
                Some(existing) if existing.revision_generation > episode.revision_generation => {}
                _ => {
                    episode_by_id.insert(episode.episode_id, *episode);
                }
            }
        }
        for (row_id, ep_id, direct_refs) in episode_digests {
            let mut ep_obs = BTreeSet::new();
            let mut is_session_episode = false;
            if let Some(episode) = episode_by_id.get(&ep_id)
                && !episode.source_observation_refs.is_empty()
            {
                is_session_episode = true;
                ep_obs.extend(episode.source_observation_refs.iter().copied());
            }
            let entry = derived_observations.entry(row_id.clone()).or_default();
            if is_session_episode {
                let phys = physical_sources.entry(row_id.clone()).or_default();
                for obs_id in &ep_obs {
                    entry.push((*obs_id, true));
                    phys.push(*obs_id);
                }
            }
            for reference in &direct_refs {
                if let Ok(obs_id) = reference.parse::<evertrace_domain::ids::SourceObservationId>()
                    && !ep_obs.contains(&obs_id)
                {
                    entry.push((obs_id, is_session_episode));
                    if is_session_episode {
                        physical_sources
                            .entry(row_id.clone())
                            .or_default()
                            .push(obs_id);
                    }
                }
            }
        }
    }
    let mut needed_obs_row_ids: BTreeSet<String> = surface_observations.keys().cloned().collect();
    for obs_list in derived_observations.values() {
        for (obs_id, _) in obs_list {
            needed_obs_row_ids.insert(format!("object:evidence:source_observation:{obs_id}"));
        }
    }
    let obs_rows: BTreeMap<&str, &evertrace_store::ObjectRow> = if needed_obs_row_ids.is_empty() {
        BTreeMap::new()
    } else {
        match lookup {
            Some(lookup) => needed_obs_row_ids
                .iter()
                .filter_map(|id| {
                    lookup
                        .get(id.as_str())
                        .map(|row| (row.row_id.as_str(), *row))
                })
                .collect(),
            None => all_rows
                .iter()
                .filter(|row| needed_obs_row_ids.contains(&row.row_id))
                .map(|row| (row.row_id.as_str(), row))
                .collect(),
        }
    };
    let mut obs_instances: BTreeMap<String, String> = BTreeMap::new();
    for (row_id, row) in obs_rows {
        let JournalPayload::SourceObservationRecorded(observation) = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(SessionImportServiceError::Corrupt)?,
        )
        .map_err(|_| SessionImportServiceError::Corrupt)?
        else {
            return Err(SessionImportServiceError::Corrupt);
        };
        obs_instances.insert(
            row_id.to_owned(),
            observation.source_instance_id.as_str().to_owned(),
        );
    }
    for (obs_row_id, targets) in &surface_observations {
        let Some(instance_id) = obs_instances.get(obs_row_id) else {
            return Err(SessionImportServiceError::Corrupt);
        };
        for target in targets {
            row_sources
                .entry(target.clone())
                .or_default()
                .insert(instance_id.clone());
        }
    }
    let has_deletion_rows = all_rows.iter().any(|row| {
        row.object_kind.as_deref() == Some(evertrace_store::purge::OBJECT_DELETION_LEDGER_KIND)
    });
    for (row_id, obs_list) in derived_observations {
        let mut session_obs_refs = BTreeSet::new();
        for (obs_id, require_present) in obs_list {
            let obs_row_id = format!("object:evidence:source_observation:{obs_id}");
            match obs_instances.get(&obs_row_id) {
                Some(instance_id) => {
                    let is_session = evertrace_store::is_session_import_source(instance_id);
                    if is_session || require_present {
                        row_sources
                            .entry(row_id.clone())
                            .or_default()
                            .insert(instance_id.clone());
                        if is_session {
                            physical_sources
                                .entry(row_id.clone())
                                .or_default()
                                .push(obs_id);
                        }
                        session_obs_refs.insert(obs_id.to_string());
                    }
                }
                None if require_present => {
                    blocked.insert(row_id.clone());
                    break;
                }
                None => {}
            }
        }
        if has_deletion_rows && !blocked.contains(&row_id) && !session_obs_refs.is_empty() {
            let refs_vec: Vec<String> = session_obs_refs.into_iter().collect();
            for chunk in refs_vec.chunks(64) {
                let suppressed =
                    evertrace_store::ObjectDeletionCandidateAdmissionView::for_source_refs_rows(
                        all_rows, chunk,
                    )
                    .and_then(|view| view.source_refs_suppressed(chunk))
                    .map_err(|_| SessionImportServiceError::Corrupt)?;
                if suppressed {
                    blocked.insert(row_id.clone());
                    break;
                }
            }
        }
    }
    let mut sources = BTreeMap::new();
    let mut source_row_owners = BTreeMap::new();
    for (row_id, instance_ids) in row_sources {
        for (idx, instance_id) in instance_ids.into_iter().enumerate() {
            let key = if idx == 0 {
                row_id.clone()
            } else {
                let composite = format!("{row_id}#{idx}");
                source_row_owners.insert(composite.clone(), row_id.clone());
                composite
            };
            sources.insert(key, instance_id);
        }
    }
    let deadline =
        deadline.unwrap_or_else(|| Instant::now() + crate::repository::SESSION_ROOT_PROBE_BUDGET);
    let (denied, mut revoked) =
        source_instance_read_assessment(writer, authority, sources, Some(deadline)).await?;
    for denied_key in denied {
        if let Some(owner) = source_row_owners.get(&denied_key) {
            blocked.insert(owner.clone());
        } else {
            blocked.insert(denied_key);
        }
    }
    let physical = physical_sources
        .values()
        .flatten()
        .copied()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let mut combined_scopes = evertrace_store::projections::ObservationRepositoryScopes::new();
    let mut repo_ids = BTreeSet::new();
    for ids in physical.chunks(usize::from(evertrace_domain::query::METADATA_READ_LIMIT)) {
        let scopes = writer
            .observation_repository_scopes(ids.iter().copied().collect(), deadline)
            .await
            .map_err(map_writer)?
            .ok_or(SessionImportServiceError::Unavailable)?;
        for (obs_id, repos) in scopes {
            repo_ids.extend(repos.iter().copied());
            combined_scopes.entry(obs_id).or_default().extend(repos);
        }
    }
    if !repo_ids.is_empty() {
        let (denied_repositories, observations) =
            crate::repository::repository_read_assessment(writer, repo_ids, authority, deadline)
                .await
                .map_err(map_writer)?;
        revoked.extend(observations);
        if !denied_repositories.is_empty() {
            blocked.extend(
                physical_sources
                    .iter()
                    .filter(|(_, obs_ids)| {
                        obs_ids.iter().any(|id| {
                            combined_scopes
                                .get(id)
                                .is_some_and(|ids| !ids.is_disjoint(&denied_repositories))
                        })
                    })
                    .map(|(row, _)| row.clone()),
            );
        }
    }
    Ok((blocked, revoked))
}

pub(crate) async fn blocked_source_instances(
    writer: &WriterHandle,
    report: Option<&CodexCapabilities>,
    sources: BTreeMap<String, String>,
    config_hash: [u8; 32],
    deadline: Option<Instant>,
) -> Result<std::collections::BTreeSet<String>, SessionImportServiceError> {
    let (blocked, revoked) = source_instance_read_assessment(
        writer,
        &crate::repository::RepositoryReadAuthority::observed(report),
        sources,
        deadline,
    )
    .await?;
    crate::repository::record_trust_revocations(writer, revoked, config_hash)
        .await
        .map_err(map_writer)?;
    Ok(blocked)
}

pub(crate) async fn source_instance_read_assessment(
    writer: &WriterHandle,
    authority: &crate::repository::RepositoryReadAuthority<'_>,
    sources: BTreeMap<String, String>,
    deadline: Option<Instant>,
) -> Result<
    (
        std::collections::BTreeSet<String>,
        Vec<evertrace_domain::repository::RepositoryInstance>,
    ),
    SessionImportServiceError,
> {
    let mut contexts = BTreeMap::new();
    for source in sources
        .values()
        .filter(|source| evertrace_store::is_session_import_source(source))
    {
        if contexts.contains_key(source) {
            continue;
        }
        let context = writer
            .session_import_context(source)
            .await
            .map_err(map_writer)?;
        contexts.insert(source.clone(), context);
    }
    let deadline =
        deadline.unwrap_or_else(|| Instant::now() + crate::repository::SESSION_ROOT_PROBE_BUDGET);
    let mut revoked = Vec::new();
    let permissions = contexts
        .into_iter()
        .map(|(source, context)| {
            let allowed = authority.available()
                && context.as_ref().is_some_and(|context| {
                    if context.current.source_instance() != source {
                        return false;
                    }
                    let (allowed, observations) =
                        source_read_decision(authority, context, deadline);
                    revoked.extend(observations);
                    allowed
                });
            (source, allowed)
        })
        .collect::<BTreeMap<_, _>>();
    let blocked = sources
        .into_iter()
        .filter_map(|(row, source)| (permissions.get(&source) == Some(&false)).then_some(row))
        .collect();
    Ok((blocked, revoked))
}

fn resolve_pi_workspace(
    workspace: Option<&str>,
    repositories: &RepositoryCurrentView,
) -> (
    WorkspaceResolutionKind,
    Option<evertrace_domain::ids::RepositoryId>,
    Option<evertrace_domain::ids::WorktreeId>,
) {
    let Some(workspace) = workspace else {
        return (WorkspaceResolutionKind::Unavailable, None, None);
    };
    let workspace_path = Path::new(workspace);
    let mut exact = repositories.worktrees.values().filter(|worktree| {
        repositories
            .repositories
            .contains_key(&worktree.repository_instance_id)
            && (worktree.current_path.as_deref() == Some(workspace)
                || worktree
                    .path_history
                    .iter()
                    .any(|path| path.path == workspace))
    });
    if let Some(worktree) = exact.next() {
        return if exact.next().is_none() {
            (
                WorkspaceResolutionKind::Repository,
                Some(worktree.repository_instance_id),
                Some(worktree.worktree_instance_id),
            )
        } else {
            (WorkspaceResolutionKind::Ambiguous, None, None)
        };
    }
    let mut best_depth = 0_usize;
    let mut best = None;
    let mut tied = false;
    for worktree in repositories.worktrees.values() {
        if !repositories
            .repositories
            .contains_key(&worktree.repository_instance_id)
        {
            continue;
        }
        let Some(current_path) = worktree.current_path.as_deref() else {
            continue;
        };
        let candidate = Path::new(current_path);
        if workspace_path.starts_with(candidate) {
            let depth = candidate.components().count();
            if depth > best_depth {
                best_depth = depth;
                best = Some((
                    worktree.repository_instance_id,
                    worktree.worktree_instance_id,
                ));
                tied = false;
            } else if depth == best_depth {
                tied = true;
            }
        }
    }
    match (best, tied) {
        (Some((repository, worktree)), false) => (
            WorkspaceResolutionKind::Repository,
            Some(repository),
            Some(worktree),
        ),
        _ => (WorkspaceResolutionKind::Ambiguous, None, None),
    }
}

fn agy_config_dir_for_brain_root(report: &CodexCapabilities, brain_root: &Path) -> Option<PathBuf> {
    let sibling = brain_root
        .parent()
        .and_then(Path::parent)
        .filter(|gemini| *gemini != Path::new("/"))
        .map(|gemini| gemini.join("config"));
    if let Some(ref expected) = sibling
        && report
            .verified_agy_config_roots()
            .iter()
            .any(|root| Path::new(root) == expected)
    {
        return sibling;
    }
    if let Some(host) = report
        .inventory_host()
        .filter(|host| host.host_kind == evertrace_codex::NativeHostKind::Agy)
    {
        let config = if host.config_root.file_name().and_then(|v| v.to_str()) == Some("config") {
            host.config_root.clone()
        } else {
            host.config_root.join("config")
        };
        return Some(config);
    }
    report
        .verified_agy_config_roots()
        .first()
        .map(PathBuf::from)
        .or(sibling)
}

fn load_agy_summaries(
    brain_root: &Path,
    conversation_ids: &[&str],
) -> (
    BTreeMap<String, evertrace_agy::session_import::AgyConversationSummary>,
    bool,
) {
    match evertrace_agy::session_import::AgySummaryReader::open_for_brain_root(brain_root) {
        Ok(None) => (BTreeMap::new(), false),
        Ok(Some(reader)) => match reader.fetch_summaries(conversation_ids) {
            Ok(map) => (map, false),
            Err(_) => (BTreeMap::new(), true),
        },
        Err(_) => (BTreeMap::new(), true),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AgyRootCheckResult {
    Root,
    Child,
    ReadError,
}

pub(crate) fn verify_agy_not_child_session(
    brain_root: &Path,
    conversation_id: &str,
) -> AgyRootCheckResult {
    let (summaries, db_unavailable) = load_agy_summaries(brain_root, &[conversation_id]);
    if db_unavailable {
        return AgyRootCheckResult::ReadError;
    }
    if summaries
        .get(conversation_id)
        .is_some_and(evertrace_agy::session_import::AgyConversationSummary::has_parent_session)
    {
        AgyRootCheckResult::Child
    } else {
        AgyRootCheckResult::Root
    }
}

fn workspace_resolution_inputs_agree(old: &SessionMetadata, current: &SessionMetadata) -> bool {
    old.workspace_hint == current.workspace_hint
        && (current.source_format != AGY_SOURCE_FORMAT
            || (current.workspace_resolution_kind != WorkspaceResolutionKind::Ambiguous
                && old.workspace_resolution_kind == current.workspace_resolution_kind))
}

#[derive(Debug, Eq, PartialEq)]
struct AgyWorkspaceResolution {
    workspace_hint: Option<String>,
    resolution: WorkspaceResolutionKind,
    repository_id: Option<evertrace_domain::ids::RepositoryId>,
    worktree_id: Option<evertrace_domain::ids::WorktreeId>,
    candidate_repository_ids: Vec<evertrace_domain::ids::RepositoryId>,
    has_unaccounted_path: bool,
}

impl AgyWorkspaceResolution {
    fn unresolved(
        resolution: WorkspaceResolutionKind,
        candidate_repository_ids: Vec<evertrace_domain::ids::RepositoryId>,
        has_unaccounted_path: bool,
    ) -> Self {
        Self {
            workspace_hint: None,
            resolution,
            repository_id: None,
            worktree_id: None,
            candidate_repository_ids,
            has_unaccounted_path,
        }
    }
}

fn collect_agy_candidate_repositories(
    paths: &[PathBuf],
    repositories: &RepositoryCurrentView,
) -> (Vec<evertrace_domain::ids::RepositoryId>, bool) {
    let mut ids = BTreeSet::new();
    let mut has_unaccounted_path = false;
    for path in paths {
        let Some(raw) = path.to_str() else {
            has_unaccounted_path = true;
            continue;
        };
        let mut matched_this_path = false;
        let (_, repo, _) = resolve_pi_workspace(Some(raw), repositories);
        if let Some(repo_id) = repo {
            ids.insert(repo_id);
            matched_this_path = true;
        }
        let target = Path::new(raw);
        for repository in repositories.repositories.values() {
            if target.starts_with(&repository.current_path)
                || repository
                    .path_history
                    .iter()
                    .any(|entry| target.starts_with(&entry.path))
            {
                ids.insert(repository.repository_id);
                matched_this_path = true;
            }
        }
        for worktree in repositories.worktrees.values() {
            if worktree
                .current_path
                .as_deref()
                .is_some_and(|root| target.starts_with(root))
                || worktree
                    .path_history
                    .iter()
                    .any(|entry| target.starts_with(&entry.path))
            {
                ids.insert(worktree.repository_instance_id);
                matched_this_path = true;
            }
        }
        if !matched_this_path {
            has_unaccounted_path = true;
        }
    }
    (ids.into_iter().collect(), has_unaccounted_path)
}

fn resolve_agy_workspace(
    paths: &[PathBuf],
    repositories: &RepositoryCurrentView,
) -> AgyWorkspaceResolution {
    if paths.is_empty() {
        return AgyWorkspaceResolution::unresolved(
            WorkspaceResolutionKind::Unavailable,
            Vec::new(),
            false,
        );
    }
    let (candidate_repository_ids, has_unaccounted_path) =
        collect_agy_candidate_repositories(paths, repositories);
    if paths.len() == 1 {
        let Some(raw) = paths[0].to_str() else {
            return AgyWorkspaceResolution::unresolved(
                WorkspaceResolutionKind::Ambiguous,
                candidate_repository_ids,
                true,
            );
        };
        let (kind, repo, wt) = resolve_pi_workspace(Some(raw), repositories);
        return AgyWorkspaceResolution {
            workspace_hint: Some(raw.to_owned()),
            resolution: kind,
            repository_id: repo,
            worktree_id: wt,
            candidate_repository_ids,
            has_unaccounted_path: false,
        };
    }
    let mut resolved_repo = None;
    let mut resolved_wt = None;
    let mut all_agree_one_worktree = true;
    for path in paths {
        let Some(raw) = path.to_str() else {
            all_agree_one_worktree = false;
            break;
        };
        let (kind, repo, wt) = resolve_pi_workspace(Some(raw), repositories);
        let (WorkspaceResolutionKind::Repository, Some(repo_id), Some(wt_id)) = (kind, repo, wt)
        else {
            all_agree_one_worktree = false;
            break;
        };
        if resolved_repo.is_some_and(|existing| existing != repo_id)
            || resolved_wt.is_some_and(|existing| existing != wt_id)
        {
            all_agree_one_worktree = false;
            break;
        }
        resolved_repo = Some(repo_id);
        resolved_wt = Some(wt_id);
    }
    if all_agree_one_worktree
        && let (Some(hint), Some(repo_id), Some(wt_id)) =
            (paths[0].to_str(), resolved_repo, resolved_wt)
    {
        return AgyWorkspaceResolution {
            workspace_hint: Some(hint.to_owned()),
            resolution: WorkspaceResolutionKind::Repository,
            repository_id: Some(repo_id),
            worktree_id: Some(wt_id),
            candidate_repository_ids,
            has_unaccounted_path: false,
        };
    }
    AgyWorkspaceResolution::unresolved(
        WorkspaceResolutionKind::Ambiguous,
        candidate_repository_ids,
        has_unaccounted_path,
    )
}

struct AgySameRevisionOutcome {
    authority_ok: bool,
    close_prospective: bool,
}

fn reconcile_same_revision_agy_metadata(
    old: &SessionImportCurrent,
    item: &mut CatalogedSession,
    repositories: &RepositoryCurrentView,
    report: &CodexCapabilities,
    deadline: Instant,
) -> Result<AgySameRevisionOutcome, SessionImportServiceError> {
    let location = if item.metadata.workspace_resolution_kind
        == WorkspaceResolutionKind::Unavailable
        && item.metadata.workspace_hint.is_none()
        && old.metadata.workspace_hint.is_some()
    {
        item.metadata.workspace_hint = old.metadata.workspace_hint.clone();
        item.metadata.workspace_resolution_kind = old.metadata.workspace_resolution_kind;
        item.metadata.resolved_repository_instance_id =
            old.metadata.resolved_repository_instance_id;
        item.metadata.resolved_worktree_instance_id = old.metadata.resolved_worktree_instance_id;
        item.metadata.repository_read_restrictions =
            old.metadata.repository_read_restrictions.clone();
        item.metadata.metadata_state = old.metadata.metadata_state;
        workspace_location(&item.metadata, deadline).ok().flatten()
    } else {
        let location = workspace_location(&item.metadata, deadline).ok().flatten();
        retain_read_restrictions(
            &mut item.metadata,
            Some(&old.metadata),
            repositories,
            location.as_ref(),
        )?;
        location
    };
    let workspace_drifted = item.metadata.workspace_resolution_kind
        != WorkspaceResolutionKind::Repository
        || item.metadata.metadata_state != MetadataState::Indexed
        || item.metadata.resolved_repository_instance_id
            != old.metadata.resolved_repository_instance_id
        || item.metadata.resolved_worktree_instance_id
            != old.metadata.resolved_worktree_instance_id;
    if workspace_drifted && old.metadata.prospective_origin.is_some() {
        // Preserve the original workspace hint only to keep the historical
        // prospective_origin anchor valid while downgrading scope to Ambiguous.
        item.metadata.workspace_hint = old.metadata.workspace_hint.clone();
        item.metadata.workspace_resolution_kind = WorkspaceResolutionKind::Ambiguous;
        item.metadata.resolved_repository_instance_id = None;
        item.metadata.resolved_worktree_instance_id = None;
    }
    let restrictions_trusted = item.metadata.read_restrictions().all(|id| {
        repositories
            .repositories
            .get(&id)
            .is_some_and(|repository| {
                crate::repository::read_report_path_trust_before(
                    report,
                    Some(repository_trust_path(
                        &item.metadata,
                        repository,
                        location.as_ref(),
                        repositories.worktrees.values(),
                    )),
                    deadline,
                )
                .state
                    == RepositoryTrustState::Trusted
            })
    });
    let close_prospective = item.has_parent_session || workspace_drifted;
    Ok(AgySameRevisionOutcome {
        authority_ok: !item.has_parent_session && !workspace_drifted && restrictions_trusted,
        close_prospective,
    })
}

fn apply_native_workspace_resolution(
    metadata: &mut SessionMetadata,
    repositories: &RepositoryCurrentView,
) {
    if !matches!(
        metadata.source_format.as_str(),
        PI_SOURCE_FORMAT | AGY_SOURCE_FORMAT
    ) || metadata.workspace_resolution_kind == WorkspaceResolutionKind::Repository
    {
        return;
    }
    if metadata.source_format == AGY_SOURCE_FORMAT
        && (metadata.metadata_state != MetadataState::Indexed
            || metadata
                .repository_read_restrictions
                .as_ref()
                .is_some_and(|ids| ids.len() > 1)
            || metadata
                .prospective_origin
                .as_ref()
                .is_some_and(|origin| origin.closed))
    {
        return;
    }
    let (kind, repository, worktree) =
        resolve_pi_workspace(metadata.workspace_hint.as_deref(), repositories);
    if kind == WorkspaceResolutionKind::Repository {
        metadata.workspace_resolution_kind = kind;
        metadata.resolved_repository_instance_id = repository;
        metadata.resolved_worktree_instance_id = worktree;
    }
}

fn resolve_workspace(
    workspace: Option<&str>,
    git: &SessionGit,
    source_time: Option<(&str, i64)>,
    repositories: &RepositoryCurrentView,
) -> Result<
    (
        WorkspaceResolutionKind,
        Option<evertrace_domain::ids::RepositoryId>,
        Option<evertrace_domain::ids::WorktreeId>,
    ),
    SessionCatalogError,
> {
    let Some(workspace) = workspace else {
        return Ok((WorkspaceResolutionKind::Unavailable, None, None));
    };
    let (SessionGit::Object(object), Some((source, at))) = (git, source_time) else {
        return Ok((WorkspaceResolutionKind::Ambiguous, None, None));
    };
    let Some(head) = object.commit_hash.as_deref() else {
        return Ok((WorkspaceResolutionKind::Ambiguous, None, None));
    };
    let mut matches = repositories.worktrees.values().filter(|worktree| {
        worktree.path_history.iter().any(|path| {
            path.path == workspace
                && path.first_observed_at_us <= at
                && path.last_observed_at_us >= at
                && path
                    .evidence_refs
                    .iter()
                    .any(|reference| reference == source)
        }) && repositories.snapshots.values().any(|snapshot| {
            snapshot.worktree_instance_id == worktree.worktree_instance_id
                && snapshot.head_oid.as_deref() == Some(head)
                && snapshot.captured_at_us == at
                && snapshot
                    .evidence_refs
                    .iter()
                    .any(|reference| reference == source)
        })
    });
    let Some(worktree) = matches.next() else {
        return Ok((WorkspaceResolutionKind::Ambiguous, None, None));
    };
    if matches.next().is_some()
        || !repositories
            .repositories
            .contains_key(&worktree.repository_instance_id)
    {
        return Ok((WorkspaceResolutionKind::Ambiguous, None, None));
    }
    Ok((
        WorkspaceResolutionKind::Repository,
        Some(worktree.repository_instance_id),
        Some(worktree.worktree_instance_id),
    ))
}

#[cfg(test)]
pub(crate) fn session_id_from_name(name: &str) -> Result<String, SessionCatalogError> {
    evertrace_codex::session_import::session_id_from_name(name)
        .map_err(|_| SessionCatalogError::Unsupported)
}

pub(crate) fn read_normalized_session_header(
    root_kind: SessionCatalogRootKind,
    root: &ConfinedRoot,
    relative: &Path,
    identity: ConfinedFileIdentity,
    remaining: &mut usize,
    deadline: Instant,
) -> Result<NormalizedSessionHeader, SessionCatalogError> {
    let (parsed_id, _) = source_ids_from_relative(root_kind, relative)?;
    let bytes = root
        .read_first_record(relative, identity, MAX_RECORD_BYTES, remaining, deadline)
        .map_err(|error| match error {
            ConfinedReadError::LimitExceeded {
                kind: evertrace_capture::ConfinedLimitKind::SingleFile,
                ..
            } => SessionCatalogError::Unsupported,
            other => map_read(other),
        })?;
    match root_kind {
        SessionCatalogRootKind::CodexSessions => {
            let name = relative
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or(SessionCatalogError::Unsupported)?;
            let header = evertrace_codex::session_import::parse_session_header(name, &bytes)
                .map_err(|_| SessionCatalogError::Unsupported)?;
            Ok(NormalizedSessionHeader {
                id: header.payload.id,
                session_id: header.payload.session_id,
                timestamp: header.timestamp,
                cwd: header.payload.cwd,
                originator: header.payload.originator,
                model_provider: header.payload.model_provider,
                git: header.payload.git,
                has_parent_session: false,
            })
        }
        SessionCatalogRootKind::PiSessions => {
            let name = relative
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or(SessionCatalogError::Unsupported)?;
            let header = evertrace_pi::session_import::parse_session_header(name, &bytes)
                .map_err(|_| SessionCatalogError::Unsupported)?;
            Ok(NormalizedSessionHeader {
                session_id: Some(header.id.clone()),
                id: header.id,
                timestamp: header.timestamp,
                cwd: Some(header.cwd),
                originator: Some("pi".to_owned()),
                model_provider: None,
                git: SessionGit::Missing,
                has_parent_session: header.parent_session.is_some(),
            })
        }
        SessionCatalogRootKind::AgySessions => {
            let timestamp =
                agy_first_step_timestamp_str(&bytes).ok_or(SessionCatalogError::Unsupported)?;
            Ok(NormalizedSessionHeader {
                session_id: Some(parsed_id.clone()),
                id: parsed_id,
                timestamp,
                cwd: None,
                originator: Some("agy".to_owned()),
                model_provider: None,
                git: SessionGit::Missing,
                has_parent_session: false,
            })
        }
    }
}

fn agy_first_step_timestamp_str(bytes: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct AgyHeaderTimestamp {
        created_at: Option<String>,
    }
    let parsed: AgyHeaderTimestamp = serde_json::from_slice(bytes).ok()?;
    let created_at = parsed.created_at?;
    evertrace_codex::source_time::parse_source_timestamp(&created_at)?;
    Some(created_at)
}

fn safe_pending_session_ancestor(transcript: &Path) -> bool {
    let Ok(uid) = evertrace_codex::install::current_uid() else {
        return false;
    };
    let mut found_existing = false;
    for ancestor in transcript.ancestors().skip(1) {
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if !meta.is_dir()
                    || meta.file_type().is_symlink()
                    || ![0, uid].contains(&meta.uid())
                    || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
                {
                    return false;
                }
                found_existing = true;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return false,
        }
    }
    found_existing
}

fn require_directory_component(
    value: &str,
    length: usize,
    entry_type: &ConfinedEntryType,
) -> Result<(), SessionCatalogError> {
    if *entry_type != ConfinedEntryType::Directory
        || value.len() != length
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(SessionCatalogError::Unsupported);
    }
    Ok(())
}

fn map_root(error: SessionCatalogRootError) -> SessionCatalogError {
    match error {
        SessionCatalogRootError::Unavailable | SessionCatalogRootError::Mismatch => {
            SessionCatalogError::Unavailable
        }
        SessionCatalogRootError::UnsafeIdentity => SessionCatalogError::Changed,
    }
}

fn map_read(error: ConfinedReadError) -> SessionCatalogError {
    match error {
        ConfinedReadError::Deadline | ConfinedReadError::LimitExceeded { .. } => {
            SessionCatalogError::Budget
        }
        ConfinedReadError::Changed => SessionCatalogError::Changed,
        _ => SessionCatalogError::Unsupported,
    }
}

pub(crate) fn session_source_fingerprint(identity: ConfinedFileIdentity) -> CasDigest {
    CasDigest::for_protected_bytes(
        format!(
            "{}:{}:{}:{}:{}:{}:{}",
            identity.device,
            identity.inode,
            identity.size,
            identity.mtime_seconds,
            identity.mtime_nanoseconds,
            identity.ctime_seconds,
            identity.ctime_nanoseconds
        )
        .as_bytes(),
    )
}

fn session_source_revision(identity: ConfinedFileIdentity) -> Result<SourceRevision, ()> {
    SourceRevision::parse(
        CasDigest::for_protected_bytes(
            format!("{}:{}", identity.device, identity.inode).as_bytes(),
        )
        .to_string(),
    )
    .map_err(|_| ())
}

fn queue_command(
    request_id: RequestId,
    current: &SessionImportCurrent,
    occurred_at_us: i64,
    config_hash: [u8; 32],
) -> Result<JournalCommand, SessionImportServiceError> {
    let mut revision = current.revision;
    let mut payloads = Vec::new();
    let needs_closed_agy_approval = current.metadata.source_format == AGY_SOURCE_FORMAT
        && current
            .metadata
            .prospective_origin
            .as_ref()
            .is_some_and(|origin| origin.closed);
    if (current.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Repository
        || needs_closed_agy_approval)
        && current.access_decision != Some(SessionAccessDecision::Approved)
    {
        revision += 1;
        payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
            SessionImportEvent {
                source_instance_id: current.source_instance_id.clone(),
                session_id: current.session_id.clone(),
                revision,
                predecessor_revision: Some(revision - 1),
                occurred_at_us,
                event: SessionImportEventKind::AccessDecision {
                    decision: SessionAccessDecision::Approved,
                    local_request_ref: request_id,
                    provenance_refs: vec![format!("local_cli:{request_id}")],
                },
            },
        )));
    }
    revision += 1;
    payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
        SessionImportEvent {
            source_instance_id: current.source_instance_id.clone(),
            session_id: current.session_id.clone(),
            revision,
            predecessor_revision: Some(revision - 1),
            occurred_at_us,
            event: SessionImportEventKind::BodyStateAdvanced {
                body_state: SessionBodyState::Queued,
                reason: BodyStateReason::Requested,
            },
        },
    )));
    payloads.push(JournalPayload::JobState(DurableJob {
        job_id: if current.source_instance_id.is_some() {
            JobId::new_v7()
        } else {
            JobId::from_uuid(request_id.as_uuid())
                .map_err(|_| SessionImportServiceError::Corrupt)?
        },
        idempotency_key: format!("session_import:{}", current.source_key()),
        target_revision: current.metadata.source_revision.as_str().to_owned(),
        target_watermark: current.source_event_seq,
        target_generation: revision,
        kind: "session_import_v1".into(),
        algorithm_revision: "session_import_v1".into(),
        model_id: None,
        priority: 0,
        state: JobStatus::Queued,
        attempt: 1,
        backoff_until_us: None,
        config_hash,
        budget: session_import_job_budget(),
        terminal: None,
        lease_until_us: None,
    }));
    command(
        request_id,
        &current.session_id,
        occurred_at_us,
        config_hash,
        SourceKind::Manual,
        payloads,
    )
}

fn revoke_command(
    request_id: RequestId,
    current: &SessionImportCurrent,
    active_job: Option<DurableJob>,
    occurred_at_us: i64,
    config_hash: [u8; 32],
) -> Result<JournalCommand, SessionImportServiceError> {
    let mut revision = current.revision;
    let mut payloads = Vec::new();
    if matches!(
        current.body_state,
        SessionBodyState::Queued
            | SessionBodyState::Importing
            | SessionBodyState::Imported
            | SessionBodyState::Partial
    ) {
        revision += 1;
        payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
            SessionImportEvent {
                source_instance_id: current.source_instance_id.clone(),
                session_id: current.session_id.clone(),
                revision,
                predecessor_revision: Some(revision - 1),
                occurred_at_us,
                event: SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::BlockedUnapproved,
                    reason: BodyStateReason::ApprovalUnavailable,
                },
            },
        )));
    }
    revision += 1;
    payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
        SessionImportEvent {
            source_instance_id: current.source_instance_id.clone(),
            session_id: current.session_id.clone(),
            revision,
            predecessor_revision: Some(revision - 1),
            occurred_at_us,
            event: SessionImportEventKind::AccessDecision {
                decision: SessionAccessDecision::Revoked,
                local_request_ref: request_id,
                provenance_refs: vec![format!("local_cli:{request_id}")],
            },
        },
    )));
    if let Some(mut job) = active_job {
        job.state = JobStatus::Failed;
        job.lease_until_us = None;
        job.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Failed,
            reason: JobTerminalReason::Revoked,
            result_ref: Some(format!("session_import:{}", current.source_key())),
        }));
        payloads.push(JournalPayload::JobState(job));
    }
    command(
        request_id,
        &current.session_id,
        occurred_at_us,
        config_hash,
        SourceKind::Manual,
        payloads,
    )
}

pub(crate) fn session_import_job_budget() -> JobBudget {
    JobBudget {
        max_items: 16,
        max_bytes: Some(256 * 1024),
        max_input_tokens: None,
        max_output_tokens: None,
        max_calls: None,
        max_wall_time_ms: 250,
    }
}

pub(crate) fn active_import_job(
    rows: &[evertrace_store::ObjectRow],
    session_id: &str,
) -> Result<Option<DurableJob>, SessionImportServiceError> {
    let key = format!("session_import:{session_id}");
    let mut jobs = rows.iter().filter_map(|row| {
        let json = row.payload_json.as_deref()?;
        let Ok(JournalPayload::JobState(job)) = serde_json::from_str(json) else {
            return None;
        };
        (job.idempotency_key == key && matches!(job.state, JobStatus::Queued | JobStatus::Leased))
            .then_some(job)
    });
    let job = jobs.next();
    if jobs.next().is_some() {
        return Err(SessionImportServiceError::Corrupt);
    }
    Ok(job)
}

fn command(
    request_id: RequestId,
    session_id: &str,
    occurred_at_us: i64,
    config_hash: [u8; 32],
    source_kind: SourceKind,
    payloads: Vec<JournalPayload>,
) -> Result<JournalCommand, SessionImportServiceError> {
    let events = payloads
        .into_iter()
        .map(|payload| {
            let event_session_id = match &payload {
                JournalPayload::SessionImportEventRecorded(event) => event.session_id.clone(),
                _ => session_id.to_owned(),
            };
            JournalEventDraft {
                occurred_at_us,
                source_kind,
                scope: EventScope {
                    session_id: Some(event_session_id),
                    ..EventScope::default()
                },
                causation_id: None,
                correlation_id: Some(request_id.to_string()),
                effective_config_hash: config_hash,
                algorithm_revision: "session_import_admin_v1".into(),
                payload,
            }
        })
        .collect();
    JournalCommand::new(
        CommandId::from_uuid(request_id.as_uuid())
            .map_err(|_| SessionImportServiceError::Corrupt)?,
        events,
    )
    .map_err(|_| SessionImportServiceError::Corrupt)
}

#[allow(clippy::too_many_arguments)]
fn reconcile_same_revision_item(
    root: &ConfinedRoot,
    source_key: &str,
    old: &SessionImportCurrent,
    item: &mut CatalogedSession,
    repositories: &RepositoryCurrentView,
    report: &CodexCapabilities,
    active_live_only: bool,
    cursor: &mut CatalogCursor,
    deadline: Instant,
) -> Result<bool, ()> {
    let mut agy_authority_ok = true;
    let mut close_prospective = false;
    if item.metadata.source_format == AGY_SOURCE_FORMAT {
        let outcome =
            reconcile_same_revision_agy_metadata(old, item, repositories, report, deadline)
                .map_err(|_| ())?;
        agy_authority_ok = outcome.authority_ok;
        close_prospective = outcome.close_prospective;
    } else if active_live_only {
        item.metadata.workspace_resolution_kind = old.metadata.workspace_resolution_kind;
        item.metadata.resolved_repository_instance_id =
            old.metadata.resolved_repository_instance_id;
        item.metadata.resolved_worktree_instance_id = old.metadata.resolved_worktree_instance_id;
        item.metadata.repository_read_restrictions =
            old.metadata.repository_read_restrictions.clone();
    } else if item.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Unavailable
        && old.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Unavailable
        && workspace_resolution_inputs_agree(&old.metadata, &item.metadata)
    {
        item.metadata.workspace_resolution_kind = old.metadata.workspace_resolution_kind;
        item.metadata.resolved_repository_instance_id =
            old.metadata.resolved_repository_instance_id;
        item.metadata.resolved_worktree_instance_id = old.metadata.resolved_worktree_instance_id;
    }
    item.metadata.prospective_origin = old.metadata.prospective_origin.clone();
    if close_prospective && let Some(origin) = item.metadata.prospective_origin.as_mut() {
        origin.closed = true;
    }
    if close_prospective {
        cursor.clear_source_tail_probes(source_key);
    } else {
        fill_prospective_record_start(root, source_key, &mut item.metadata, cursor, deadline)?;
    }
    Ok(agy_authority_ok)
}

fn payloads_replaced_source(payloads: &[JournalPayload]) -> bool {
    payloads.iter().any(|payload| {
        matches!(
            payload,
            JournalPayload::SessionImportEventRecorded(event)
                if matches!(
                    event.event,
                    SessionImportEventKind::BodyStateAdvanced {
                        body_state: SessionBodyState::SourceReplaced,
                        ..
                    }
                )
        )
    })
}

fn fill_prospective_record_start(
    root: &ConfinedRoot,
    source_key: &str,
    metadata: &mut SessionMetadata,
    cursor: &mut CatalogCursor,
    deadline: Instant,
) -> Result<(), ()> {
    let Some(origin) = metadata.prospective_origin.as_mut() else {
        return Ok(());
    };
    if origin.closed || origin.record_start.is_some() {
        return Ok(());
    }
    let identity = root
        .probe_regular_file(Path::new(&metadata.source_path), deadline)
        .ok()
        .flatten()
        .ok_or(())?;
    if let Some(boundary) = check_observed_boundary(
        root,
        &metadata.source_path,
        identity,
        origin.observed_end,
        deadline,
    )
    .map_err(|_| ())?
    {
        cursor.clear_tail_probe(source_key, TailProbeKind::ProspectiveStart);
        origin.record_start = Some(boundary);
        return Ok(());
    }
    let scan_from = cursor
        .take_valid_tail_probe(
            source_key,
            TailProbeKind::ProspectiveStart,
            &metadata.source_revision,
            identity,
            origin.observed_end,
        )
        .unwrap_or(origin.observed_end);
    match scan_newline_with_cap(
        root,
        &metadata.source_path,
        &metadata.source_format,
        identity,
        origin.observed_end,
        scan_from,
        deadline,
    )
    .map_err(|_| ())?
    {
        NewlineScan::Found { newline_end } => {
            cursor.clear_tail_probe(source_key, TailProbeKind::ProspectiveStart);
            origin.record_start = Some(newline_end);
        }
        NewlineScan::Pending { scanned_to } => {
            cursor.set_tail_probe(
                source_key,
                TailProbeKind::ProspectiveStart,
                &metadata.source_revision,
                identity,
                origin.observed_end,
                scanned_to,
            );
        }
    }
    Ok(())
}

fn should_queue_live_append(
    root: &ConfinedRoot,
    old: &SessionImportCurrent,
    metadata: &SessionMetadata,
    existing_context: Option<&evertrace_store::SessionImportContext>,
    cursor: &mut CatalogCursor,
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
        watermark,
        initial_ready,
        cursor,
        deadline,
    )
}

fn has_complete_live_append(
    root: &ConfinedRoot,
    old: &SessionImportCurrent,
    metadata: &SessionMetadata,
    watermark: Option<&evertrace_store::SourceIngestWatermark>,
    initial_ready: bool,
    cursor: &mut CatalogCursor,
    deadline: Instant,
) -> bool {
    let source_key = old.source_key();
    let Some(origin) = old.metadata.prospective_origin.as_ref() else {
        cursor.clear_source_tail_probes(&source_key);
        return false;
    };
    if origin.closed || metadata.source_revision != old.metadata.source_revision {
        cursor.clear_source_tail_probes(&source_key);
        return false;
    }
    let Some(start) = metadata
        .prospective_origin
        .as_ref()
        .and_then(|origin| origin.record_start)
    else {
        return false;
    };
    let durable_end = match watermark.filter(|wm| wm.source_revision == metadata.source_revision) {
        Some(wm) if wm.confirmed_prefix_digest.is_some() => wm.source_sequence.max(start),
        _ => start,
    };
    let track_durable = matches!(
        old.body_state,
        SessionBodyState::NotImported
            | SessionBodyState::Imported
            | SessionBodyState::Partial
            | SessionBodyState::BlockedUntrusted
    );
    let (min_size, after) = if initial_ready {
        (0, 0)
    } else if track_durable {
        (durable_end, durable_end)
    } else {
        (old.metadata.file_size, start.max(old.metadata.file_size))
    };
    if metadata.file_size <= min_size {
        return false;
    }
    let Ok(Some(identity)) = root.probe_regular_file(Path::new(&metadata.source_path), deadline)
    else {
        return false;
    };
    metadata.file_size == identity.size
        && has_complete_record_after(
            root,
            &source_key,
            metadata,
            identity,
            after,
            cursor,
            deadline,
        )
}

fn distinct_updated_sessions(payloads: &[JournalPayload]) -> usize {
    payloads
        .iter()
        .filter_map(|payload| match payload {
            JournalPayload::SessionImportEventRecorded(event) => Some(event.source_key()),
            _ => None,
        })
        .collect::<BTreeSet<_>>()
        .len()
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

fn metadata_events(
    old: Option<&SessionImportCurrent>,
    session_id: String,
    source_instance_id: Option<String>,
    metadata: SessionMetadata,
    occurred_at_us: i64,
    payloads: &mut Vec<JournalPayload>,
) -> Result<(), SessionImportServiceError> {
    metadata_events_internal(
        old,
        session_id,
        source_instance_id,
        metadata,
        occurred_at_us,
        false,
        payloads,
    )
}

fn metadata_events_internal(
    old: Option<&SessionImportCurrent>,
    session_id: String,
    source_instance_id: Option<String>,
    metadata: SessionMetadata,
    occurred_at_us: i64,
    complete_live_append: bool,
    payloads: &mut Vec<JournalPayload>,
) -> Result<(), SessionImportServiceError> {
    let mut revision = old.map_or(0, |value| value.revision);
    if let Some(old) = old {
        let source_changed = old.metadata.source_revision != metadata.source_revision
            || metadata.file_size < old.metadata.file_size
            || (metadata.source_path == old.metadata.source_path
                && metadata.file_size == old.metadata.file_size
                && metadata.file_mtime_us != old.metadata.file_mtime_us);
        let scope_unavailable = matches!(
            metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Ambiguous | WorkspaceResolutionKind::Unavailable
        );
        let transition = if source_changed
            && !matches!(
                old.body_state,
                SessionBodyState::NotImported | SessionBodyState::SourceReplaced
            ) {
            Some((
                SessionBodyState::SourceReplaced,
                BodyStateReason::SourceReplaced,
            ))
        } else if scope_unavailable
            && (metadata.repository_read_restrictions.is_none()
                || old.access_decision != Some(SessionAccessDecision::Approved))
            && !metadata
                .prospective_origin
                .as_ref()
                .is_some_and(|origin| !origin.closed && origin.record_start.is_some())
            && !(metadata.prospective_origin.is_some()
                && matches!(
                    old.body_state,
                    SessionBodyState::Partial | SessionBodyState::Imported
                ))
            && !matches!(
                old.body_state,
                SessionBodyState::NotImported
                    | SessionBodyState::BlockedScopeUnresolved
                    | SessionBodyState::Failed
                    | SessionBodyState::SourceReplaced
            )
        {
            Some((
                SessionBodyState::BlockedScopeUnresolved,
                BodyStateReason::ScopeUnresolved,
            ))
        } else {
            None
        };
        if let Some((body_state, reason)) = transition {
            if old.body_state == SessionBodyState::Importing
                && body_state == SessionBodyState::BlockedScopeUnresolved
            {
                revision += 1;
                payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
                    SessionImportEvent {
                        source_instance_id: source_instance_id.clone(),
                        session_id: session_id.clone(),
                        revision,
                        predecessor_revision: Some(revision - 1),
                        occurred_at_us,
                        event: SessionImportEventKind::BodyStateAdvanced {
                            body_state: SessionBodyState::Partial,
                            reason: BodyStateReason::ApprovalUnavailable,
                        },
                    },
                )));
            }
            revision += 1;
            payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
                SessionImportEvent {
                    source_instance_id: source_instance_id.clone(),
                    session_id: session_id.clone(),
                    revision,
                    predecessor_revision: Some(revision - 1),
                    occurred_at_us,
                    event: SessionImportEventKind::BodyStateAdvanced { body_state, reason },
                },
            )));
        }
    }
    let append_arrived = old.is_some_and(|old| {
        old.metadata.source_revision == metadata.source_revision
            && match old.metadata.prospective_origin.as_ref() {
                Some(origin) if origin.closed => false,
                Some(_) => {
                    complete_live_append
                        && matches!(
                            old.body_state,
                            SessionBodyState::NotImported
                                | SessionBodyState::Partial
                                | SessionBodyState::Imported
                                | SessionBodyState::BlockedUntrusted
                                | SessionBodyState::Failed
                                | SessionBodyState::SourceReplaced
                        )
                }
                None => {
                    metadata.source_format != AGY_SOURCE_FORMAT
                        && metadata.file_size > old.metadata.file_size
                        && old.body_state == SessionBodyState::Imported
                }
            }
    });
    if old.is_none_or(|old| old.metadata != metadata) {
        revision += 1;
        payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
            SessionImportEvent {
                source_instance_id: source_instance_id.clone(),
                session_id: session_id.clone(),
                revision,
                predecessor_revision: revision.checked_sub(1).filter(|value| *value != 0),
                occurred_at_us,
                event: SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata),
                },
            },
        )));
    }
    if append_arrived {
        revision += 1;
        payloads.push(JournalPayload::SessionImportEventRecorded(Box::new(
            SessionImportEvent {
                source_instance_id: source_instance_id.clone(),
                session_id,
                revision,
                predecessor_revision: Some(revision - 1),
                occurred_at_us,
                event: SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Queued,
                    reason: BodyStateReason::Requested,
                },
            },
        )));
    }
    Ok(())
}

fn append_queued_import_jobs(
    payloads: &mut Vec<JournalPayload>,
    current_sessions: &SessionImportCurrentView,
    frontier: u64,
    config_hash: [u8; 32],
) -> Result<(), SessionImportServiceError> {
    let mut queued = Vec::new();
    for (queued_index, payload) in payloads.iter().enumerate() {
        let JournalPayload::SessionImportEventRecorded(event) = payload else {
            continue;
        };
        if !matches!(
            event.event,
            SessionImportEventKind::BodyStateAdvanced {
                body_state: SessionBodyState::Queued,
                ..
            }
        ) {
            continue;
        }
        let source_key = event.source_key();
        let metadata = payloads
            .iter()
            .take(queued_index)
            .rev()
            .find_map(|previous| match previous {
                JournalPayload::SessionImportEventRecorded(previous)
                    if previous.source_key() == source_key =>
                {
                    match &previous.event {
                        SessionImportEventKind::MetadataObserved { metadata } => {
                            Some(metadata.as_ref().clone())
                        }
                        _ => None,
                    }
                }
                _ => None,
            })
            .or_else(|| {
                current_sessions
                    .sessions
                    .get(&source_key)
                    .map(|existing| existing.metadata.clone())
            })
            .ok_or(SessionImportServiceError::Corrupt)?;
        let event_offset = u64::try_from(queued_index)
            .map_err(|_| SessionImportServiceError::Corrupt)?
            .checked_add(1)
            .ok_or(SessionImportServiceError::Corrupt)?;
        let target_watermark = frontier
            .checked_add(event_offset)
            .ok_or(SessionImportServiceError::Corrupt)?;
        queued.push((
            source_key,
            event.revision,
            metadata.source_revision.as_str().to_owned(),
            target_watermark,
        ));
    }
    for (source_key, generation, target_revision, target_watermark) in queued {
        payloads.push(JournalPayload::JobState(DurableJob {
            job_id: JobId::new_v7(),
            idempotency_key: format!("session_import:{source_key}"),
            target_revision,
            target_watermark,
            target_generation: generation,
            kind: "session_import_v1".into(),
            algorithm_revision: "session_import_v1".into(),
            model_id: None,
            priority: 0,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash,
            budget: session_import_job_budget(),
            terminal: None,
            lease_until_us: None,
        }));
    }
    Ok(())
}

fn map_writer(error: WriterActorError) -> SessionImportServiceError {
    match error {
        WriterActorError::InvalidInput | WriterActorError::IdempotencyConflict => {
            SessionImportServiceError::InvalidCommand
        }
        WriterActorError::StaleFrontier => SessionImportServiceError::StaleFrontier,
        WriterActorError::Stopped | WriterActorError::StoreCorrupt | WriterActorError::Store => {
            SessionImportServiceError::Writer
        }
    }
}

fn valid_session_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.chars().any(char::is_control)
        && value != "."
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn now_us() -> Result<i64, ()> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_micros()).ok())
        .ok_or(())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        time::{Duration, SystemTime},
    };

    use crate::repository::{observe_session_catalog_report, observe_session_source_report};

    use super::*;

    fn temp_root() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("evertrace-s28-{}-{nonce}", std::process::id()))
    }

    struct SourceObservationFixture {
        root: PathBuf,
        workspace: PathBuf,
        sessions_root: PathBuf,
        dated: PathBuf,
        head: String,
        writer: WriterHandle,
        task: crate::WriterTask,
    }

    impl SourceObservationFixture {
        async fn new() -> Self {
            let root = temp_root();
            fs::create_dir_all(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let workspace = root.join("repository");
            fs::create_dir(&workspace).unwrap();
            fixture_git(&workspace, &["init", "-q", "-b", "main"]);
            fixture_git(&workspace, &["commit", "--allow-empty", "-qm", "initial"]);
            let head = fixture_git(&workspace, &["rev-parse", "HEAD"]);
            let adapter = root.join("adapter");
            let sessions_root = adapter.join("sessions");
            let dated = sessions_root.join("2026/10/18");
            fs::create_dir_all(&dated).unwrap();
            for path in [
                adapter.clone(),
                sessions_root.clone(),
                sessions_root.join("2026"),
                sessions_root.join("2026/10"),
                dated.clone(),
            ] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            fs::write(
                adapter.join("config.toml"),
                format!(
                    "[projects.{}]\ntrust_level = \"trusted\"\n",
                    serde_json::to_string(workspace.to_str().unwrap()).unwrap()
                ),
            )
            .unwrap();
            fs::set_permissions(
                adapter.join("config.toml"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let journal = crate::open_writer(&root.join("data")).await.unwrap();
            let (writer, task) = crate::spawn_writer(journal, 8).unwrap();
            Self {
                root,
                workspace,
                sessions_root,
                dated,
                head,
                writer,
                task,
            }
        }

        fn write_source(&self, session_id: &str) -> PathBuf {
            self.write_source_in(session_id, &self.workspace, &self.head)
        }

        fn write_source_in(&self, session_id: &str, workspace: &Path, head: &str) -> PathBuf {
            let transcript = self.dated.join(format!(
                "rollout-2026-10-18T00-00-00-{session_id}_{session_id}.jsonl"
            ));
            let header = serde_json::json!({
                "timestamp": "2026-10-18T00:00:00Z",
                "type": "session_meta",
                "payload": {
                    "id": session_id,
                    "session_id": session_id,
                    "cwd": workspace,
                    "originator": "codex_cli_rs",
                    "model_provider": "openai",
                    "timestamp": "2026-10-18T00:00:00Z",
                    "agent_nickname": null,
                    "agent_path": null,
                    "context_window": 258400,
                    "history_mode": "save-all",
                    "multi_agent_version": "1",
                    "parent_thread_id": null,
                    "thread_source": "cli",
                    "git": { "commit_hash": head }
                }
            });
            fs::write(&transcript, format!("{header}\n")).unwrap();
            fs::set_permissions(&transcript, fs::Permissions::from_mode(0o600)).unwrap();
            transcript
        }

        fn report(&self, transcript: &Path, session_id: &str) -> CodexCapabilities {
            observe_session_catalog_report(
                transcript.to_str(),
                session_id,
                "r491-source-observation",
                None,
            )
            .unwrap()
        }

        async fn commit_unrelated_metadata(
            &self,
            report: &CodexCapabilities,
            session_id: &str,
        ) -> u64 {
            let items = catalog_codex_sessions(
                report,
                &self.sessions_root,
                &RepositoryCurrentView::default(),
                SessionCatalogBudget {
                    max_entries: 32,
                    max_metadata_bytes: 4 * 1024 * 1024,
                    deadline: Instant::now() + Duration::from_secs(2),
                },
            )
            .unwrap();
            let item = items
                .into_iter()
                .find(|item| item.session_id == session_id)
                .unwrap();
            let mut payloads = Vec::new();
            let occurred_at_us = now_us().unwrap();
            metadata_events(
                None,
                item.session_id.clone(),
                Some(item.source_instance_id.clone()),
                item.metadata,
                occurred_at_us,
                &mut payloads,
            )
            .unwrap();
            assert_eq!(payloads.len(), 1);
            let request_id = RequestId::new_v7();
            let prepared = command(
                request_id,
                session_id,
                occurred_at_us,
                [0; 32],
                SourceKind::System,
                payloads,
            )
            .unwrap();
            self.writer.commit(prepared, occurred_at_us).await.unwrap();
            self.writer
                .session_catalog_current_context()
                .await
                .unwrap()
                .frontier
        }

        async fn close(self) {
            self.task.shutdown_and_join().await.unwrap();
            drop(self.writer);
            fs::remove_dir_all(self.root).unwrap();
        }
    }

    fn fixture_git(path: &Path, args: &[&str]) -> String {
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
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    #[tokio::test]
    async fn native_source_observation_commits_across_unrelated_writer_and_cancelled_waiter() {
        let fixture = SourceObservationFixture::new().await;
        let target_id = "019d0000-0000-7000-8000-0000000000a1";
        let unrelated_id = "019d0000-0000-7000-8000-0000000000a2";
        let cancelled_id = "019d0000-0000-7000-8000-0000000000a3";
        let live_id = "019d0000-0000-7000-8000-0000000000a4";
        let transcript = fixture.write_source(target_id);
        let unrelated_transcript = fixture.write_source(unrelated_id);
        let cancelled_transcript = fixture.write_source(cancelled_id);
        let live_transcript = fixture.write_source(live_id);
        let invocation_started = Instant::now();
        let deadline = invocation_started + Duration::from_secs(2);
        let report = fixture.report(&transcript, target_id);
        let request_id = RequestId::new_v7();
        let command_id = CommandId::from_uuid(request_id.as_uuid()).unwrap();
        let source_reference = format!("native_session_source_observation:{request_id}");
        let initial_frontier = fixture
            .writer
            .session_catalog_current_context()
            .await
            .unwrap()
            .frontier;
        let (prepared, mut prepared_rx) = mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let service = SessionCatalogService::new(fixture.writer.clone(), [0; 32])
            .with_observation_commit_seam(ObservationCommitSeam {
                prepared,
                release: Arc::clone(&release),
            });
        let service_for_first = service.clone();
        let session = target_id.to_owned();
        let transcript_path = transcript.clone();
        let first_report = report.clone();
        let first_reference = source_reference.clone();
        let observation = tokio::spawn(async move {
            service_for_first
                .observe_native_session_source(
                    request_id,
                    &first_report,
                    &session,
                    transcript_path.to_str().unwrap(),
                    &first_reference,
                    deadline,
                )
                .await
        });
        let observed_frontier = prepared_rx.recv().await.unwrap();
        let cancelled_request = RequestId::new_v7();
        let cancelled_deadline = Instant::now() + Duration::from_secs(2);
        let cancelled_report = fixture.report(&cancelled_transcript, cancelled_id);
        let cancelled_session = cancelled_id.to_owned();
        let cancelled_path = cancelled_transcript.clone();
        let cancelled_reference = format!("native_session_source_observation:{cancelled_request}");
        let cancelled_service = service.clone();
        let cancelled = tokio::spawn(async move {
            cancelled_service
                .observe_native_session_source(
                    cancelled_request,
                    &cancelled_report,
                    &cancelled_session,
                    cancelled_path.to_str().unwrap(),
                    &cancelled_reference,
                    cancelled_deadline,
                )
                .await
        });
        tokio::task::yield_now().await;
        assert!(
            !cancelled.is_finished(),
            "queued observation should wait for the permit"
        );
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        assert!(
            fixture
                .writer
                .session_import_context(&format!("session-rollout:{cancelled_id}:{cancelled_id}"))
                .await
                .unwrap()
                .is_none()
        );

        let live_request = RequestId::new_v7();
        let live_started = Instant::now();
        let live_deadline = live_started + Duration::from_secs(2);
        let live_report = fixture.report(&live_transcript, live_id);
        let live_session = live_id.to_owned();
        let live_path = live_transcript.clone();
        let live_reference = format!("native_session_source_observation:{live_request}");
        let expected_live_reference = live_reference.clone();
        let live_service = service.clone();
        let live = tokio::spawn(async move {
            let result = live_service
                .observe_native_session_source(
                    live_request,
                    &live_report,
                    &live_session,
                    live_path.to_str().unwrap(),
                    &live_reference,
                    live_deadline,
                )
                .await;
            (live_started.elapsed(), result)
        });
        let refresh_result = service.refresh(&report).await;
        let active_refresh_result = service.refresh_active(&report).await;
        let unrelated_frontier = fixture
            .commit_unrelated_metadata(
                &fixture.report(&unrelated_transcript, unrelated_id),
                unrelated_id,
            )
            .await;
        let interleaving_is_real =
            observed_frontier == initial_frontier && unrelated_frontier > observed_frontier;
        release.add_permits(1);
        let result = observation.await.unwrap();
        let live_frontier = prepared_rx.recv().await.unwrap();
        assert!(live_frontier >= unrelated_frontier);
        release.add_permits(1);
        let (live_elapsed, live_result) = live.await.unwrap();
        let committed = fixture.writer.committed_command(command_id).await.unwrap();
        let snapshot = fixture.writer.project().await.unwrap();
        let source_key = format!("session-rollout:{target_id}:{target_id}");
        let current = fixture
            .writer
            .session_import_context(&source_key)
            .await
            .unwrap();
        let live_key = format!("session-rollout:{live_id}:{live_id}");
        let live_current = fixture
            .writer
            .session_import_context(&live_key)
            .await
            .unwrap();
        let view = RepositoryCurrentView::from_snapshot(&snapshot).unwrap();
        let observed_end = fs::metadata(&transcript).unwrap().len();
        fixture.close().await;
        assert!(interleaving_is_real);
        assert_eq!(result, Ok(true));
        assert_eq!(refresh_result, Err(SessionImportServiceError::Unavailable));
        assert_eq!(
            active_refresh_result,
            Err(SessionImportServiceError::Unavailable)
        );
        assert!(live_elapsed < Duration::from_secs(2));
        assert_eq!(live_result, Ok(true));
        let counts = committed
            .unwrap()
            .payloads
            .iter()
            .fold([0; 4], |mut counts, payload| {
                let family = match payload {
                    JournalPayload::SessionImportEventRecorded(_) => Some(0),
                    JournalPayload::RepositoryInstanceRecorded(_) => Some(1),
                    JournalPayload::WorktreeInstanceRecorded(_) => Some(2),
                    JournalPayload::WorktreeSnapshotRecorded(_) => Some(3),
                    _ => None,
                };
                if let Some(family) = family {
                    counts[family] += 1;
                }
                counts
            });
        assert_eq!(counts, [1; 4], "S11 and metadata must commit atomically");
        let current = current.unwrap();
        assert_eq!(current.current.access_decision, None);
        assert_eq!(
            current.current.metadata.resolved_repository_instance_id,
            None
        );
        assert_eq!(current.current.metadata.resolved_worktree_instance_id, None);
        let origin = current.current.metadata.prospective_origin.unwrap();
        assert_eq!(origin.observed_end, observed_end);
        assert!(view.snapshots.contains_key(&origin.snapshot_ref));
        assert_eq!(
            (
                view.repositories.len(),
                view.worktrees.len(),
                view.snapshots.len()
            ),
            (1, 1, 2)
        );
        assert!(
            view.snapshots[&origin.snapshot_ref]
                .evidence_refs
                .contains(&source_reference)
        );
        let live_origin = live_current
            .unwrap()
            .current
            .metadata
            .prospective_origin
            .unwrap();
        assert_ne!(origin.snapshot_ref, live_origin.snapshot_ref);
        assert!(
            view.snapshots[&live_origin.snapshot_ref]
                .evidence_refs
                .contains(&expected_live_reference)
        );
        assert!(current.job.is_none());
        assert!(invocation_started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn native_source_observation_rejects_raw_revocation_after_preparation() {
        let fixture = SourceObservationFixture::new().await;
        let session_id = "019d0000-0000-7000-8000-0000000000b1";
        let transcript = fixture.write_source(session_id);
        let request_id = RequestId::new_v7();
        let command_id = CommandId::from_uuid(request_id.as_uuid()).unwrap();
        let source_reference = format!("native_session_source_observation:{request_id}");
        let catalog = SessionCatalogService::new(fixture.writer.clone(), [0; 32]);
        let initial_catalog_report = fixture.report(&transcript, session_id);
        catalog.refresh(&initial_catalog_report).await.unwrap();
        let repository_before = fixture
            .writer
            .session_catalog_current_context()
            .await
            .unwrap()
            .repositories;
        let deadline = Instant::now() + Duration::from_secs(2);
        let report = observe_session_source_report(
            transcript.to_str().unwrap(),
            session_id,
            None,
            &source_reference,
            deadline,
        )
        .unwrap();
        let source_key = format!("session-rollout:{session_id}:{session_id}");
        let before = fixture
            .writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .unwrap();
        assert!(before.current.metadata.prospective_origin.is_none());
        assert_eq!(before.current.access_decision, None);
        let initial_frontier = before.frontier;

        let (prepared, mut prepared_rx) = mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let catalog = catalog.with_observation_commit_seam(ObservationCommitSeam {
            prepared,
            release: Arc::clone(&release),
        });
        let transcript_path = transcript.clone();
        let session_id_owned = session_id.to_owned();
        let source_reference_owned = source_reference.clone();
        let observation = tokio::spawn(async move {
            catalog
                .observe_native_session_source(
                    request_id,
                    &report,
                    &session_id_owned,
                    transcript_path.to_str().unwrap(),
                    &source_reference_owned,
                    deadline,
                )
                .await
        });
        let prepared_frontier = prepared_rx.recv().await.unwrap();
        let occurred_at_us = now_us().unwrap();
        let revoke = revoke_command(
            RequestId::new_v7(),
            &before.current,
            None,
            occurred_at_us,
            [0; 32],
        )
        .unwrap();
        fixture
            .writer
            .commit_if_frontier(revoke, occurred_at_us, before.frontier)
            .await
            .unwrap();
        let revoked_frontier = fixture
            .writer
            .session_catalog_current_context()
            .await
            .unwrap()
            .frontier;
        release.add_permits(1);
        let result = observation.await.unwrap();
        let current = fixture
            .writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .unwrap();
        let snapshot = fixture.writer.project().await.unwrap();
        let repository_view = RepositoryCurrentView::from_snapshot(&snapshot).unwrap();
        assert_eq!(prepared_frontier, initial_frontier);
        assert!(revoked_frontier > prepared_frontier);
        assert_eq!(result, Err(SessionImportServiceError::StaleFrontier));
        assert_eq!(
            current.current.access_decision,
            Some(SessionAccessDecision::Revoked)
        );
        assert!(current.current.metadata.prospective_origin.is_none());
        assert_eq!(current.current.body_state, SessionBodyState::NotImported);
        assert!(current.job.is_none());
        assert!(current.watermark.is_none());
        assert!(current.recorded_prefix_end.is_none());
        assert_eq!(
            repository_view,
            RepositoryCurrentView {
                frontier: snapshot.frontier,
                ..repository_before
            }
        );
        assert!(
            fixture
                .writer
                .committed_command(command_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(prepared_rx.try_recv().is_err());
        fixture.close().await;
    }

    #[tokio::test]
    async fn native_source_observation_detects_purge_hidden_repository_aba() {
        let fixture = SourceObservationFixture::new().await;
        let session_id = "019d0000-0000-7000-8000-0000000000c2";
        let transcript = fixture.write_source(session_id);
        let report = fixture.report(&transcript, session_id);
        let request_id = RequestId::new_v7();
        let command_id = CommandId::from_uuid(request_id.as_uuid()).unwrap();
        let source_reference = format!("native_session_source_observation:{request_id}");
        let invocation_started = Instant::now();
        let deadline = invocation_started + Duration::from_secs(2);
        let (prepared, mut prepared_rx) = mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let catalog = SessionCatalogService::new(fixture.writer.clone(), [0; 32])
            .with_observation_commit_seam(ObservationCommitSeam {
                prepared,
                release: Arc::clone(&release),
            });
        let transcript_path = transcript.clone();
        let session = session_id.to_owned();
        let source_ref = source_reference.clone();
        let observation = tokio::spawn(async move {
            catalog
                .observe_native_session_source(
                    request_id,
                    &report,
                    &session,
                    transcript_path.to_str().unwrap(),
                    &source_ref,
                    deadline,
                )
                .await
        });
        let prepared_frontier = prepared_rx.recv().await.unwrap();

        let items = catalog_codex_sessions(
            &fixture.report(&transcript, session_id),
            &fixture.sessions_root,
            &RepositoryCurrentView::default(),
            SessionCatalogBudget {
                max_entries: 8,
                max_metadata_bytes: 4 * 1024 * 1024,
                deadline,
            },
        )
        .unwrap();
        let item = items
            .into_iter()
            .find(|item| item.session_id == session_id)
            .unwrap();
        let location = workspace_location(&item.metadata, deadline)
            .unwrap()
            .unwrap();
        let mut repositories = RepositoryCurrentView::default();
        let mut payloads = Vec::new();
        let create_at_us = now_us().unwrap();
        discover_source_repository(
            &item.metadata,
            &item.source_instance_id,
            RepositoryDiscoveryContext {
                current: &mut repositories,
                incomplete_history: &[],
                occurred_at_us: create_at_us,
                deadline,
                payloads: &mut payloads,
                location: Some(&location),
                source_reference: None,
                source_observation: None,
            },
        )
        .unwrap();
        assert!(
            !payloads.is_empty(),
            "legal S11 create must produce product facts"
        );
        let create = command(
            RequestId::new_v7(),
            session_id,
            create_at_us,
            [0; 32],
            SourceKind::System,
            payloads,
        )
        .unwrap();
        fixture.writer.commit(create, create_at_us).await.unwrap();
        let created = fixture.writer.project().await.unwrap();
        let created_view = RepositoryCurrentView::from_snapshot(&created).unwrap();
        assert_eq!(created_view.repositories.len(), 1);
        let (repository_id, repository) = created_view.repositories.iter().next().unwrap();
        let identity = repository.common_dir_filesystem.unwrap();
        let preview = evertrace_store::projections::repository_scope_purge_preview(
            &created,
            *repository_id,
            repository.repository_revision,
        )
        .unwrap();
        assert!(
            preview.blockers.is_empty(),
            "purge blockers: {:?}",
            preview.blockers
        );
        let purge_at_us = now_us().unwrap();
        let purge_command = crate::purge::pending_repository_purge_command(
            RequestId::new_v7(),
            &preview,
            preview.deletion_generation,
            purge_at_us,
            created.frontier,
            [0; 32],
        )
        .unwrap();
        fixture
            .writer
            .commit_if_frontier(purge_command, purge_at_us, created.frontier)
            .await
            .unwrap();
        let purge_frontier = fixture
            .writer
            .session_catalog_current_context()
            .await
            .unwrap()
            .frontier;
        let source_instance =
            evertrace_domain::evidence::SourceInstanceId::parse(item.source_instance_id).unwrap();
        let mut workspace_hints = BTreeSet::new();
        workspace_hints.insert(item.metadata.workspace_hint.unwrap());
        let raw_repositories = fixture
            .writer
            .source_observation_authority_context(SourceObservationRepositorySelector {
                identity,
                root_path: location.worktree_path.to_string_lossy().into_owned(),
                workspace_hints,
                retained_repository_ids: BTreeSet::new(),
            })
            .await
            .unwrap();
        assert!(
            !fixture
                .writer
                .source_observation_revision_has_facts(
                    source_instance,
                    item.metadata.source_revision,
                )
                .await
                .unwrap()
        );
        assert_eq!(raw_repositories.repositories.len(), 1);
        assert!(raw_repositories.repositories.contains_key(repository_id));
        assert!(raw_repositories.purged.contains(repository_id));
        assert!(purge_frontier > prepared_frontier);
        release.add_permits(1);
        let result = observation.await.unwrap();
        assert_eq!(result, Err(SessionImportServiceError::StaleFrontier));

        let source_key = format!("session-rollout:{session_id}:{session_id}");
        assert!(
            fixture
                .writer
                .session_import_context(&source_key)
                .await
                .unwrap()
                .is_none()
        );
        let after = fixture.writer.project().await.unwrap();
        let after_view = RepositoryCurrentView::from_snapshot(&after).unwrap();
        assert!(
            after_view.repositories.is_empty()
                && after_view.worktrees.is_empty()
                && after_view.snapshots.is_empty(),
            "purge must keep product rows hidden"
        );
        assert_eq!(
            after.frontier, purge_frontier,
            "rejection must not write a replacement identity"
        );
        assert!(
            fixture
                .writer
                .committed_command(command_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(invocation_started.elapsed() < Duration::from_secs(2));
        fixture.close().await;
    }

    #[tokio::test]
    async fn native_source_observation_orders_five_same_and_cross_directory_sources() {
        let fixture = SourceObservationFixture::new().await;
        let second_workspace = fixture.root.join("repository-two");
        fs::create_dir(&second_workspace).unwrap();
        fixture_git(&second_workspace, &["init", "-q", "-b", "main"]);
        fixture_git(
            &second_workspace,
            &["commit", "--allow-empty", "-qm", "initial"],
        );
        let second_head = fixture_git(&second_workspace, &["rev-parse", "HEAD"]);
        let config_path = fixture.root.join("adapter/config.toml");
        let mut config = fs::read_to_string(&config_path).unwrap();
        config.push_str(&format!(
            "\n[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(second_workspace.to_str().unwrap()).unwrap()
        ));
        fs::write(&config_path, config).unwrap();

        let session_ids = [
            "019d0000-0000-7000-8000-0000000000d1",
            "019d0000-0000-7000-8000-0000000000d2",
            "019d0000-0000-7000-8000-0000000000d3",
            "019d0000-0000-7000-8000-0000000000d4",
            "019d0000-0000-7000-8000-0000000000d5",
        ];
        let transcripts = session_ids
            .iter()
            .enumerate()
            .map(|(index, session)| {
                if index < 3 {
                    fixture.write_source(session)
                } else {
                    fixture.write_source_in(session, &second_workspace, &second_head)
                }
            })
            .collect::<Vec<_>>();
        let unrelated_id = "019d0000-0000-7000-8000-0000000000d6";
        let unrelated_transcript = fixture.write_source(unrelated_id);
        let unrelated_report = fixture.report(&unrelated_transcript, unrelated_id);
        let requests = session_ids
            .iter()
            .map(|_| RequestId::new_v7())
            .collect::<Vec<_>>();
        let source_references = requests
            .iter()
            .map(|request| format!("native_session_source_observation:{request}"))
            .collect::<Vec<_>>();
        let (prepared, mut prepared_rx) = mpsc::unbounded_channel();
        let release = Arc::new(Semaphore::new(0));
        let catalog = SessionCatalogService::new(fixture.writer.clone(), [0; 32])
            .with_observation_commit_seam(ObservationCommitSeam {
                prepared,
                release: Arc::clone(&release),
            });
        let mut observations = Vec::new();
        for (((session_id, transcript), request_id), source_reference) in session_ids
            .into_iter()
            .zip(transcripts.iter().cloned())
            .zip(requests.iter().copied())
            .zip(source_references.iter().cloned())
        {
            let service = catalog.clone();
            let report = fixture.report(&transcript, session_id);
            let session = session_id.to_owned();
            observations.push(tokio::spawn(async move {
                let started = Instant::now();
                let deadline = started + Duration::from_secs(2);
                let result = service
                    .observe_native_session_source(
                        request_id,
                        &report,
                        &session,
                        transcript.to_str().unwrap(),
                        &source_reference,
                        deadline,
                    )
                    .await;
                (
                    started.elapsed(),
                    session,
                    request_id,
                    source_reference,
                    result,
                )
            }));
        }
        let first_prepared_frontier = prepared_rx.recv().await.unwrap();
        let unrelated_frontier = fixture
            .commit_unrelated_metadata(&unrelated_report, unrelated_id)
            .await;
        assert!(unrelated_frontier > first_prepared_frontier);
        let mut prepared_frontiers = vec![first_prepared_frontier];
        release.add_permits(1);
        for _ in 1..session_ids.len() {
            prepared_frontiers.push(prepared_rx.recv().await.unwrap());
            release.add_permits(1);
        }
        let mut results = Vec::with_capacity(observations.len());
        for observation in observations {
            results.push(observation.await.unwrap());
        }
        let snapshot = fixture.writer.project().await.unwrap();
        let repository_view = RepositoryCurrentView::from_snapshot(&snapshot).unwrap();
        assert_eq!(prepared_frontiers.len(), 5);
        assert!(prepared_frontiers.windows(2).all(|pair| pair[1] >= pair[0]));
        assert!(repository_view.repositories.len() == 2);
        assert!(repository_view.worktrees.len() == 2);
        assert!(repository_view.snapshots.len() == 5);
        let mut boundary_counts = BTreeMap::new();
        let mut worktree_counts = BTreeMap::new();
        for (elapsed, session_id, request_id, source_reference, result) in results {
            eprintln!(
                "native_source_observation_five_source_elapsed session={session_id} elapsed_us={}",
                elapsed.as_micros()
            );
            assert!(
                elapsed < Duration::from_secs(2),
                "deadline includes permit wait"
            );
            assert_eq!(result, Ok(true));
            let command_id = CommandId::from_uuid(request_id.as_uuid()).unwrap();
            let committed = fixture
                .writer
                .committed_command(command_id)
                .await
                .unwrap()
                .unwrap();
            let source_key = format!("session-rollout:{session_id}:{session_id}");
            let current = fixture
                .writer
                .session_import_context(&source_key)
                .await
                .unwrap()
                .unwrap();
            let origin = current.current.metadata.prospective_origin.unwrap();
            let boundary = repository_view.snapshots.get(&origin.snapshot_ref).unwrap();
            assert!(boundary.evidence_refs.contains(&source_reference));
            *boundary_counts
                .entry(boundary.worktree_instance_id)
                .or_insert(0usize) += 1;
            assert_eq!(current.current.access_decision, None);
            assert!(current.job.is_none());
            assert!(committed.payloads.iter().any(|payload| matches!(
                payload,
                JournalPayload::SessionImportEventRecorded(event)
                    if event.session_id == session_id
                        && event.source_instance_id.as_deref()
                            == Some(format!("session-rollout:{session_id}:{session_id}").as_str())
            )));
            let worktree = repository_view
                .worktrees
                .get(&boundary.worktree_instance_id)
                .unwrap();
            *worktree_counts
                .entry(worktree.repository_instance_id)
                .or_insert(0usize) += 1;
        }
        let mut boundary_group_sizes = boundary_counts.values().copied().collect::<Vec<_>>();
        boundary_group_sizes.sort_unstable();
        assert_eq!(boundary_group_sizes, [2, 3]);
        let mut worktree_group_sizes = worktree_counts.values().copied().collect::<Vec<_>>();
        worktree_group_sizes.sort_unstable();
        assert_eq!(worktree_group_sizes, [2, 3]);
        for (repository_id, repository) in &repository_view.repositories {
            let worktree = repository_view
                .worktrees
                .values()
                .find(|worktree| worktree.repository_instance_id == *repository_id)
                .unwrap();
            let source_count = *worktree_counts.get(repository_id).unwrap();
            assert_eq!(
                u32::try_from(source_count).unwrap(),
                worktree.worktree_revision
            );
            assert_eq!(
                worktree.predecessor_revision,
                (source_count > 1).then_some(u32::try_from(source_count - 1).unwrap())
            );
            assert!(repository.common_dir_filesystem.is_some());
        }
        assert!(prepared_rx.try_recv().is_err());
        fixture.close().await;
    }

    #[tokio::test]
    async fn empty_typed_source_permission_set_is_a_noop() {
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let journal = crate::open_writer(&root).await.unwrap();
        let (writer, task) = crate::spawn_writer(journal, 8).unwrap();
        let current = writer.project_current(true).await.unwrap();
        let typed = blocked_source_observations(&writer, None, &current, &[], [0; 32])
            .await
            .unwrap();
        let snapshot = writer.project().await.unwrap();
        let (rows, _) = source_rows_read_assessment(
            &writer,
            &crate::repository::RepositoryReadAuthority::observed(None),
            &snapshot.rows,
            &[],
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(typed, rows);
        assert!(typed.is_empty());
        task.shutdown_and_join().await.unwrap();
        drop(writer);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn prospective_appends_require_open_origin_and_complete_new_records() {
        let source = "session-rollout:019d0000-0000-7000-8000-000000000001:019d0000-0000-7000-8000-000000000001";
        let origin = ProspectiveSourceOrigin {
            snapshot_ref: evertrace_domain::ids::WorktreeSnapshotId::new_v7(),
            observed_end: 100,
            record_start: Some(100),
            closed: true,
        };
        let metadata = SessionMetadata {
            source_path: "2026/10/06/rollout-2026-10-06T00-00-00-session.jsonl".into(),
            source_format: SOURCE_FORMAT.into(),
            started_at_us: None,
            ended_at_us: None,
            host: None,
            model_profile: None,
            workspace_hint: None,
            repository_hint: None,
            worktree_hint: None,
            workspace_resolution_kind: WorkspaceResolutionKind::Ambiguous,
            resolved_repository_instance_id: None,
            resolved_worktree_instance_id: None,
            repository_read_restrictions: Some(Vec::new()),
            prospective_origin: Some(origin),
            file_size: 100,
            file_mtime_us: 1,
            source_fingerprint: "11".repeat(32),
            source_revision: SourceRevision::parse("same-logical-revision").unwrap(),
            parser_version: 1,
            metadata_state: MetadataState::Indexed,
        };
        let mut old = SessionImportCurrent {
            session_id: "019d0000-0000-7000-8000-000000000001".into(),
            source_instance_id: Some(source.into()),
            revision: 1,
            metadata: metadata.clone(),
            access_decision: Some(SessionAccessDecision::Approved),
            body_state: SessionBodyState::Imported,
            source_event_seq: 1,
        };
        let mut appended = metadata;
        appended.file_size = 200;
        appended.file_mtime_us = 2;
        appended.source_fingerprint = "22".repeat(32);
        let mut payloads = Vec::new();
        metadata_events_internal(
            Some(&old),
            old.session_id.clone(),
            old.source_instance_id.clone(),
            appended.clone(),
            2,
            true,
            &mut payloads,
        )
        .unwrap();
        assert!(!payloads.iter().any(|payload| matches!(
            payload,
            JournalPayload::SessionImportEventRecorded(event)
                if matches!(event.event, SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Queued,
                    ..
                })
        )));
        append_queued_import_jobs(
            &mut payloads,
            &SessionImportCurrentView {
                frontier: 0,
                sessions: BTreeMap::new(),
            },
            0,
            [0; 32],
        )
        .unwrap();
        assert!(
            !payloads
                .iter()
                .any(|payload| matches!(payload, JournalPayload::JobState(_)))
        );
        assert!(payloads.iter().any(|payload| matches!(
            payload,
            JournalPayload::SessionImportEventRecorded(event)
                if matches!(&event.event, SessionImportEventKind::MetadataObserved { metadata }
                    if metadata.prospective_origin.as_ref().is_some_and(|origin|
                        origin.closed && origin.record_start == Some(100)))
        )));

        old.body_state = SessionBodyState::Failed;
        old.access_decision = None;
        old.metadata.prospective_origin.as_mut().unwrap().closed = false;
        appended.prospective_origin = old.metadata.prospective_origin.clone();
        payloads.clear();
        metadata_events_internal(
            Some(&old),
            old.session_id.clone(),
            old.source_instance_id.clone(),
            appended.clone(),
            3,
            true,
            &mut payloads,
        )
        .unwrap();
        assert!(payloads.iter().any(|payload| matches!(
            payload, JournalPayload::SessionImportEventRecorded(event)
                if matches!(event.event, SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Queued, ..
                })
        )));
        assert!(!payloads.iter().any(|payload| matches!(
            payload, JournalPayload::SessionImportEventRecorded(event)
                if matches!(event.event, SessionImportEventKind::AccessDecision { .. })
        )));
        payloads.clear();
        metadata_events_internal(
            Some(&old),
            old.session_id.clone(),
            old.source_instance_id.clone(),
            appended,
            4,
            false,
            &mut payloads,
        )
        .unwrap();
        assert!(!payloads.iter().any(|payload| matches!(
            payload, JournalPayload::SessionImportEventRecorded(event)
                if matches!(event.event, SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Queued, ..
                })
        )));

        for body_state in [SessionBodyState::Queued, SessionBodyState::Importing] {
            old.body_state = body_state;
            let mut closed = old.metadata.clone();
            closed.prospective_origin.as_mut().unwrap().closed = true;
            payloads.clear();
            metadata_events(
                Some(&old),
                old.session_id.clone(),
                old.source_instance_id.clone(),
                closed,
                5,
                &mut payloads,
            )
            .unwrap();
            let mut current = old.clone();
            for (index, payload) in payloads.iter().enumerate() {
                let JournalPayload::SessionImportEventRecorded(event) = payload else {
                    panic!("expected only session state transitions");
                };
                current = evertrace_store::session_import::apply_session_event(
                    Some(&current),
                    event,
                    2 + index as u64,
                )
                .unwrap();
            }
            assert_eq!(current.body_state, SessionBodyState::BlockedScopeUnresolved);
            assert!(current.metadata.prospective_origin.unwrap().closed);
            assert!(current.access_decision.is_none());
        }
    }

    #[test]
    fn metadata_catalog_reads_only_closed_header_from_qualified_root() {
        let adapter = temp_root();
        let sessions = adapter.join("sessions");
        let dated = sessions.join("2026/08/30");
        fs::create_dir_all(&dated).unwrap();
        for path in [
            &adapter,
            &sessions,
            &sessions.join("2026"),
            &sessions.join("2026/08"),
            &dated,
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let session_id = "019d0000-0000-7000-8000-000000000001";
        let transcript = dated.join(format!("rollout-2026-08-30T00-00-00-{session_id}.jsonl"));
        let header = serde_json::json!({
            "timestamp": "2026-08-30T00:00:00Z",
            "type": "session_meta",
            "payload": {
                "id": session_id,
                "session_id": session_id,
                "cwd": "/not-a-current-repository",
                "originator": "codex_cli_rs",
                "model_provider": "openai",
                "timestamp": "2026-08-30T00:00:00Z",
                "agent_nickname": null,
                "agent_path": null,
                "context_window": 258400,
                "history_mode": "save-all",
                "multi_agent_version": "1",
                "parent_thread_id": null,
                "thread_source": "cli",
                "git": null
            }
        });
        fs::write(
            &transcript,
            format!("{header}\nBODY_CANARY_MUST_NOT_BE_METADATA\n"),
        )
        .unwrap();
        fs::set_permissions(&transcript, fs::Permissions::from_mode(0o600)).unwrap();
        let report =
            observe_session_catalog_report(transcript.to_str(), session_id, "tool-use-s28", None)
                .unwrap();
        let catalog = catalog_codex_sessions(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            SessionCatalogBudget {
                max_entries: 8,
                max_metadata_bytes: 4096,
                deadline: Instant::now() + Duration::from_secs(1),
            },
        )
        .unwrap();
        assert_eq!(catalog.len(), 1);
        assert_eq!(catalog[0].session_id, session_id);
        assert_eq!(
            catalog[0].metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Ambiguous
        );
        let encoded = serde_json::to_string(&catalog[0].metadata).unwrap();
        assert!(!encoded.contains("BODY_CANARY"));
        let rollout = "019d0000-0000-7000-8000-000000000002";
        let second = dated.join(format!(
            "rollout-2026-08-30T00-00-01-{session_id}_{rollout}.jsonl"
        ));
        fs::write(&second, format!("{header}\n")).unwrap();
        fs::set_permissions(&second, fs::Permissions::from_mode(0o600)).unwrap();
        let budget = || SessionCatalogBudget {
            max_entries: 16,
            max_metadata_bytes: 4096,
            deadline: Instant::now() + Duration::from_secs(1),
        };
        let first = catalog_codex_sessions_after(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            budget(),
            None,
            1,
        )
        .unwrap();
        let next = catalog_codex_sessions_after(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            budget(),
            first.last_scanned.as_deref(),
            1,
        )
        .unwrap();
        assert_eq!(first.sessions[0].session_id, next.sessions[0].session_id);
        assert_ne!(
            first.sessions[0].source_instance_id,
            next.sessions[0].source_instance_id
        );
        let duplicate = dated.join(format!("rollout-2026-08-30T00-00-02-{session_id}.jsonl"));
        fs::write(&duplicate, format!("{header}\n")).unwrap();
        fs::set_permissions(&duplicate, fs::Permissions::from_mode(0o600)).unwrap();
        let conflict = catalog_codex_sessions_after(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            budget(),
            None,
            1,
        )
        .unwrap();
        assert_eq!(
            conflict.sessions[0].metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Ambiguous
        );
        let next = catalog_codex_sessions_after(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            budget(),
            conflict.last_scanned.as_deref(),
            1,
        )
        .unwrap();
        assert_eq!(
            next.sessions[0].metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Ambiguous
        );
        fs::remove_dir_all(adapter).unwrap();
    }

    #[test]
    fn native_header_binds_child_and_current_rollout_with_bounded_metadata() {
        let adapter = temp_root();
        let sessions = adapter.join("sessions");
        let dated = sessions.join("2026/09/09");
        fs::create_dir_all(&dated).unwrap();
        for path in [
            &adapter,
            &sessions,
            &sessions.join("2026"),
            &sessions.join("2026/09"),
            &dated,
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let session = "019d0000-0000-7000-8000-000000000001";
        let thread = "019d0000-0000-7000-8000-000000000002";
        let rollout = "019d0000-0000-7000-8000-000000000003";
        let transcript = dated.join(format!(
            "rollout-2026-09-09T12-00-00-{thread}_{rollout}.jsonl"
        ));
        let mut header = serde_json::json!({"ordinal":0, "timestamp":"2026-09-09T12:00:00Z", "type":"session_meta",
            "payload":{"id":thread, "session_id":session, "source":{"subagent":{"thread_spawn":{"parent_thread_id":session}}},
                "base_instructions":{"text":"PRIVATE_INSTRUCTIONS".repeat(1200)},
                "history_base":{"thread_id":session,"ordinal":4}, "agent_role":"worker"}});
        let encoded = format!("{header}\nBODY_NOT_METADATA\n");
        assert!(encoded.len() > 16 * 1024 && encoded.len() < MAX_RECORD_BYTES);
        fs::write(&transcript, &encoded).unwrap();
        fs::set_permissions(&transcript, fs::Permissions::from_mode(0o600)).unwrap();
        let report =
            observe_session_catalog_report(transcript.to_str(), session, "child", Some(thread))
                .unwrap();
        assert!(
            observe_session_catalog_report(transcript.to_str(), session, "child", None).is_ok()
        );
        assert!(
            observe_session_catalog_report(
                transcript.to_str(),
                thread,
                "wrong-session",
                Some(thread)
            )
            .is_err()
        );
        assert!(
            observe_session_catalog_report(
                transcript.to_str(),
                session,
                "wrong-agent",
                Some(session)
            )
            .is_err()
        );
        let budget = |bytes| SessionCatalogBudget {
            max_entries: 32,
            max_metadata_bytes: bytes,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let catalog = catalog_codex_sessions(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            budget(MAX_RECORD_BYTES),
        )
        .unwrap();
        assert_eq!(catalog[0].session_id, thread);
        assert!(
            !serde_json::to_string(&catalog[0].metadata)
                .unwrap()
                .contains("PRIVATE_INSTRUCTIONS")
        );
        assert!(matches!(
            catalog_codex_sessions(
                &report,
                &sessions,
                &RepositoryCurrentView::default(),
                budget(16 * 1024)
            ),
            Err(SessionCatalogError::Budget)
        ));
        let original = dated.join(format!("rollout-2026-09-09T12-00-00-{thread}.jsonl"));
        fs::write(&original, &encoded).unwrap();
        fs::set_permissions(&original, fs::Permissions::from_mode(0o600)).unwrap();
        let both = catalog_codex_sessions(
            &report,
            &sessions,
            &RepositoryCurrentView::default(),
            budget(2 * MAX_RECORD_BYTES),
        )
        .unwrap();
        assert_eq!(both.len(), 2);
        assert_eq!(both[0].session_id, both[1].session_id);
        assert_ne!(both[0].source_instance_id, both[1].source_instance_id);
        fs::remove_file(&original).unwrap();
        header["payload"]["id"] = session.into();
        fs::write(&transcript, format!("{header}\n")).unwrap();
        assert!(
            observe_session_catalog_report(transcript.to_str(), session, "wrong-thread", None)
                .is_err()
        );
        header["payload"]["id"] = thread.into();
        let mut boundary = header.to_string().into_bytes();
        boundary.resize(MAX_RECORD_BYTES, b' ');
        boundary.push(b'\n');
        fs::write(&transcript, &boundary).unwrap();
        assert!(
            observe_session_catalog_report(transcript.to_str(), session, "record-boundary", None)
                .is_ok()
        );
        boundary.insert(MAX_RECORD_BYTES, b' ');
        fs::write(&transcript, &boundary).unwrap();
        assert!(
            observe_session_catalog_report(
                transcript.to_str(),
                session,
                "record-over-boundary",
                None
            )
            .is_err()
        );
        fs::write(&transcript, header.to_string()).unwrap();
        assert!(
            observe_session_catalog_report(transcript.to_str(), session, "truncated", None)
                .is_err()
        );
        header["payload"]["base_instructions"] =
            serde_json::json!({"text":"x".repeat(MAX_RECORD_BYTES)});
        fs::write(&transcript, format!("{header}\n")).unwrap();
        assert!(
            observe_session_catalog_report(transcript.to_str(), session, "oversized", None)
                .is_err()
        );
        fs::remove_file(&transcript).unwrap();
        std::os::unix::fs::symlink("/dev/null", &transcript).unwrap();
        assert!(
            observe_session_catalog_report(transcript.to_str(), session, "symlink", None).is_err()
        );
        assert!(
            session_id_from_name(&format!("rollout-2026-02-30T12-00-00-{thread}.jsonl")).is_err()
        );
        fs::remove_dir_all(adapter).unwrap();
    }

    #[test]
    fn repository_candidate_does_not_fall_back_to_non_repository() {
        let payload = SessionMetaPayload {
            id: "session".into(),
            session_id: None,
            cwd: Some("/unmatched".into()),
            originator: None,
            model_provider: None,
            git: SessionGit::Object(SessionGitObject {
                commit_hash: Some("abc".into()),
                branch: Some("main".into()),
                repository_url: None,
            }),
        };
        assert_eq!(
            resolve_workspace(
                payload.cwd.as_deref(),
                &payload.git,
                None,
                &RepositoryCurrentView::default()
            )
            .unwrap()
            .0,
            WorkspaceResolutionKind::Ambiguous
        );
        let unknown = serde_json::from_value::<SessionMetaRecord>(serde_json::json!({
            "timestamp": "2026-08-30T00:00:00Z",
            "type": "session_meta",
            "payload": { "id": "session", "git": null, "future": true }
        }));
        assert!(unknown.is_ok());
        for git in [SessionGit::Missing, SessionGit::Null] {
            assert_eq!(
                resolve_workspace(
                    Some("/missing"),
                    &git,
                    None,
                    &RepositoryCurrentView::default()
                )
                .unwrap(),
                (WorkspaceResolutionKind::Ambiguous, None, None)
            );
        }
        assert_eq!(
            source_timestamp_us("1970-01-01T00:00:01.001Z"),
            Some(1_001_000)
        );
        assert_eq!(source_timestamp_us("2026-02-29T00:00:00Z"), None);
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for args in [
            vec!["init", "-q"],
            vec![
                "-c",
                "user.name=Probe",
                "-c",
                "user.email=probe@invalid",
                "commit",
                "--allow-empty",
                "-qm",
                "seed",
            ],
        ] {
            assert!(
                std::process::Command::new("git")
                    .args(args)
                    .current_dir(&root)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let source = "session-rollout:session:019d0000-0000-7000-8000-000000000029";
        let at = source_timestamp_us("2026-08-30T00:00:00Z").unwrap();
        let evidence = crate::repository::probe_repository_identity(
            &root,
            &[source.into()],
            at,
            Instant::now() + Duration::from_secs(1),
            &[],
        )
        .unwrap();
        assert!(evidence.unavailable_reason.is_none());
        assert!(evidence.tracked_diff_digest.is_none() && evidence.index_digest.is_none());
        let resolution =
            crate::repository::resolve_repository(&crate::repository::RepositoryResolveInput {
                view: &RepositoryCurrentView::default(),
                evidence: &evidence,
                derived_from_hint: None,
            })
            .unwrap();
        let mut view = RepositoryCurrentView::default();
        for repository in resolution.repositories {
            view.repositories
                .insert(repository.repository_id, repository);
        }
        for worktree in resolution.worktrees {
            view.worktrees
                .insert(worktree.worktree_instance_id, worktree);
        }
        for snapshot in resolution.snapshots {
            view.snapshots
                .insert(snapshot.worktree_snapshot_id, snapshot);
        }
        let repository = *view.repositories.keys().next().unwrap();
        let incomplete = std::collections::BTreeSet::from([repository]);
        let resolve_bounded =
            |view: &RepositoryCurrentView,
             evidence: &crate::repository::GitProbeEvidence,
             incomplete: &std::collections::BTreeSet<_>| {
                crate::repository::RepositoryResolveInput {
                    view,
                    evidence,
                    derived_from_hint: None,
                }
                .resolve_with_incomplete_history(incomplete)
                .unwrap()
            };
        assert_eq!(
            resolve_bounded(&view, &evidence, &incomplete).kind,
            Some(crate::repository::ResolutionKind::NoDelta)
        );
        let mut negative = evidence.clone();
        let foreign = crate::repository::GitOid::parse(&"f".repeat(40)).unwrap();
        negative.head_oid = Some(foreign.clone());
        negative.head_ancestors.clear();
        negative.ref_tips = vec![("refs/heads/foreign".into(), foreign)];
        let refused = resolve_bounded(&view, &negative, &incomplete);
        assert_eq!(
            refused.kind,
            Some(crate::repository::ResolutionKind::Ambiguous)
        );
        assert!(refused.payloads().is_empty());
        let mut competing = view.clone();
        let mut other = competing.repositories[&repository].clone();
        other.repository_id = evertrace_domain::ids::RepositoryId::new_v7();
        let other_id = other.repository_id;
        competing.repositories.insert(other_id, other);
        let refused = resolve_bounded(
            &competing,
            &evidence,
            &std::collections::BTreeSet::from([other_id]),
        );
        assert_eq!(
            refused.kind,
            Some(crate::repository::ResolutionKind::Ambiguous)
        );
        assert!(refused.payloads().is_empty());
        let mut historical = view.clone();
        let snapshot = historical.snapshots.values_mut().next().unwrap();
        let mut old = snapshot.clone();
        old.worktree_snapshot_id = evertrace_domain::ids::WorktreeSnapshotId::new_v7();
        snapshot.head_oid = negative
            .head_oid
            .as_ref()
            .map(|head| head.as_str().to_owned());
        historical.snapshots.insert(old.worktree_snapshot_id, old);
        let selected = resolve_bounded(&historical, &evidence, &incomplete);
        assert!(selected.repositories.is_empty());
        assert_ne!(
            selected.kind,
            Some(crate::repository::ResolutionKind::Ambiguous)
        );
        let git = SessionGit::Object(SessionGitObject {
            commit_hash: evidence.head_oid.map(|head| head.as_str().to_owned()),
            branch: None,
            repository_url: None,
        });
        assert_eq!(
            resolve_workspace(root.to_str(), &git, None, &view)
                .unwrap()
                .0,
            WorkspaceResolutionKind::Ambiguous
        );
        assert_eq!(
            resolve_workspace(root.to_str(), &git, Some(("different-source", at)), &view)
                .unwrap()
                .0,
            WorkspaceResolutionKind::Ambiguous
        );
        assert_eq!(
            resolve_workspace(root.to_str(), &git, Some((source, at + 1)), &view)
                .unwrap()
                .0,
            WorkspaceResolutionKind::Ambiguous
        );
        let resolved = resolve_workspace(root.to_str(), &git, Some((source, at)), &view).unwrap();
        assert_eq!(resolved.0, WorkspaceResolutionKind::Repository);
        assert!(resolved.1.is_some() && resolved.2.is_some());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn catalog_conflicts_across_dates_require_a_complete_valid_recovery_round() {
        let adapter = temp_root();
        let sessions = adapter.join("sessions");
        let thread = "019d0000-0000-7000-8000-000000000001";
        let rollout_b = "019d0000-0000-7000-8000-000000000002";
        let source = format!("session-rollout:{thread}:{thread}");
        let source_b = format!("session-rollout:{thread}:{rollout_b}");
        let a = sessions.join(format!(
            "2026/08/28/rollout-2026-08-28T00-00-00-{thread}.jsonl"
        ));
        let b = sessions.join(format!(
            "2026/08/29/rollout-2026-08-29T00-00-00-{thread}_{rollout_b}.jsonl"
        ));
        let duplicate = sessions.join(format!(
            "2026/08/30/rollout-2026-08-30T00-00-00-{thread}.jsonl"
        ));
        let header = format!(
            "{}\n",
            serde_json::json!({
                "timestamp": "2026-08-30T00:00:00Z", "type": "session_meta",
                "payload": { "id": thread, "session_id": thread, "cwd": "/nonrepo", "git": null }
            })
        );
        fs::create_dir_all(&adapter).unwrap();
        fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
        for path in [&a, &b, &duplicate] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, &header).unwrap();
        }
        let report =
            observe_session_catalog_report(a.to_str(), thread, "cross-page", None).unwrap();
        let mut cursor = RootCatalogCursor::default();
        let mut current = SessionImportCurrentView {
            frontier: 0,
            sessions: BTreeMap::new(),
        };
        let scan =
            |cursor: &mut RootCatalogCursor, current: &mut SessionImportCurrentView, bytes| {
                let page = catalog_codex_sessions_after(
                    &report,
                    &sessions,
                    &RepositoryCurrentView::default(),
                    SessionCatalogBudget {
                        max_entries: 32,
                        max_metadata_bytes: bytes,
                        deadline: Instant::now() + Duration::from_secs(1),
                    },
                    cursor.after.as_deref(),
                    1,
                );
                let mut page = match page {
                    Ok(page) => page,
                    Err(error) => {
                        cursor.invalidate();
                        return Err(error);
                    }
                };
                let updates = reconcile_catalog_page(
                    &mut page,
                    &RepositoryCurrentView::default(),
                    current,
                    cursor,
                )?;
                let mut changed = 0;
                for (key, item) in updates {
                    match current.sessions.get_mut(&key) {
                        Some(old) if old.metadata != item.metadata => {
                            old.metadata = item.metadata;
                            old.revision += 1;
                            changed += 1;
                        }
                        Some(_) => {}
                        None => {
                            current.sessions.insert(
                                key,
                                SessionImportCurrent {
                                    session_id: item.session_id,
                                    source_instance_id: Some(item.source_instance_id),
                                    revision: 1,
                                    metadata: item.metadata,
                                    access_decision: None,
                                    body_state: SessionBodyState::NotImported,
                                    source_event_seq: 0,
                                },
                            );
                            changed += 1;
                        }
                    }
                }
                if page.unavailable {
                    Err(SessionCatalogError::Unavailable)
                } else {
                    Ok(changed)
                }
            };
        for _ in 0..4 {
            scan(&mut cursor, &mut current, 8192).unwrap();
        }
        let incumbent = current.sessions[&source].clone();
        assert_eq!(
            incumbent.metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Unavailable
        );
        assert_eq!(
            incumbent.metadata.source_path,
            a.strip_prefix(&sessions).unwrap().to_str().unwrap()
        );
        assert_eq!(
            current.sessions[&source_b]
                .metadata
                .workspace_resolution_kind,
            WorkspaceResolutionKind::Ambiguous
        );
        for _ in 0..4 {
            assert_eq!(scan(&mut cursor, &mut current, 8192).unwrap(), 0);
        }
        assert_eq!(current.sessions[&source], incumbent);

        fs::remove_file(&duplicate).unwrap();
        cursor = RootCatalogCursor::default();
        assert_eq!(scan(&mut cursor, &mut current, 8192).unwrap(), 0);
        assert_eq!(current.sessions[&source], incumbent);
        assert_eq!(
            scan(&mut cursor, &mut current, 1),
            Err(SessionCatalogError::Budget)
        );
        scan(&mut cursor, &mut current, 8192).unwrap();
        scan(&mut cursor, &mut current, 8192).unwrap();
        assert_eq!(current.sessions[&source], incumbent);
        for _ in 0..3 {
            scan(&mut cursor, &mut current, 8192).unwrap();
        }
        assert_eq!(
            current.sessions[&source].metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Ambiguous
        );
        assert_eq!(current.sessions[&source].access_decision, None);

        fs::write(&duplicate, &header).unwrap();
        for _ in 0..4 {
            scan(&mut cursor, &mut current, 8192).unwrap();
        }
        assert_eq!(
            current.sessions[&source].metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Unavailable
        );
        cursor = RootCatalogCursor::default();
        scan(&mut cursor, &mut current, 8192).unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o666)).unwrap();
        scan(&mut cursor, &mut current, 8192).unwrap();
        assert_eq!(
            scan(&mut cursor, &mut current, 8192),
            Err(SessionCatalogError::Unavailable)
        );
        assert_eq!(
            current.sessions[&source].metadata.source_path,
            incumbent.metadata.source_path
        );
        fs::set_permissions(&a, fs::Permissions::from_mode(0o600)).unwrap();
        scan(&mut cursor, &mut current, 8192).unwrap();
        fs::remove_file(&a).unwrap();
        cursor = RootCatalogCursor::default();
        scan(&mut cursor, &mut current, 8192).unwrap();
        scan(&mut cursor, &mut current, 8192).unwrap();
        assert_eq!(
            current.sessions[&source].metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Unavailable
        );
        fs::write(&duplicate, format!("{header}\n")).unwrap();
        assert_eq!(
            scan(&mut cursor, &mut current, 8192),
            Err(SessionCatalogError::Unavailable)
        );
        for _ in 0..3 {
            scan(&mut cursor, &mut current, 8192).unwrap();
        }
        let relocated = &current.sessions[&source];
        assert_eq!(
            relocated.metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Ambiguous
        );
        assert_eq!(
            relocated.metadata.source_path,
            duplicate.strip_prefix(&sessions).unwrap().to_str().unwrap()
        );
        assert_eq!(
            relocated.metadata.source_revision,
            incumbent.metadata.source_revision
        );
        assert_eq!(relocated.access_decision, None);
        assert_eq!(current.sessions[&source_b].revision, 1);
        fs::remove_dir_all(adapter).unwrap();
    }

    #[test]
    fn catalog_cursor_eventually_visits_more_than_256_sessions() {
        let adapter = temp_root();
        let sessions = adapter.join("sessions");
        let dated = sessions.join("2026/08/30");
        fs::create_dir_all(&dated).unwrap();
        for path in [
            &adapter,
            &sessions,
            &sessions.join("2026"),
            &sessions.join("2026/08"),
            &dated,
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut transcript = None;
        for index in 0..300_u32 {
            let session_id = format!("019d0000-0000-7000-8000-{index:012}");
            let path = dated.join(format!("rollout-2026-08-30T00-00-00-{session_id}.jsonl"));
            let header = serde_json::json!({
                "timestamp": "2026-08-30T00:00:00Z",
                "type": "session_meta",
                "payload": { "id": session_id, "session_id": session_id, "cwd": "/nonrepo", "git": null }
            });
            fs::write(&path, format!("{header}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            transcript.get_or_insert(path);
        }
        let first_id = "019d0000-0000-7000-8000-000000000000";
        let report = observe_session_catalog_report(
            transcript.as_ref().unwrap().to_str(),
            first_id,
            "tool-use-page",
            None,
        )
        .unwrap();
        let mut cursor = None;
        let mut visited = Vec::new();
        loop {
            let page = catalog_codex_sessions_after(
                &report,
                &sessions,
                &RepositoryCurrentView::default(),
                SessionCatalogBudget {
                    max_entries: 1024,
                    max_metadata_bytes: 1024 * 1024,
                    deadline: Instant::now() + Duration::from_secs(10),
                },
                cursor.as_deref(),
                64,
            )
            .unwrap();
            visited.extend(page.sessions.into_iter().map(|item| item.session_id));
            if !page.has_more {
                break;
            }
            cursor = page.last_scanned;
        }
        assert_eq!(visited.len(), 300);
        assert!(visited.windows(2).all(|pair| pair[0] < pair[1]));
        fs::remove_dir_all(adapter).unwrap();
    }

    #[test]
    fn catalog_cursor_pages_headers_with_complete_bounded_identity_enumeration() {
        let adapter = temp_root();
        let sessions = adapter.join("sessions");
        let mut transcript = None;
        for (day, suffix) in [("28", 1_u64), ("29", 2), ("30", 3)] {
            let dated = sessions.join(format!("2026/08/{day}"));
            fs::create_dir_all(&dated).unwrap();
            let session_id = format!("019d0000-0000-7000-8000-{suffix:012}");
            let path = dated.join(format!("rollout-2026-08-{day}T00-00-00-{session_id}.jsonl"));
            let header = serde_json::json!({
                "timestamp": "2026-08-30T00:00:00Z",
                "type": "session_meta",
                "payload": { "id": session_id, "session_id": session_id, "cwd": "/nonrepo", "git": null }
            });
            fs::write(&path, format!("{header}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            transcript.get_or_insert((path, session_id));
        }
        for path in [
            &adapter,
            &sessions,
            &sessions.join("2026"),
            &sessions.join("2026/08"),
            &sessions.join("2026/08/28"),
            &sessions.join("2026/08/29"),
            &sessions.join("2026/08/30"),
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let (transcript, session_id) = transcript.unwrap();
        let report = observe_session_catalog_report(
            transcript.to_str(),
            &session_id,
            "tool-use-cross-day",
            None,
        )
        .unwrap();
        let mut cursor = None;
        let mut visited = 0;
        let mut page_index = 0;
        loop {
            let page = catalog_codex_sessions_after(
                &report,
                &sessions,
                &RepositoryCurrentView::default(),
                SessionCatalogBudget {
                    max_entries: 6,
                    max_metadata_bytes: 4096,
                    deadline: Instant::now() + Duration::from_secs(1),
                },
                cursor.as_deref(),
                1,
            )
            .unwrap_or_else(|error| panic!("page {page_index} failed: {error:?}"));
            page_index += 1;
            visited += page.sessions.len();
            if !page.has_more {
                break;
            }
            cursor = page.last_scanned;
        }
        assert_eq!(visited, 3);
        fs::remove_dir_all(adapter).unwrap();
    }

    #[test]
    fn pending_fresh_pi_ttl_expires_unless_renewed_before_turn_start() {
        let mut cursor = CatalogCursor::default();
        let sid = "019d0000-0000-7000-8000-00000000f801";
        let path = "/tmp/pi/sessions/--repo--/2026-10-18T12-34-56-789Z_019d0000-0000-7000-8000-00000000f801.jsonl";
        let kind = SessionCatalogRootKind::PiSessions;
        cursor.register_fresh(kind, sid, path, "/repo", false);

        // Simulate idle Pi session left open past the 10-minute TTL without sleeping.
        let key = (kind, sid.to_owned(), path.to_owned());
        cursor.pending_fresh.get_mut(&key).unwrap().registered_at =
            Instant::now() - PENDING_FRESH_TTL - Duration::from_secs(5);
        assert!(!cursor.has_matching_fresh(kind, sid, path, "/repo", false));

        // UserPromptSubmit renews the marker while the transcript still does not exist on disk.
        cursor.register_fresh(kind, sid, path, "/repo", false);
        assert!(cursor.has_matching_fresh(kind, sid, path, "/repo", false));
        assert!(!cursor.has_matching_fresh(kind, sid, path, "/repo", true));
        assert!(!cursor.has_matching_fresh(kind, sid, path, "/other", false));
        assert!(!cursor.has_matching_fresh(
            SessionCatalogRootKind::AgySessions,
            sid,
            path,
            "/repo",
            false
        ));
    }

    #[test]
    fn agy_parse_transcript_path_canonicalizes_and_pending_fresh_tracks_root_kind() {
        let conv_id = "1ef42da6-2578-4c43-856c-b2f85c301c23";
        let full = format!(
            "/home/u/.gemini/antigravity/brain/{conv_id}/.system_generated/logs/transcript_full.jsonl"
        );
        let (kind, root, rel) = parse_transcript_path(&full).unwrap();
        assert_eq!(kind, SessionCatalogRootKind::AgySessions);
        assert_eq!(root, Path::new("/home/u/.gemini/antigravity/brain"));
        assert_eq!(
            rel,
            PathBuf::from(format!("{conv_id}/.system_generated/logs/transcript.jsonl"))
        );
        assert_eq!(
            source_ids_from_relative(kind, &rel).unwrap(),
            (conv_id.to_owned(), format!("session-agy:{conv_id}"))
        );

        let canonical = root.join(&rel).to_string_lossy().into_owned();
        let mut cursor = CatalogCursor::default();
        cursor.register_fresh(kind, conv_id, &canonical, "/workspace/repo/sub", false);
        assert!(cursor.has_matching_fresh(kind, conv_id, &canonical, "/workspace/repo/sub", false));
        assert!(cursor.has_matching_fresh(kind, conv_id, &canonical, "/workspace/repo", false));
        assert!(!cursor.has_matching_fresh(kind, conv_id, &canonical, "/workspace/repo2", false));
        assert!(!cursor.has_matching_fresh(kind, conv_id, &canonical, "/workspace/repo", true));
        assert!(!cursor.has_matching_fresh(
            SessionCatalogRootKind::PiSessions,
            conv_id,
            &canonical,
            "/workspace/repo",
            false
        ));
        // Child registration preserves fresh cwd for cataloging but blocks prospective fresh_origin.
        let child_id = "0eeec7e3-7e58-4cd5-aaac-1a656aafcd4e";
        let child_canonical = format!(
            "/home/u/.gemini/antigravity/brain/{child_id}/.system_generated/logs/transcript.jsonl"
        );
        cursor.register_fresh(
            kind,
            child_id,
            &child_canonical,
            "/workspace/repo/sub",
            true,
        );
        assert!(cursor.is_pending_fresh_child(kind, child_id, &child_canonical));
        assert_eq!(
            cursor
                .agy_fresh_cwds()
                .get(&child_canonical)
                .map(String::as_str),
            Some("/workspace/repo/sub")
        );
        assert!(!cursor.has_matching_fresh(
            kind,
            child_id,
            &child_canonical,
            "/workspace/repo",
            false
        ));
        // Re-registering without parent flag keeps sticky child classification.
        cursor.register_fresh(
            kind,
            child_id,
            &child_canonical,
            "/workspace/repo/sub",
            false,
        );
        assert!(cursor.is_pending_fresh_child(kind, child_id, &child_canonical));
        // PiSessions keeps exact cwd matching (no subdirectory relaxation).
        let pi_path = "/tmp/pi/sessions/--repo--/2026-10-18T12-34-56-789Z_pi-sub.jsonl";
        cursor.register_fresh(
            SessionCatalogRootKind::PiSessions,
            "pi-sub",
            pi_path,
            "/workspace/repo/sub",
            false,
        );
        assert!(!cursor.has_matching_fresh(
            SessionCatalogRootKind::PiSessions,
            "pi-sub",
            pi_path,
            "/workspace/repo",
            false
        ));
        cursor.remove_fresh(kind, conv_id, &canonical);
        assert!(!cursor.has_matching_fresh(kind, conv_id, &canonical, "/workspace/repo", false));
    }

    #[test]
    fn pi_historical_workspace_resolves_cwd_against_repository_view_and_stays_ambiguous_on_tie() {
        use evertrace_domain::{
            ids::{RepositoryId, WorktreeId},
            repository::{
                FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation,
                RepositoryInstance, WorktreeInstance, WorktreeKind, WorktreeLifecycle,
            },
        };
        use evertrace_store::repository::RepositoryCurrentView;

        let repo_a = RepositoryId::new_v7();
        let wt_a = WorktreeId::new_v7();
        let repo_b = RepositoryId::new_v7();
        let wt_b = WorktreeId::new_v7();
        let obs_path = |p: &str| PathObservation {
            path: p.into(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["path:test".into()],
        };
        let mk_repo = |id: RepositoryId, path: &str, common_dir: &str| RepositoryInstance {
            user_disabled: false,
            capability_state: None,
            repository_id: id,
            repository_revision: 1,
            predecessor_revision: None,
            current_path: path.into(),
            path_history: vec![obs_path(path)],
            git_common_dir_path: Some(common_dir.into()),
            common_dir_filesystem: Some(FilesystemIdentity {
                device: 1,
                inode: 1,
            }),
            object_format: Some(GitObjectFormat::Sha1),
            remote_fingerprints: Vec::new(),
            derived_from: None,
            identity_evidence_refs: vec!["repo:test".into()],
            recorded_at_us: 1,
        };
        let mk_wt = |repo: RepositoryId, id: WorktreeId, path: &str, history: Vec<&str>| {
            let mut path_history = vec![obs_path(path)];
            path_history.extend(history.into_iter().map(obs_path));
            WorktreeInstance {
                worktree_instance_id: id,
                worktree_revision: 1,
                predecessor_revision: None,
                repository_instance_id: repo,
                kind: WorktreeKind::Main,
                lifecycle: WorktreeLifecycle::Active,
                current_path: Some(path.into()),
                path_history,
                git_admin_path_history: vec![obs_path(&format!("{path}/.git"))],
                git_registration_state: GitRegistrationState::Registered,
                current_snapshot_id: None,
                created_event_ref: "wt:test".into(),
                terminal_event_ref: None,
                recreated_from_worktree_instance_id: None,
                recorded_at_us: 1,
            }
        };
        let mut view = RepositoryCurrentView::default();
        view.repositories
            .insert(repo_a, mk_repo(repo_a, "/work/repo-a", "/work/repo-a/.git"));
        view.worktrees.insert(
            wt_a,
            mk_wt(repo_a, wt_a, "/work/repo-a", vec!["/work/repo-a-old"]),
        );
        view.repositories.insert(
            repo_b,
            mk_repo(repo_b, "/work/repo-a/sub", "/work/repo-a/sub/.git"),
        );
        view.worktrees
            .insert(wt_b, mk_wt(repo_b, wt_b, "/work/repo-a/sub", Vec::new()));

        // Exact worktree root match.
        assert_eq!(
            resolve_pi_workspace(Some("/work/repo-a"), &view),
            (
                WorkspaceResolutionKind::Repository,
                Some(repo_a),
                Some(wt_a)
            )
        );
        // Historical path_history exact match.
        assert_eq!(
            resolve_pi_workspace(Some("/work/repo-a-old"), &view),
            (
                WorkspaceResolutionKind::Repository,
                Some(repo_a),
                Some(wt_a)
            )
        );
        // Deepest ancestor worktree wins for nested subdirectory.
        assert_eq!(
            resolve_pi_workspace(Some("/work/repo-a/sub/src/lib"), &view),
            (
                WorkspaceResolutionKind::Repository,
                Some(repo_b),
                Some(wt_b)
            )
        );
        // Unmatched path stays Ambiguous.
        assert_eq!(
            resolve_pi_workspace(Some("/work/unrelated"), &view),
            (WorkspaceResolutionKind::Ambiguous, None, None)
        );
        // Tied duplicate worktree at the same path stays Ambiguous.
        let wt_dup = WorktreeId::new_v7();
        view.worktrees
            .insert(wt_dup, mk_wt(repo_b, wt_dup, "/work/repo-a", Vec::new()));
        assert_eq!(
            resolve_pi_workspace(Some("/work/repo-a"), &view),
            (WorkspaceResolutionKind::Ambiguous, None, None)
        );
    }

    #[test]
    fn resolve_agy_workspace_enforces_single_repo_multi_uri_and_unavailable_empty() {
        use evertrace_domain::{
            ids::{RepositoryId, WorktreeId},
            repository::{
                FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation,
                RepositoryInstance, WorktreeInstance, WorktreeKind, WorktreeLifecycle,
            },
        };
        let repo_a = RepositoryId::new_v7();
        let repo_b = RepositoryId::new_v7();
        let wt_a1 = WorktreeId::new_v7();
        let wt_a2 = WorktreeId::new_v7();
        let wt_b = WorktreeId::new_v7();
        let obs_path = |path: &str| PathObservation {
            path: path.into(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["obs:test".into()],
        };
        let mk_repo = |id: RepositoryId, path: &str, common_dir: &str| RepositoryInstance {
            user_disabled: false,
            capability_state: None,
            repository_id: id,
            repository_revision: 1,
            predecessor_revision: None,
            current_path: path.into(),
            path_history: vec![obs_path(path)],
            git_common_dir_path: Some(common_dir.into()),
            common_dir_filesystem: Some(FilesystemIdentity {
                device: 1,
                inode: 1,
            }),
            object_format: Some(GitObjectFormat::Sha1),
            remote_fingerprints: Vec::new(),
            derived_from: None,
            identity_evidence_refs: vec!["repo:test".into()],
            recorded_at_us: 1,
        };
        let mk_wt = |repo: RepositoryId, id: WorktreeId, path: &str| WorktreeInstance {
            worktree_instance_id: id,
            worktree_revision: 1,
            predecessor_revision: None,
            repository_instance_id: repo,
            kind: WorktreeKind::Main,
            lifecycle: WorktreeLifecycle::Active,
            current_path: Some(path.into()),
            path_history: vec![obs_path(path)],
            git_admin_path_history: vec![obs_path(&format!("{path}/.git"))],
            git_registration_state: GitRegistrationState::Registered,
            current_snapshot_id: None,
            created_event_ref: "wt:test".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: 1,
        };
        let mut view = RepositoryCurrentView::default();
        view.repositories
            .insert(repo_a, mk_repo(repo_a, "/work/repo-a", "/work/repo-a/.git"));
        view.worktrees
            .insert(wt_a1, mk_wt(repo_a, wt_a1, "/work/repo-a"));
        view.worktrees
            .insert(wt_a2, mk_wt(repo_a, wt_a2, "/work/repo-a-wt2"));
        view.repositories
            .insert(repo_b, mk_repo(repo_b, "/work/repo-b", "/work/repo-b/.git"));
        view.worktrees
            .insert(wt_b, mk_wt(repo_b, wt_b, "/work/repo-b"));

        // Empty workspace list fails closed to Unavailable.
        assert_eq!(
            resolve_agy_workspace(&[], &view),
            AgyWorkspaceResolution {
                workspace_hint: None,
                resolution: WorkspaceResolutionKind::Unavailable,
                repository_id: None,
                worktree_id: None,
                candidate_repository_ids: Vec::new(),
                has_unaccounted_path: false,
            }
        );
        // Two subpaths in the same repo & worktree resolve cleanly.
        assert_eq!(
            resolve_agy_workspace(
                &[
                    PathBuf::from("/work/repo-a/crates/a"),
                    PathBuf::from("/work/repo-a/crates/b"),
                ],
                &view
            ),
            AgyWorkspaceResolution {
                workspace_hint: Some("/work/repo-a/crates/a".into()),
                resolution: WorkspaceResolutionKind::Repository,
                repository_id: Some(repo_a),
                worktree_id: Some(wt_a1),
                candidate_repository_ids: vec![repo_a],
                has_unaccounted_path: false,
            }
        );
        // Two worktrees of the same repo return persistable Ambiguous metadata while retaining repo restriction.
        assert_eq!(
            resolve_agy_workspace(
                &[
                    PathBuf::from("/work/repo-a"),
                    PathBuf::from("/work/repo-a-wt2"),
                ],
                &view
            ),
            AgyWorkspaceResolution {
                workspace_hint: None,
                resolution: WorkspaceResolutionKind::Ambiguous,
                repository_id: None,
                worktree_id: None,
                candidate_repository_ids: vec![repo_a],
                has_unaccounted_path: false,
            }
        );
        // Distinct repositories fail closed to Ambiguous while retaining both candidate repositories.
        let mut expected_both = vec![repo_a, repo_b];
        expected_both.sort();
        assert_eq!(
            resolve_agy_workspace(
                &[PathBuf::from("/work/repo-a"), PathBuf::from("/work/repo-b")],
                &view
            ),
            AgyWorkspaceResolution {
                workspace_hint: None,
                resolution: WorkspaceResolutionKind::Ambiguous,
                repository_id: None,
                worktree_id: None,
                candidate_repository_ids: expected_both,
                has_unaccounted_path: false,
            }
        );
        // One known repo + one unregistered path fails closed to Ambiguous, retains repo_a, and marks unaccounted path.
        assert_eq!(
            resolve_agy_workspace(
                &[
                    PathBuf::from("/work/repo-a"),
                    PathBuf::from("/work/unrelated"),
                ],
                &view
            ),
            AgyWorkspaceResolution {
                workspace_hint: None,
                resolution: WorkspaceResolutionKind::Ambiguous,
                repository_id: None,
                worktree_id: None,
                candidate_repository_ids: vec![repo_a],
                has_unaccounted_path: true,
            }
        );
    }

    #[test]
    fn walk_agy_skips_non_uuid_dirs_and_handles_pending_fresh_orphan_and_unsafe_db() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "evertrace-walk-agy-{}",
            evertrace_domain::ids::JobId::new_v7()
        ));
        let app_dir = root.join(".gemini/antigravity");
        let brain = app_dir.join("brain");
        let junk = brain.join("tempmediaStorage");
        let fresh_id = "1ef42da6-2578-4c43-856c-b2f85c301c23";
        let orphan_id = "55596d41-aaed-438c-ae68-69543d44cdca";
        let fresh_logs = brain.join(fresh_id).join(".system_generated/logs");
        let orphan_logs = brain.join(orphan_id).join(".system_generated/logs");
        for dir in [
            &root,
            &root.join(".gemini"),
            &app_dir,
            &brain,
            &junk,
            &brain.join(fresh_id),
            &brain.join(fresh_id).join(".system_generated"),
            &fresh_logs,
            &brain.join(orphan_id),
            &brain.join(orphan_id).join(".system_generated"),
            &orphan_logs,
        ] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(junk.join("img.png"), b"png").unwrap();
        let line = concat!(
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",",
            "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:00:00Z\",\"content\":\"hi\"}\n"
        );
        let fresh_transcript = fresh_logs.join("transcript.jsonl");
        let orphan_transcript = orphan_logs.join("transcript.jsonl");
        for file in [&fresh_transcript, &orphan_transcript] {
            std::fs::write(file, line).unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let report = crate::repository::observe_session_catalog_report(
            fresh_transcript.to_str(),
            fresh_id,
            "agy-walk-obs",
            None,
        )
        .unwrap();
        let mut fresh_cwds = BTreeMap::new();
        fresh_cwds.insert(
            fresh_transcript.to_string_lossy().into_owned(),
            "/work/repo-fresh".to_owned(),
        );
        let budget = SessionCatalogBudget {
            max_entries: 64,
            max_metadata_bytes: 1024 * 1024,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let page = catalog_sessions_after(
            &report,
            SessionCatalogRootKind::AgySessions,
            &brain,
            &RepositoryCurrentView::default(),
            &fresh_cwds,
            budget,
            None,
            64,
        )
        .unwrap();
        assert!(!page.unavailable);
        assert_eq!(page.sessions.len(), 2);
        let fresh_item = page
            .sessions
            .iter()
            .find(|s| s.session_id == fresh_id)
            .unwrap();
        assert_eq!(
            fresh_item.metadata.workspace_hint.as_deref(),
            Some("/work/repo-fresh")
        );
        assert_eq!(
            fresh_item.metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Ambiguous
        );
        assert_eq!(fresh_item.metadata.metadata_state, MetadataState::Indexed);

        let orphan_item = page
            .sessions
            .iter()
            .find(|s| s.session_id == orphan_id)
            .unwrap();
        assert_eq!(orphan_item.metadata.workspace_hint, None);
        assert_eq!(
            orphan_item.metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Unavailable
        );
        assert_eq!(orphan_item.metadata.metadata_state, MetadataState::Partial);

        // Single-line step_index:0 transcript qualifies for SessionStart byte-0 capture;
        // once a second turn is present, resumed sessions must not auto-backfill from byte 0.
        let fresh_rel = format!("{fresh_id}/.system_generated/logs/transcript.jsonl");
        let fresh_id_meta = page
            .root
            .probe_regular_file(Path::new(&fresh_rel), budget.deadline)
            .unwrap()
            .unwrap();
        assert!(is_single_step_zero_agy_transcript(
            &page.root,
            &fresh_rel,
            fresh_id_meta,
            budget.deadline
        ));
        std::fs::write(&fresh_transcript, format!("{line}{line}")).unwrap();
        let multi_meta = page
            .root
            .probe_regular_file(Path::new(&fresh_rel), budget.deadline)
            .unwrap()
            .unwrap();
        assert!(!is_single_step_zero_agy_transcript(
            &page.root,
            &fresh_rel,
            multi_meta,
            budget.deadline
        ));

        // World-writable conversation_summaries.db fails closed with Err(Unavailable)
        // so refresh() skips the root instead of committing downgraded metadata.
        let bad_db = app_dir.join("conversation_summaries.db");
        std::fs::write(&bad_db, b"not-a-db").unwrap();
        std::fs::set_permissions(&bad_db, std::fs::Permissions::from_mode(0o666)).unwrap();
        let bad_page = catalog_sessions_after(
            &report,
            SessionCatalogRootKind::AgySessions,
            &brain,
            &RepositoryCurrentView::default(),
            &fresh_cwds,
            budget,
            None,
            64,
        );
        assert!(matches!(bad_page, Err(SessionCatalogError::Unavailable)));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn walk_agy_skips_symlinks_pauses_on_budget_and_classifies_child_read_errors() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = std::env::temp_dir().join(format!(
            "evertrace-walk-agy-edge-{}",
            evertrace_domain::ids::JobId::new_v7()
        ));
        let app_dir = root.join(".gemini/antigravity");
        let brain = app_dir.join("brain");
        let symlink_id = "00000001-2578-4c43-856c-b2f85c301c23";
        let first_id = "11111111-2578-4c43-856c-b2f85c301c23";
        let second_id = "22222222-2578-4c43-856c-b2f85c301c23";
        for dir in [&root, &root.join(".gemini"), &app_dir, &brain] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        // D1: UUID-named symlink in brain/ must be skipped without aborting the walk.
        let decoy = root.join("decoy-dir");
        std::fs::create_dir_all(&decoy).unwrap();
        symlink(&decoy, brain.join(symlink_id)).unwrap();

        let line = concat!(
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",",
            "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:00:00Z\",\"content\":\"hello\"}\n"
        );
        let mk_tx = |id: &str| {
            let conv = brain.join(id);
            let sys = conv.join(".system_generated");
            let logs = sys.join("logs");
            for d in [&conv, &sys, &logs] {
                std::fs::create_dir_all(d).unwrap();
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            let tx = logs.join("transcript.jsonl");
            std::fs::write(&tx, line).unwrap();
            std::fs::set_permissions(&tx, std::fs::Permissions::from_mode(0o600)).unwrap();
            tx
        };
        let first_tx = mk_tx(first_id);
        let _second_tx = mk_tx(second_id);

        let report = crate::repository::observe_session_catalog_report(
            first_tx.to_str(),
            first_id,
            "agy-edge-obs",
            None,
        )
        .unwrap();
        let full_budget = SessionCatalogBudget {
            max_entries: 64,
            max_metadata_bytes: 1024 * 1024,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let page = catalog_sessions_after(
            &report,
            SessionCatalogRootKind::AgySessions,
            &brain,
            &RepositoryCurrentView::default(),
            &BTreeMap::new(),
            full_budget,
            None,
            64,
        )
        .unwrap();
        assert!(page.unavailable, "symlink UUID dir must set unavailable");
        let ids: Vec<&str> = page
            .sessions
            .iter()
            .map(|s| s.session_id.as_str())
            .collect();
        assert_eq!(ids, vec![first_id, second_id]);

        // D2: Tight byte budget (fits only first_id's transcript) pauses cleanly and resumes at second_id.
        let tight_budget = SessionCatalogBudget {
            max_entries: 64,
            max_metadata_bytes: line.len() + 4,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let p1 = catalog_sessions_after(
            &report,
            SessionCatalogRootKind::AgySessions,
            &brain,
            &RepositoryCurrentView::default(),
            &BTreeMap::new(),
            tight_budget,
            None,
            64,
        )
        .unwrap();
        assert!(p1.has_more);
        assert_eq!(p1.sessions.len(), 1);
        assert_eq!(p1.sessions[0].session_id, first_id);
        let p2 = catalog_sessions_after(
            &report,
            SessionCatalogRootKind::AgySessions,
            &brain,
            &RepositoryCurrentView::default(),
            &BTreeMap::new(),
            tight_budget,
            p1.last_scanned.as_deref(),
            64,
        )
        .unwrap();
        assert_eq!(p2.sessions.len(), 1);
        assert_eq!(p2.sessions[0].session_id, second_id);

        // T20: Rejected (Unsupported) headers hitting budget exhaustion advance last_scanned
        // past processed headers even when self.sessions is empty.
        let bad_id_1 = "00000002-2578-4c43-856c-b2f85c301c23";
        let bad_id_2 = "00000003-2578-4c43-856c-b2f85c301c23";
        for bad_id in [bad_id_1, bad_id_2] {
            let conv = brain.join(bad_id);
            let sys = conv.join(".system_generated");
            let logs = sys.join("logs");
            for d in [&conv, &sys, &logs] {
                std::fs::create_dir_all(d).unwrap();
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            let tx = logs.join("transcript.jsonl");
            std::fs::write(&tx, format!("not-json-{}\n", "x".repeat(400))).unwrap();
            std::fs::set_permissions(&tx, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let rej_budget = SessionCatalogBudget {
            max_entries: 64,
            max_metadata_bytes: 500,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let p_rej = catalog_sessions_after(
            &report,
            SessionCatalogRootKind::AgySessions,
            &brain,
            &RepositoryCurrentView::default(),
            &BTreeMap::new(),
            rej_budget,
            None,
            64,
        )
        .unwrap();
        assert!(p_rej.sessions.is_empty());
        assert!(p_rej.has_more);
        assert!(p_rej.unavailable);
        assert_eq!(
            p_rej.last_scanned.as_deref(),
            Some("00000002-2578-4c43-856c-b2f85c301c23/.system_generated/logs/transcript.jsonl")
        );
        let p_next = catalog_sessions_after(
            &report,
            SessionCatalogRootKind::AgySessions,
            &brain,
            &RepositoryCurrentView::default(),
            &BTreeMap::new(),
            full_budget,
            p_rej.last_scanned.as_deref(),
            64,
        )
        .unwrap();
        assert_eq!(
            p_next
                .sessions
                .iter()
                .map(|s| s.session_id.as_str())
                .collect::<Vec<_>>(),
            vec![first_id, second_id]
        );

        // D7: Absent DB returns Root; world-writable/unreadable DB returns ReadError.
        assert_eq!(
            verify_agy_not_child_session(&brain, first_id),
            AgyRootCheckResult::Root
        );
        let db_path = app_dir.join("conversation_summaries.db");
        std::fs::write(&db_path, b"not-a-db").unwrap();
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            verify_agy_not_child_session(&brain, first_id),
            AgyRootCheckResult::ReadError
        );

        // PRRT_kwDOT4hF0M7BPG6C: source_ingest_read_allowed passes for a real Indexed AGY
        // session with a trusted repository restriction, and blocks Partial or empty restrictions.
        use evertrace_domain::{
            ids::{RepositoryId, WorktreeId},
            repository::{
                GitObjectFormat, GitRegistrationState, PathObservation, RepositoryInstance,
                WorktreeInstance, WorktreeKind, WorktreeLifecycle,
            },
        };
        let repo_ws = root.join("repo-trust");
        std::fs::create_dir_all(&repo_ws).unwrap();
        fixture_git(&repo_ws, &["init", "-q", "-b", "main"]);
        fixture_git(&repo_ws, &["commit", "--allow-empty", "-qm", "init"]);
        let deadline = Instant::now() + Duration::from_secs(2);
        let location = crate::repository::workspace_git_location(&repo_ws, deadline)
            .unwrap()
            .unwrap();
        let config_dir = root.join(".gemini/config");
        let cli_dir = root.join(".gemini/antigravity-cli");
        for d in [&config_dir, &cli_dir] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let settings_path = cli_dir.join("settings.json");
        std::fs::write(
            &settings_path,
            serde_json::to_vec(&serde_json::json!({
                "trustedWorkspaces": [location.worktree_path.to_string_lossy()]
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(&settings_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut trust_report = report.clone();
        trust_report
            .merge_verified_agy_config_root(&config_dir)
            .unwrap();
        let first_rel = format!("{first_id}/.system_generated/logs/transcript.jsonl");
        let first_identity = ConfinedRoot::open_external_source(&brain)
            .unwrap()
            .probe_regular_file(Path::new(&first_rel), deadline)
            .unwrap()
            .unwrap();
        let repo_id = RepositoryId::new_v7();
        let wt_id = WorktreeId::new_v7();
        let ws_str = location.worktree_path.to_string_lossy().into_owned();
        let obs_path = |p: String| PathObservation {
            path: p,
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["agy:test".into()],
        };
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
            recorded_at_us: 1,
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
            git_admin_path_history: vec![obs_path(location.git_dir.to_string_lossy().into_owned())],
            git_registration_state: GitRegistrationState::Registered,
            current_snapshot_id: None,
            created_event_ref: "agy:test".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: 1,
        };
        let make_agy_ctx = |metadata_state: MetadataState, restrictions: Option<Vec<_>>| {
            evertrace_store::SessionImportContext {
                frontier: 1,
                current: SessionImportCurrent {
                    source_instance_id: Some(format!("session-agy:{first_id}")),
                    session_id: first_id.into(),
                    revision: 1,
                    body_state: SessionBodyState::Queued,
                    access_decision: Some(SessionAccessDecision::Approved),
                    source_event_seq: 1,
                    metadata: SessionMetadata {
                        source_path: first_rel.clone(),
                        source_format: AGY_SOURCE_FORMAT.into(),
                        started_at_us: Some(1_765_184_400_000_000),
                        ended_at_us: None,
                        host: Some("agy".into()),
                        model_profile: None,
                        workspace_hint: Some(ws_str.clone()),
                        repository_hint: None,
                        worktree_hint: None,
                        workspace_resolution_kind: WorkspaceResolutionKind::Ambiguous,
                        resolved_repository_instance_id: None,
                        resolved_worktree_instance_id: None,
                        repository_read_restrictions: restrictions,
                        prospective_origin: None,
                        file_size: first_identity.size,
                        file_mtime_us: identity_mtime_us(first_identity).unwrap(),
                        source_fingerprint: session_source_fingerprint(first_identity).to_string(),
                        source_revision: session_source_revision(first_identity).unwrap(),
                        parser_version: 1,
                        metadata_state,
                    },
                },
                watermark: None,
                previous_revision: None,
                recorded_prefix_end: None,
                repository: None,
                worktree: None,
                job: None,
                read_repositories: vec![repo_inst.clone()],
                read_worktrees: vec![wt_inst.clone()],
                read_snapshots: Vec::new(),
                incomplete_repository_history: Vec::new(),
                repository_purged: false,
            }
        };
        assert!(source_ingest_read_allowed(
            &trust_report,
            &make_agy_ctx(MetadataState::Indexed, Some(vec![repo_id])),
            deadline,
        ));
        assert!(!source_ingest_read_allowed(
            &trust_report,
            &make_agy_ctx(MetadataState::Partial, Some(vec![repo_id])),
            deadline,
        ));
        let mut empty_restrictions_ctx = make_agy_ctx(MetadataState::Indexed, Some(Vec::new()));
        empty_restrictions_ctx.current.metadata.workspace_hint = None;
        assert!(source_read_allowed(
            &trust_report,
            &empty_restrictions_ctx,
            deadline,
        ));
        assert!(!source_ingest_read_allowed(
            &trust_report,
            &empty_restrictions_ctx,
            deadline,
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn live_tail_probes_resume_over_16_mib_and_respect_invalidation_and_cap() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "evertrace-live-tail-probes-{}",
            evertrace_domain::ids::JobId::new_v7()
        ));
        let brain = root.join(".gemini/antigravity/brain");
        let sid = "33333333-2578-4c43-856c-b2f85c301c23";
        let logs = brain.join(sid).join(".system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        for dir in [
            &root,
            &root.join(".gemini"),
            &root.join(".gemini/antigravity"),
            &brain,
        ] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::set_permissions(brain.join(sid), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            brain.join(sid).join(".system_generated"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tx = logs.join("transcript.jsonl");
        let head = concat!(
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",",
            "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:00:00Z\",\"content\":\"hi\"}\n"
        );
        std::fs::write(&tx, head).unwrap();
        std::fs::set_permissions(&tx, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rel = format!("{sid}/.system_generated/logs/transcript.jsonl");
        let confined = ConfinedRoot::open_external_source(&brain).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let init_id = confined
            .probe_regular_file(Path::new(&rel), deadline)
            .unwrap()
            .unwrap();
        let rev = session_source_revision(init_id).unwrap();

        // Append >16 MiB without trailing newline.
        let mut f = std::fs::OpenOptions::new().append(true).open(&tx).unwrap();
        f.write_all(&vec![b'a'; 16 * 1024 * 1024 + 4096]).unwrap();
        f.flush().unwrap();
        let no_nl_id = confined
            .probe_regular_file(Path::new(&rel), deadline)
            .unwrap()
            .unwrap();
        let mut meta = SessionMetadata {
            source_path: rel.clone(),
            source_format: AGY_SOURCE_FORMAT.into(),
            started_at_us: None,
            ended_at_us: None,
            host: Some("agy".into()),
            model_profile: None,
            workspace_hint: None,
            repository_hint: None,
            worktree_hint: None,
            workspace_resolution_kind: WorkspaceResolutionKind::Repository,
            resolved_repository_instance_id: None,
            resolved_worktree_instance_id: None,
            repository_read_restrictions: Some(Vec::new()),
            prospective_origin: Some(ProspectiveSourceOrigin {
                snapshot_ref: evertrace_domain::ids::WorktreeSnapshotId::new_v7(),
                observed_end: init_id.size,
                record_start: Some(init_id.size),
                closed: false,
            }),
            file_size: no_nl_id.size,
            file_mtime_us: identity_mtime_us(no_nl_id).unwrap(),
            source_fingerprint: session_source_fingerprint(no_nl_id).to_string(),
            source_revision: rev.clone(),
            parser_version: 1,
            metadata_state: MetadataState::Indexed,
        };
        let source_key = format!("session-agy:{sid}");
        let mut cursor = CatalogCursor::default();
        assert!(!has_complete_record_after(
            &confined,
            &source_key,
            &meta,
            no_nl_id,
            init_id.size,
            &mut cursor,
            deadline,
        ));
        assert_eq!(
            cursor.take_valid_tail_probe(
                &source_key,
                TailProbeKind::LiveAppend,
                &rev,
                no_nl_id,
                init_id.size,
            ),
            Some(no_nl_id.size)
        );
        // Re-seed probe and verify mtime changes do not invalidate, while start/rev/size/invalidate_all do.
        cursor.set_tail_probe(
            &source_key,
            TailProbeKind::LiveAppend,
            &rev,
            no_nl_id,
            init_id.size,
            no_nl_id.size,
        );
        meta.file_mtime_us += 999;
        assert_eq!(
            cursor.take_valid_tail_probe(
                &source_key,
                TailProbeKind::LiveAppend,
                &rev,
                no_nl_id,
                init_id.size,
            ),
            Some(no_nl_id.size)
        );
        cursor.set_tail_probe(
            &source_key,
            TailProbeKind::LiveAppend,
            &rev,
            no_nl_id,
            init_id.size,
            no_nl_id.size,
        );
        assert_eq!(
            cursor.take_valid_tail_probe(
                &source_key,
                TailProbeKind::LiveAppend,
                &rev,
                no_nl_id,
                init_id.size + 1,
            ),
            None
        );
        cursor.set_tail_probe(
            &source_key,
            TailProbeKind::LiveAppend,
            &rev,
            no_nl_id,
            init_id.size,
            no_nl_id.size,
        );
        assert_eq!(
            cursor.take_valid_tail_probe(
                &source_key,
                TailProbeKind::LiveAppend,
                &SourceRevision::parse("other-rev").unwrap(),
                no_nl_id,
                init_id.size,
            ),
            None
        );
        cursor.set_tail_probe(
            &source_key,
            TailProbeKind::LiveAppend,
            &rev,
            no_nl_id,
            init_id.size,
            no_nl_id.size,
        );
        let mut smaller_id = no_nl_id;
        smaller_id.size = no_nl_id.size - 1;
        assert_eq!(
            cursor.take_valid_tail_probe(
                &source_key,
                TailProbeKind::LiveAppend,
                &rev,
                smaller_id,
                init_id.size,
            ),
            None
        );
        cursor.set_tail_probe(
            &source_key,
            TailProbeKind::LiveAppend,
            &rev,
            no_nl_id,
            init_id.size,
            no_nl_id.size,
        );
        cursor.invalidate_all();
        assert!(cursor.live_tail_probes.is_empty());

        // Appending '\n' completes the >16 MiB AGY record both for live append and prospective_record_start.
        f.write_all(b"\n").unwrap();
        f.flush().unwrap();
        let with_nl_id = confined
            .probe_regular_file(Path::new(&rel), deadline)
            .unwrap()
            .unwrap();
        meta.file_size = with_nl_id.size;
        cursor.set_tail_probe(
            &source_key,
            TailProbeKind::LiveAppend,
            &rev,
            no_nl_id,
            init_id.size,
            no_nl_id.size,
        );
        assert!(has_complete_record_after(
            &confined,
            &source_key,
            &meta,
            with_nl_id,
            init_id.size,
            &mut cursor,
            deadline,
        ));
        assert!(cursor.live_tail_probes.is_empty());
        assert_eq!(
            prospective_record_start(
                &confined,
                &rel,
                AGY_SOURCE_FORMAT,
                with_nl_id,
                init_id.size + 1,
                deadline,
            ),
            Ok(Some(with_nl_id.size))
        );
        assert_eq!(
            prospective_record_start(
                &confined,
                &rel,
                SOURCE_FORMAT,
                with_nl_id,
                init_id.size + 1,
                deadline,
            ),
            Ok(None)
        );
        for idx in 0..80_u64 {
            cursor.set_tail_probe(
                &format!("k-{idx}"),
                TailProbeKind::LiveAppend,
                &rev,
                with_nl_id,
                0,
                idx,
            );
        }
        assert_eq!(cursor.live_tail_probes.len(), MAX_LIVE_TAIL_PROBES);

        // Replacing the file at the same path with a larger file (new inode, same source_revision)
        // must invalidate cached probes so records before the old scanned_to are not skipped.
        cursor.invalidate_all();
        cursor.set_tail_probe(
            &source_key,
            TailProbeKind::LiveAppend,
            &rev,
            with_nl_id,
            init_id.size,
            with_nl_id.size,
        );
        cursor.set_tail_probe(
            &source_key,
            TailProbeKind::ProspectiveStart,
            &rev,
            with_nl_id,
            init_id.size + 5,
            with_nl_id.size,
        );
        let replaced_mid = "{\"step_index\":1,\"content\":\"replaced\"}\n";
        let expected_fence = init_id.size + replaced_mid.len() as u64;
        let replacement_tmp = logs.join("transcript.jsonl.tmp");
        {
            let mut tmp = std::fs::File::create(&replacement_tmp).unwrap();
            tmp.write_all(head.as_bytes()).unwrap();
            tmp.write_all(replaced_mid.as_bytes()).unwrap();
            tmp.write_all(&vec![b'b'; 16 * 1024 * 1024 + 8192]).unwrap();
            tmp.flush().unwrap();
        }
        std::fs::set_permissions(&replacement_tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&replacement_tmp, &tx).unwrap();
        let replaced_id = confined
            .probe_regular_file(Path::new(&rel), deadline)
            .unwrap()
            .unwrap();
        assert_ne!(replaced_id.inode, with_nl_id.inode);
        assert!(replaced_id.size > with_nl_id.size);
        meta.file_size = replaced_id.size;
        assert_eq!(
            cursor.take_valid_tail_probe(
                &source_key,
                TailProbeKind::LiveAppend,
                &rev,
                replaced_id,
                init_id.size,
            ),
            None
        );
        assert!(has_complete_record_after(
            &confined,
            &source_key,
            &meta,
            replaced_id,
            init_id.size,
            &mut cursor,
            deadline,
        ));
        let mut prospective_meta = meta.clone();
        prospective_meta.prospective_origin = Some(ProspectiveSourceOrigin {
            snapshot_ref: evertrace_domain::ids::WorktreeSnapshotId::new_v7(),
            observed_end: init_id.size + 5,
            record_start: None,
            closed: false,
        });
        fill_prospective_record_start(
            &confined,
            &source_key,
            &mut prospective_meta,
            &mut cursor,
            deadline,
        )
        .unwrap();
        assert_eq!(
            prospective_meta.prospective_origin.unwrap().record_start,
            Some(expected_fence)
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_for_newline_preserves_progress_on_deadline_and_rejects_changed_identity() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "evertrace-scan-newline-deadline-{}",
            evertrace_domain::ids::JobId::new_v7()
        ));
        let brain = root.join(".gemini/antigravity/brain");
        let sid = "44444444-2578-4c43-856c-b2f85c301c23";
        let logs = brain.join(sid).join(".system_generated/logs");
        std::fs::create_dir_all(&logs).unwrap();
        for dir in [
            &root,
            &root.join(".gemini"),
            &root.join(".gemini/antigravity"),
            &brain,
            &brain.join(sid),
            &brain.join(sid).join(".system_generated"),
            &logs,
        ] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let tx = logs.join("transcript.jsonl");
        let file_size = 32 * 1024 * 1024_u64;
        {
            let f = std::fs::File::create(&tx).unwrap();
            f.set_len(file_size).unwrap();
        }
        std::fs::set_permissions(&tx, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rel = format!("{sid}/.system_generated/logs/transcript.jsonl");
        let confined = ConfinedRoot::open_external_source(&brain).unwrap();
        let generous = Instant::now() + Duration::from_secs(2);
        let identity = confined
            .probe_regular_file(Path::new(&rel), generous)
            .unwrap()
            .unwrap();

        // Already-expired deadline returns Pending at scan_from rather than Err(Unavailable).
        let expired = Instant::now() - Duration::from_millis(1);
        assert!(matches!(
            scan_for_newline(&confined, &rel, identity, 0, None, expired),
            Ok(NewlineScan::Pending { scanned_to: 0 })
        ));

        // Warm up cache on 1 chunk, then use a tight deadline across 32 MiB so Deadline triggers mid-scan.
        let warm_start = Instant::now();
        let _ = confined
            .read_range(
                Path::new(&rel),
                identity,
                0,
                TAIL_SCAN_CHUNK_BYTES,
                generous,
            )
            .unwrap();
        let one_chunk = warm_start.elapsed().max(Duration::from_micros(50));
        let mut saw_mid_progress = false;
        for multiplier in [2_u32, 4, 8, 16] {
            let tight = Instant::now() + one_chunk * multiplier;
            let res = scan_for_newline(&confined, &rel, identity, 0, None, tight);
            let Ok(NewlineScan::Pending { scanned_to }) = res else {
                panic!("deadline during scan_for_newline must return Pending, got {res:?}");
            };
            if scanned_to > 0 && scanned_to < file_size {
                saw_mid_progress = true;
                break;
            }
        }
        assert!(
            saw_mid_progress,
            "expected partial progress before EOF across tight deadline attempts"
        );

        // Changed / invalid identity must still fail closed with Unavailable.
        let mut stale_id = identity;
        stale_id.size += 1;
        assert_eq!(
            scan_for_newline(&confined, &rel, stale_id, 0, None, generous),
            Err(SessionImportServiceError::Unavailable)
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn preflight_import_context_with_fence_scans_caches_and_invalidates_closed_fence_scans() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        use evertrace_domain::{
            ids::{RepositoryId, WorktreeId, WorktreeSnapshotId},
            repository::{
                GitObjectFormat, GitRegistrationState, PathObservation, RepositoryInstance,
                WorktreeInstance, WorktreeKind, WorktreeLifecycle,
            },
        };

        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let repo_ws = root.join("repo");
        fs::create_dir(&repo_ws).unwrap();
        fixture_git(&repo_ws, &["init", "-q", "-b", "main"]);
        fixture_git(&repo_ws, &["commit", "--allow-empty", "-qm", "init"]);

        let app_dir = root.join(".gemini/antigravity");
        let brain = app_dir.join("brain");
        let config_dir = root.join(".gemini/config");
        let cli_dir = root.join(".gemini/antigravity-cli");
        let sid = "55555555-2578-4c43-856c-b2f85c301c23";
        let logs = brain.join(sid).join(".system_generated/logs");
        for dir in [
            &root.join(".gemini"),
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
        let deadline = Instant::now() + Duration::from_secs(2);
        let location = crate::repository::workspace_git_location(&repo_ws, deadline)
            .unwrap()
            .unwrap();
        let ws_str = location.worktree_path.to_string_lossy().into_owned();
        let settings_path = cli_dir.join("settings.json");
        fs::write(
            &settings_path,
            serde_json::to_vec(&serde_json::json!({
                "trustedWorkspaces": [&ws_str]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o600)).unwrap();

        let tx = logs.join("transcript.jsonl");
        let line0 = concat!(
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",",
            "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:00:00Z\",\"content\":\"hi\"}\n",
            "{\"step_index\":1,\"content\":\""
        );
        fs::write(&tx, line0).unwrap();
        fs::set_permissions(&tx, fs::Permissions::from_mode(0o600)).unwrap();

        let mut report =
            observe_session_catalog_report(tx.to_str(), sid, "fence-cache-test", None).unwrap();
        report.merge_verified_agy_config_root(&config_dir).unwrap();

        let rel = format!("{sid}/.system_generated/logs/transcript.jsonl");
        let confined = ConfinedRoot::open_external_source(&brain).unwrap();
        let id0 = confined
            .probe_regular_file(Path::new(&rel), deadline)
            .unwrap()
            .unwrap();
        let observed_end = id0.size;
        let rev = session_source_revision(id0).unwrap();
        let source_key = format!("session-agy:{sid}");

        let journal = crate::open_writer(&root.join("data")).await.unwrap();
        let (writer, task) = crate::spawn_writer(journal, 8).unwrap();

        let repo_id = RepositoryId::new_v7();
        let wt_id = WorktreeId::new_v7();
        let obs_path = |p: String| PathObservation {
            path: p,
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["agy:test".into()],
        };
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
            recorded_at_us: 1,
            user_disabled: false,
            capability_state: None,
        };
        let snap_id = WorktreeSnapshotId::new_v7();
        let wt_inst = WorktreeInstance {
            worktree_instance_id: wt_id,
            worktree_revision: 1,
            predecessor_revision: None,
            repository_instance_id: repo_id,
            kind: WorktreeKind::Main,
            lifecycle: WorktreeLifecycle::Active,
            current_path: Some(ws_str.clone()),
            path_history: vec![obs_path(ws_str.clone())],
            git_admin_path_history: vec![obs_path(location.git_dir.to_string_lossy().into_owned())],
            git_registration_state: GitRegistrationState::Registered,
            current_snapshot_id: Some(snap_id),
            created_event_ref: "agy:test".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: 1,
        };
        let snapshot = evertrace_domain::repository::WorktreeSnapshot {
            worktree_snapshot_id: snap_id,
            worktree_instance_id: wt_id,
            head_oid: None,
            tree_oid: None,
            branch_ref: None,
            detached_head: false,
            tracked_diff_digest: None,
            index_digest: None,
            untracked_manifest_digest: None,
            relevant_anchor_digests: Vec::new(),
            dependency_fingerprints: Vec::new(),
            toolchain_fingerprint: None,
            git_operation: evertrace_domain::repository::GitOperation::None,
            captured_at_us: 1,
            evidence_refs: vec!["agy:test".into()],
            capture_status: evertrace_domain::repository::SnapshotCaptureStatus::Complete,
            omission_reasons: Vec::new(),
        };
        let make_meta =
            |id: ConfinedFileIdentity, origin: ProspectiveSourceOrigin| SessionMetadata {
                source_path: rel.clone(),
                source_format: AGY_SOURCE_FORMAT.into(),
                started_at_us: Some(1_765_184_400_000_000),
                ended_at_us: None,
                host: Some("agy".into()),
                model_profile: None,
                workspace_hint: Some(ws_str.clone()),
                repository_hint: None,
                worktree_hint: None,
                workspace_resolution_kind: WorkspaceResolutionKind::Repository,
                resolved_repository_instance_id: Some(repo_id),
                resolved_worktree_instance_id: Some(wt_id),
                repository_read_restrictions: Some(vec![repo_id]),
                prospective_origin: Some(origin),
                file_size: id.size,
                file_mtime_us: identity_mtime_us(id).unwrap(),
                source_fingerprint: session_source_fingerprint(id).to_string(),
                source_revision: rev.clone(),
                parser_version: 1,
                metadata_state: MetadataState::Indexed,
            };
        let closed_origin = ProspectiveSourceOrigin {
            snapshot_ref: snap_id,
            observed_end,
            record_start: None,
            closed: true,
        };
        let mut init_payloads = vec![
            JournalPayload::RepositoryInstanceRecorded(Box::new(repo_inst)),
            JournalPayload::WorktreeInstanceRecorded(Box::new(wt_inst)),
            JournalPayload::WorktreeSnapshotRecorded(Box::new(snapshot)),
        ];
        metadata_events(
            None,
            sid.into(),
            Some(source_key.clone()),
            make_meta(id0, closed_origin.clone()),
            1,
            &mut init_payloads,
        )
        .unwrap();
        writer
            .commit(
                command(
                    RequestId::new_v7(),
                    "init-fence-test",
                    1,
                    [0; 32],
                    SourceKind::System,
                    init_payloads,
                )
                .unwrap(),
                1,
            )
            .await
            .unwrap();

        let cache = Mutex::new(ClosedFenceScanCache::default());

        // Checkpoint 1: hits EOF without '\n'; cache records scanned_to == id0.size.
        let ctx = writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !preflight_import_context_with_fence_scans(
                &writer,
                &report,
                &ctx,
                [0; 32],
                Some(&cache)
            )
            .await
            .unwrap()
        );
        assert_eq!(
            cache
                .lock()
                .await
                .entries
                .get(&source_key)
                .map(|s| s.scanned_to),
            Some(id0.size)
        );

        // Append more partial bytes (still no '\n'), refresh metadata, and verify cache advances scanned_to.
        {
            let mut f = fs::OpenOptions::new().append(true).open(&tx).unwrap();
            f.write_all(&vec![b'x'; 128 * 1024]).unwrap();
            f.flush().unwrap();
        }
        let id1 = confined
            .probe_regular_file(Path::new(&rel), deadline)
            .unwrap()
            .unwrap();
        let mut p1 = Vec::new();
        metadata_events(
            Some(&ctx.current),
            sid.into(),
            Some(source_key.clone()),
            make_meta(id1, closed_origin.clone()),
            2,
            &mut p1,
        )
        .unwrap();
        writer
            .commit(
                command(
                    RequestId::new_v7(),
                    "append-partial",
                    2,
                    [0; 32],
                    SourceKind::System,
                    p1,
                )
                .unwrap(),
                2,
            )
            .await
            .unwrap();
        let ctx = writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !preflight_import_context_with_fence_scans(
                &writer,
                &report,
                &ctx,
                [0; 32],
                Some(&cache)
            )
            .await
            .unwrap()
        );
        assert_eq!(
            cache
                .lock()
                .await
                .entries
                .get(&source_key)
                .map(|s| s.scanned_to),
            Some(id1.size)
        );

        // Verify stale cache invalidation on observed_end change, source_revision change, and Revoked / !resolve_closed_fence.
        {
            let mut guard = cache.lock().await;
            assert_eq!(
                guard.valid_scanned_to(&source_key, &ctx.current, id1, observed_end + 1),
                None
            );
            guard.save(&source_key, &ctx.current, id1, observed_end, id1.size);
            let mut other_rev = ctx.current.clone();
            other_rev.metadata.source_revision = SourceRevision::parse("other-rev").unwrap();
            assert_eq!(
                guard.valid_scanned_to(&source_key, &other_rev, id1, observed_end),
                None
            );
            guard.save(&source_key, &ctx.current, id1, observed_end, id1.size);
        }
        let mut revoked_ctx = ctx.clone();
        revoked_ctx.current.access_decision = Some(SessionAccessDecision::Revoked);
        assert!(
            !preflight_import_context_with_fence_scans(
                &writer,
                &report,
                &revoked_ctx,
                [0; 32],
                Some(&cache)
            )
            .await
            .unwrap()
        );
        assert!(!cache.lock().await.entries.contains_key(&source_key));

        // Re-seed cache and verify !resolve_closed_fence clears it on fast-path return.
        cache
            .lock()
            .await
            .save(&source_key, &ctx.current, id1, observed_end, id1.size);
        let mut open_ctx = ctx.clone();
        open_ctx
            .current
            .metadata
            .prospective_origin
            .as_mut()
            .unwrap()
            .closed = false;
        assert!(
            !preflight_import_context_with_fence_scans(
                &writer,
                &report,
                &open_ctx,
                [0; 32],
                Some(&cache)
            )
            .await
            .unwrap()
        );
        assert!(!cache.lock().await.entries.contains_key(&source_key));

        // Prove preflight genuinely resumes from cached scanned_to on same inode (skips an earlier '\n' before cached scanned_to),
        // then completes when '\n' appears after scanned_to, preserving origin.closed == true and clearing the cache entry.
        let early_nl_offset = id1.size + 10;
        {
            let mut f = fs::OpenOptions::new().append(true).open(&tx).unwrap();
            f.write_all(b"012345678\n").unwrap();
            f.write_all(b"tail-after-early-nl\"}\n").unwrap();
            f.flush().unwrap();
        }
        let id2 = confined
            .probe_regular_file(Path::new(&rel), deadline)
            .unwrap()
            .unwrap();
        let mut p2 = Vec::new();
        metadata_events(
            Some(&ctx.current),
            sid.into(),
            Some(source_key.clone()),
            make_meta(id2, closed_origin.clone()),
            3,
            &mut p2,
        )
        .unwrap();
        writer
            .commit(
                command(
                    RequestId::new_v7(),
                    "append-nl",
                    3,
                    [0; 32],
                    SourceKind::System,
                    p2,
                )
                .unwrap(),
                3,
            )
            .await
            .unwrap();
        let ctx = writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .unwrap();
        // Seed scanned_to past early_nl_offset to verify preflight resumes from cached scanned_to.
        cache.lock().await.save(
            &source_key,
            &ctx.current,
            id2,
            observed_end,
            early_nl_offset + 4,
        );
        assert!(
            preflight_import_context_with_fence_scans(
                &writer,
                &report,
                &ctx,
                [0; 32],
                Some(&cache)
            )
            .await
            .unwrap()
        );
        assert!(!cache.lock().await.entries.contains_key(&source_key));
        let updated = writer
            .session_import_context(&source_key)
            .await
            .unwrap()
            .unwrap();
        let resolved_origin = updated
            .current
            .metadata
            .prospective_origin
            .as_ref()
            .unwrap();
        assert!(resolved_origin.closed);
        assert_eq!(resolved_origin.record_start, Some(id2.size));

        // Replacing the file at the same path with a larger file (new inode, same source_revision)
        // must discard the cached scanned_to and resolve from observed_end.
        let sid2 = "55555556-2578-4c43-856c-b2f85c301c23";
        let logs2 = brain.join(sid2).join(".system_generated/logs");
        fs::create_dir_all(&logs2).unwrap();
        fs::set_permissions(brain.join(sid2), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            brain.join(sid2).join(".system_generated"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(&logs2, fs::Permissions::from_mode(0o700)).unwrap();
        let tx2 = logs2.join("transcript.jsonl");
        let replacement_mid = "replaced\"\n";
        let expected_replaced_fence = observed_end + replacement_mid.len() as u64;
        {
            let mut f = fs::File::create(&tx2).unwrap();
            f.write_all(line0.as_bytes()).unwrap();
            f.write_all(replacement_mid.as_bytes()).unwrap();
            f.write_all(&vec![b'z'; 256 * 1024]).unwrap();
            f.flush().unwrap();
        }
        fs::set_permissions(&tx2, fs::Permissions::from_mode(0o600)).unwrap();
        let rel2 = format!("{sid2}/.system_generated/logs/transcript.jsonl");
        let id3 = confined
            .probe_regular_file(Path::new(&rel2), deadline)
            .unwrap()
            .unwrap();
        assert_ne!(id3.inode, id2.inode);
        let source_key_2 = format!("session-agy:{sid2}");
        let mut meta3 = make_meta(id3, closed_origin);
        meta3.source_path = rel2;
        let mut p3 = Vec::new();
        metadata_events(
            None,
            sid2.into(),
            Some(source_key_2.clone()),
            meta3,
            4,
            &mut p3,
        )
        .unwrap();
        writer
            .commit(
                command(
                    RequestId::new_v7(),
                    "replace-inode",
                    4,
                    [0; 32],
                    SourceKind::System,
                    p3,
                )
                .unwrap(),
                4,
            )
            .await
            .unwrap();
        let ctx3 = writer
            .session_import_context(&source_key_2)
            .await
            .unwrap()
            .unwrap();
        cache
            .lock()
            .await
            .save(&source_key_2, &ctx3.current, id2, observed_end, id2.size);
        assert!(
            preflight_import_context_with_fence_scans(
                &writer,
                &report,
                &ctx3,
                [0; 32],
                Some(&cache)
            )
            .await
            .unwrap()
        );
        let after_replace = writer
            .session_import_context(&source_key_2)
            .await
            .unwrap()
            .unwrap();
        let replaced_origin = after_replace.current.metadata.prospective_origin.unwrap();
        assert!(replaced_origin.closed);
        assert_eq!(replaced_origin.record_start, Some(expected_replaced_fence));

        // Verify MAX_CLOSED_FENCE_SCANS capacity bound evicts oldest entries.
        {
            let mut guard = cache.lock().await;
            for idx in 0..80_u64 {
                guard.save(
                    &format!("k-{idx}"),
                    &ctx3.current,
                    id3,
                    observed_end,
                    observed_end + idx,
                );
            }
            assert_eq!(guard.entries.len(), MAX_CLOSED_FENCE_SCANS);
        }

        task.shutdown_and_join().await.unwrap();
        drop(writer);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn agy_child_imported_append_does_not_auto_queue_while_manual_requeue_and_codex_pi_work()
    {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        use evertrace_domain::{
            ids::{RepositoryId, WorktreeId, WorktreeSnapshotId},
            repository::{
                GitObjectFormat, GitRegistrationState, PathObservation, RepositoryInstance,
                WorktreeInstance, WorktreeKind, WorktreeLifecycle,
            },
        };

        // 1. Codex and Pi Imported sessions with prospective_origin == None still auto-queue on file_size growth.
        for (format, source, path) in [
            (
                SOURCE_FORMAT,
                "session-rollout:s1:s1",
                "2026/10/06/rollout-2026-10-06T00-00-00-s1.jsonl",
            ),
            (PI_SOURCE_FORMAT, "session-pi:s2", "2026-10-06/s2.jsonl"),
        ] {
            let meta = SessionMetadata {
                source_path: path.into(),
                source_format: format.into(),
                started_at_us: None,
                ended_at_us: None,
                host: None,
                model_profile: None,
                workspace_hint: None,
                repository_hint: None,
                worktree_hint: None,
                workspace_resolution_kind: WorkspaceResolutionKind::Repository,
                resolved_repository_instance_id: None,
                resolved_worktree_instance_id: None,
                repository_read_restrictions: Some(Vec::new()),
                prospective_origin: None,
                file_size: 100,
                file_mtime_us: 1,
                source_fingerprint: "11".repeat(32),
                source_revision: SourceRevision::parse("same-rev").unwrap(),
                parser_version: 1,
                metadata_state: MetadataState::Indexed,
            };
            let old = SessionImportCurrent {
                session_id: "019d0000-0000-7000-8000-000000000099".into(),
                source_instance_id: Some(source.into()),
                revision: 1,
                metadata: meta.clone(),
                access_decision: Some(SessionAccessDecision::Approved),
                body_state: SessionBodyState::Imported,
                source_event_seq: 1,
            };
            let mut grown = meta;
            grown.file_size = 200;
            grown.file_mtime_us = 2;
            grown.source_fingerprint = "22".repeat(32);
            let mut payloads = Vec::new();
            metadata_events_internal(
                Some(&old),
                old.session_id.clone(),
                old.source_instance_id.clone(),
                grown,
                2,
                false,
                &mut payloads,
            )
            .unwrap();
            assert!(payloads.iter().any(|p| matches!(
                p,
                JournalPayload::SessionImportEventRecorded(ev)
                    if matches!(ev.event, SessionImportEventKind::BodyStateAdvanced {
                        body_state: SessionBodyState::Queued, ..
                    })
            )));
        }

        // 2. AGY child (prospective_origin == None, body_state == Imported):
        //    - catalog.refresh updates file_size without auto-queueing (body_state stays Imported, 0 jobs).
        //    - manual QueueImport returns NoDelta before append and Queued after append.
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let repo_ws = root.join("repo");
        fs::create_dir(&repo_ws).unwrap();
        fixture_git(&repo_ws, &["init", "-q", "-b", "main"]);
        fixture_git(&repo_ws, &["commit", "--allow-empty", "-qm", "init"]);
        let repo_ws_2 = root.join("repo-2");
        fs::create_dir(&repo_ws_2).unwrap();
        fixture_git(&repo_ws_2, &["init", "-q", "-b", "main"]);
        fixture_git(&repo_ws_2, &["commit", "--allow-empty", "-qm", "init"]);

        let app_dir = root.join(".gemini/antigravity");
        let brain = app_dir.join("brain");
        let config_dir = root.join(".gemini/config");
        let cli_dir = root.join(".gemini/antigravity-cli");
        let child_id = "66666666-2578-4c43-856c-b2f85c301c23";
        let closed_id = "77777777-2578-4c43-856c-b2f85c301c23";
        for sid in [child_id, closed_id] {
            let logs = brain.join(sid).join(".system_generated/logs");
            fs::create_dir_all(&logs).unwrap();
            fs::set_permissions(brain.join(sid), fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(
                brain.join(sid).join(".system_generated"),
                fs::Permissions::from_mode(0o700),
            )
            .unwrap();
            fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for dir in [
            &root.join(".gemini"),
            &app_dir,
            &brain,
            &config_dir,
            &cli_dir,
        ] {
            fs::create_dir_all(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let location = crate::repository::workspace_git_location(&repo_ws, deadline)
            .unwrap()
            .unwrap();
        let ws_str = location.worktree_path.to_string_lossy().into_owned();
        let location_2 = crate::repository::workspace_git_location(&repo_ws_2, deadline)
            .unwrap()
            .unwrap();
        let ws_str_2 = location_2.worktree_path.to_string_lossy().into_owned();
        let settings_path = cli_dir.join("settings.json");
        fs::write(
            &settings_path,
            serde_json::to_vec(&serde_json::json!({ "trustedWorkspaces": [&ws_str, &ws_str_2] }))
                .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o600)).unwrap();

        let line = concat!(
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",",
            "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:00:00Z\",\"content\":\"hi\"}\n"
        );
        let child_tx = brain
            .join(child_id)
            .join(".system_generated/logs/transcript.jsonl");
        let closed_tx = brain
            .join(closed_id)
            .join(".system_generated/logs/transcript.jsonl");
        for tx in [&child_tx, &closed_tx] {
            fs::write(tx, line).unwrap();
            fs::set_permissions(tx, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut report =
            observe_session_catalog_report(child_tx.to_str(), child_id, "agy-child-test", None)
                .unwrap();
        report.merge_verified_agy_config_root(&config_dir).unwrap();

        let confined = ConfinedRoot::open_external_source(&brain).unwrap();
        let child_rel = format!("{child_id}/.system_generated/logs/transcript.jsonl");
        let child_id_meta = confined
            .probe_regular_file(Path::new(&child_rel), deadline)
            .unwrap()
            .unwrap();
        let closed_rel = format!("{closed_id}/.system_generated/logs/transcript.jsonl");
        let closed_id_meta = confined
            .probe_regular_file(Path::new(&closed_rel), deadline)
            .unwrap()
            .unwrap();
        let child_source = format!("session-agy:{child_id}");
        let closed_source = format!("session-agy:{closed_id}");
        let child_rev = session_source_revision(child_id_meta).unwrap();
        let closed_rev = session_source_revision(closed_id_meta).unwrap();

        let journal = crate::open_writer(&root.join("data")).await.unwrap();
        let (writer, task) = crate::spawn_writer(journal, 8).unwrap();
        let repo_id = RepositoryId::new_v7();
        let wt_id = WorktreeId::new_v7();
        let repo_id_2 = RepositoryId::new_v7();
        let mut child_restrictions = vec![repo_id, repo_id_2];
        child_restrictions.sort();
        let obs_path = |p: String| PathObservation {
            path: p,
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["agy:test".into()],
        };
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
            recorded_at_us: 1,
            user_disabled: false,
            capability_state: None,
        };
        let repo_inst_2 = RepositoryInstance {
            repository_id: repo_id_2,
            repository_revision: 1,
            predecessor_revision: None,
            current_path: ws_str_2.clone(),
            path_history: vec![obs_path(ws_str_2)],
            git_common_dir_path: Some(location_2.common_dir.to_string_lossy().into_owned()),
            common_dir_filesystem: Some(location_2.common_dir_filesystem),
            object_format: Some(GitObjectFormat::Sha1),
            remote_fingerprints: Vec::new(),
            derived_from: None,
            identity_evidence_refs: vec!["agy:test".into()],
            recorded_at_us: 1,
            user_disabled: false,
            capability_state: None,
        };
        let snap_id = WorktreeSnapshotId::new_v7();
        let wt_inst = WorktreeInstance {
            worktree_instance_id: wt_id,
            worktree_revision: 1,
            predecessor_revision: None,
            repository_instance_id: repo_id,
            kind: WorktreeKind::Main,
            lifecycle: WorktreeLifecycle::Active,
            current_path: Some(ws_str.clone()),
            path_history: vec![obs_path(ws_str.clone())],
            git_admin_path_history: vec![obs_path(location.git_dir.to_string_lossy().into_owned())],
            git_registration_state: GitRegistrationState::Registered,
            current_snapshot_id: Some(snap_id),
            created_event_ref: "agy:test".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: 1,
        };
        let snapshot = evertrace_domain::repository::WorktreeSnapshot {
            worktree_snapshot_id: snap_id,
            worktree_instance_id: wt_id,
            head_oid: None,
            tree_oid: None,
            branch_ref: None,
            detached_head: false,
            tracked_diff_digest: None,
            index_digest: None,
            untracked_manifest_digest: None,
            relevant_anchor_digests: Vec::new(),
            dependency_fingerprints: Vec::new(),
            toolchain_fingerprint: None,
            git_operation: evertrace_domain::repository::GitOperation::None,
            captured_at_us: 1,
            evidence_refs: vec!["agy:test".into()],
            capture_status: evertrace_domain::repository::SnapshotCaptureStatus::Complete,
            omission_reasons: Vec::new(),
        };
        let child_meta = SessionMetadata {
            source_path: child_rel,
            source_format: AGY_SOURCE_FORMAT.into(),
            started_at_us: Some(1_765_184_400_000_000),
            ended_at_us: None,
            host: Some("agy".into()),
            model_profile: None,
            workspace_hint: Some(ws_str.clone()),
            repository_hint: None,
            worktree_hint: None,
            workspace_resolution_kind: WorkspaceResolutionKind::Ambiguous,
            resolved_repository_instance_id: None,
            resolved_worktree_instance_id: None,
            repository_read_restrictions: Some(child_restrictions),
            prospective_origin: None,
            file_size: child_id_meta.size,
            file_mtime_us: identity_mtime_us(child_id_meta).unwrap(),
            source_fingerprint: session_source_fingerprint(child_id_meta).to_string(),
            source_revision: child_rev,
            parser_version: 1,
            metadata_state: MetadataState::Indexed,
        };
        let closed_meta = SessionMetadata {
            source_path: closed_rel,
            source_format: AGY_SOURCE_FORMAT.into(),
            started_at_us: Some(1_765_184_400_000_000),
            ended_at_us: None,
            host: Some("agy".into()),
            model_profile: None,
            workspace_hint: Some(ws_str),
            repository_hint: None,
            worktree_hint: None,
            workspace_resolution_kind: WorkspaceResolutionKind::Ambiguous,
            resolved_repository_instance_id: None,
            resolved_worktree_instance_id: None,
            repository_read_restrictions: Some(vec![repo_id]),
            prospective_origin: Some(ProspectiveSourceOrigin {
                snapshot_ref: snap_id,
                observed_end: closed_id_meta.size,
                record_start: Some(closed_id_meta.size),
                closed: true,
            }),
            file_size: closed_id_meta.size,
            file_mtime_us: identity_mtime_us(closed_id_meta).unwrap(),
            source_fingerprint: session_source_fingerprint(closed_id_meta).to_string(),
            source_revision: closed_rev,
            parser_version: 1,
            metadata_state: MetadataState::Indexed,
        };
        let seed = vec![
            JournalPayload::RepositoryInstanceRecorded(Box::new(repo_inst)),
            JournalPayload::RepositoryInstanceRecorded(Box::new(repo_inst_2)),
            JournalPayload::WorktreeInstanceRecorded(Box::new(wt_inst)),
            JournalPayload::WorktreeSnapshotRecorded(Box::new(snapshot)),
            JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
                session_id: child_id.into(),
                source_instance_id: Some(child_source.clone()),
                revision: 1,
                predecessor_revision: None,
                occurred_at_us: 1,
                event: SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(child_meta),
                },
            })),
            JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
                session_id: closed_id.into(),
                source_instance_id: Some(closed_source.clone()),
                revision: 1,
                predecessor_revision: None,
                occurred_at_us: 1,
                event: SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(closed_meta),
                },
            })),
            JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
                session_id: closed_id.into(),
                source_instance_id: Some(closed_source.clone()),
                revision: 2,
                predecessor_revision: Some(1),
                occurred_at_us: 1,
                event: SessionImportEventKind::AccessDecision {
                    decision: SessionAccessDecision::Approved,
                    local_request_ref: RequestId::new_v7(),
                    provenance_refs: vec!["agy:test".into()],
                },
            })),
            JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
                session_id: closed_id.into(),
                source_instance_id: Some(closed_source.clone()),
                revision: 3,
                predecessor_revision: Some(2),
                occurred_at_us: 1,
                event: SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Queued,
                    reason: BodyStateReason::Requested,
                },
            })),
            JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
                session_id: closed_id.into(),
                source_instance_id: Some(closed_source.clone()),
                revision: 4,
                predecessor_revision: Some(3),
                occurred_at_us: 1,
                event: SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Importing,
                    reason: BodyStateReason::Started,
                },
            })),
            JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
                session_id: closed_id.into(),
                source_instance_id: Some(closed_source.clone()),
                revision: 5,
                predecessor_revision: Some(4),
                occurred_at_us: 1,
                event: SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Imported,
                    reason: BodyStateReason::Completed,
                },
            })),
        ];
        writer
            .commit(
                command(
                    RequestId::new_v7(),
                    "seed-agy-child",
                    1,
                    [28; 32],
                    SourceKind::System,
                    seed,
                )
                .unwrap(),
                1,
            )
            .await
            .unwrap();

        let catalog = SessionCatalogService::new(writer.clone(), [28; 32]);
        let shared_report = Arc::new(RwLock::new(Some(report.clone())));
        let admin =
            SessionImportAdminService::new(writer.clone(), Arc::clone(&shared_report), [28; 32]);
        evertrace_capture::DeviceKeyStore::new(root.join("keys"))
            .load_or_create()
            .unwrap();
        let runtime = crate::RuntimeSnapshot {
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
        };
        let worker =
            crate::SessionImportWorker::new(writer.clone(), runtime, Arc::clone(&shared_report))
                .unwrap();
        let import_budget = crate::SessionImportBudget {
            max_bytes: 64 * 1024,
            max_records: 8,
            max_work_time: Duration::from_secs(2),
        };

        // Initial manual QueueImport + worker checkpoint brings AGY child to Imported with real watermark.
        assert_eq!(
            admin
                .handle(
                    RequestId::new_v7(),
                    child_id,
                    SessionImportAdminAction::QueueImport,
                    2
                )
                .await
                .unwrap(),
            SessionImportAdminOutcome::Queued
        );
        let first_import = worker
            .process_checkpoint(&child_source, import_budget)
            .await
            .unwrap();
        assert_eq!(first_import.records, 1);
        assert!(first_import.completed);

        // Before append: manual QueueImport returns NoDelta.
        assert_eq!(
            admin
                .handle(
                    RequestId::new_v7(),
                    child_id,
                    SessionImportAdminAction::QueueImport,
                    3
                )
                .await
                .unwrap(),
            SessionImportAdminOutcome::NoDelta
        );

        // Append a new line to both transcripts, then call catalog.refresh(&report).
        let line1 = concat!(
            "{\"step_index\":1,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",",
            "\"status\":\"DONE\",\"created_at\":\"2026-12-08T09:01:00Z\",\"content\":\"next\"}\n"
        );
        for tx in [&child_tx, &closed_tx] {
            let mut f = fs::OpenOptions::new().append(true).open(tx).unwrap();
            f.write_all(line1.as_bytes()).unwrap();
            f.flush().unwrap();
        }
        catalog.refresh(&report).await.unwrap();

        // AGY child file_size updated, body_state remains Imported, 0 jobs queued.
        let after_refresh = writer
            .session_import_context(&child_source)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            after_refresh.current.metadata.file_size,
            child_id_meta.size + line1.len() as u64
        );
        assert_eq!(after_refresh.current.body_state, SessionBodyState::Imported);
        assert!(after_refresh.job.is_none());

        // Manual QueueImport succeeds for AGY child (prospective_origin == None, Ambiguous + Indexed + read_restrictions)
        // and worker imports only the newly appended bytes beyond the durable watermark.
        assert_eq!(
            admin
                .handle(
                    RequestId::new_v7(),
                    child_id,
                    SessionImportAdminAction::QueueImport,
                    4
                )
                .await
                .unwrap(),
            SessionImportAdminOutcome::Queued
        );
        let after_queue = writer
            .session_import_context(&child_source)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_queue.current.body_state, SessionBodyState::Queued);
        assert_eq!(
            after_queue.current.metadata.workspace_resolution_kind,
            WorkspaceResolutionKind::Ambiguous
        );
        assert_eq!(
            after_queue.job.as_ref().map(|j| j.state),
            Some(JobStatus::Queued)
        );
        let delta_import = worker
            .process_checkpoint(&child_source, import_budget)
            .await
            .unwrap();
        assert_eq!(delta_import.records, 1);
        assert_eq!(delta_import.bytes, line1.len());
        assert!(delta_import.completed);

        // R3.3: Imported AGY session with prospective_origin.is_some() and Ambiguous scope stays blocked on QueueImport.
        assert_eq!(
            admin
                .handle(
                    RequestId::new_v7(),
                    closed_id,
                    SessionImportAdminAction::QueueImport,
                    5
                )
                .await,
            Err(SessionImportServiceError::Unavailable)
        );

        task.shutdown_and_join().await.unwrap();
        drop(writer);
        let _ = fs::remove_dir_all(&root);
    }
}
