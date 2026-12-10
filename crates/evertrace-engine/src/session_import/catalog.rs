use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use evertrace_capture::{
    ConfinedDirectoryEntry, ConfinedEntryType, ConfinedFileIdentity, ConfinedReadError,
    ConfinedRoot,
};
use evertrace_codex::{
    CodexCapabilities, QualifiedSessionCatalogRoot, SessionCatalogRootKind,
    SessionCatalogRootState, policy::RepositoryTrustState, qualify_requested_session_root,
    source_time::source_timestamp_us,
};
use evertrace_domain::{
    evidence::{SourceInstanceId, SourceRevision},
    ids::{CommandId, RequestId},
};
use evertrace_store::{
    BodyStateReason, CommittedCommand, JournalPayload, MetadataState, ProspectiveSourceOrigin,
    SessionAccessDecision, SessionBodyState, SessionImportContext, SessionImportCurrent,
    SessionImportCurrentView, SessionImportEventKind, SessionMetadata, SourceKind,
    SourceObservationGuard, SourceObservationGuardInput, SourceObservationGuardSelector,
    SourceObservationProgress, SourceObservationRepositorySelector, WorkspaceResolutionKind,
    repository::RepositoryCurrentView,
};
use tokio::sync::{Mutex, OwnedMutexGuard};
#[cfg(test)]
use tokio::sync::{Semaphore, mpsc};

use crate::{WriterActorError, WriterHandle};

use super::{
    AGY_SOURCE_FORMAT, CatalogedSession, PI_SOURCE_FORMAT, SOURCE_FORMAT, SessionCatalogBudget,
    SessionCatalogError, SessionImportServiceError,
    access::source_header_current,
    admin::{
        append_queued_import_jobs, command, distinct_updated_sessions, fail_terminal_session_jobs,
        metadata_events, metadata_events_internal, payloads_replaced_source,
    },
    format::{
        AgyRootCheckResult, agy_config_dir_for_brain_root, identity_mtime_us, load_agy_summaries,
        map_read, map_root, parse_transcript_path, read_normalized_session_header,
        require_directory_component, safe_pending_session_ancestor, session_root_kind_for_format,
        session_source_fingerprint, session_source_revision, source_ids_from_relative,
        verify_agy_not_child_session,
    },
    map_writer, now_us,
    tail_probe::{
        MAX_LIVE_TAIL_PROBES, NewlineProbeCache, TailProbeKind,
        fill_prospective_record_start_with_identity, is_active_prospective_session,
        should_queue_live_append_with_identity,
    },
    workspace::{
        RepositoryDiscoveryContext, RepositoryDiscoverySourceObservation,
        apply_native_workspace_resolution, carry_forward_agy_workspace, discover_source_repository,
        reconcile_same_revision_agy_metadata, resolve_agy_workspace, resolve_workspace,
        resolve_worktree_by_path, retain_read_restrictions, workspace_location,
        workspace_resolution_inputs_agree,
    },
};

const MAX_PENDING_FRESH_SESSIONS: usize = 64;
const MAX_CACHED_WORKSPACE_LOCATIONS: usize = 256;
pub(super) const PENDING_FRESH_TTL: Duration = Duration::from_secs(600);

#[derive(Clone)]
pub struct SessionCatalogService {
    writer: WriterHandle,
    effective_config_hash: [u8; 32],
    session_import_config: evertrace_domain::config::SessionImportConfig,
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
pub(super) struct ObservationCommitSeam {
    pub(super) prepared: mpsc::UnboundedSender<u64>,
    pub(super) release: Arc<Semaphore>,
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

#[derive(Clone, Debug)]
pub(super) struct PendingFreshSession {
    cwd: String,
    has_parent_session: bool,
    pub(super) registered_at: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PathStatStamp {
    dev: u64,
    ino: u64,
    mode: u32,
    ctime: i64,
    ctime_nsec: i64,
    mtime: i64,
    mtime_nsec: i64,
}

impl PathStatStamp {
    fn from_path(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).ok()?;
        Some(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.mode(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        })
    }
}

#[derive(Clone, Debug)]
pub(super) struct CachedWorkspaceLocation {
    location: crate::repository::WorkspaceGitLocation,
    hint_stamp: Option<PathStatStamp>,
    git_dir_stamp: Option<PathStatStamp>,
    last_refresh_gen: u64,
}

#[derive(Clone)]
pub(super) struct CatalogCursor {
    roots: BTreeMap<(SessionCatalogRootKind, PathBuf), RootCatalogCursor>,
    live_after: Option<String>,
    missing_after: Option<String>,
    pub(super) pending_fresh:
        BTreeMap<(SessionCatalogRootKind, String, String), PendingFreshSession>,
    pub(super) live_tail_probes: NewlineProbeCache<(String, TailProbeKind)>,
    pub(super) workspace_locations: BTreeMap<String, CachedWorkspaceLocation>,
    workspace_refresh_gen: u64,
    pub(super) pi_header_parents: BTreeMap<String, (String, bool)>,
}

impl Default for CatalogCursor {
    fn default() -> Self {
        Self {
            roots: BTreeMap::new(),
            live_after: None,
            missing_after: None,
            pending_fresh: BTreeMap::new(),
            live_tail_probes: NewlineProbeCache::new(MAX_LIVE_TAIL_PROBES),
            workspace_locations: BTreeMap::new(),
            workspace_refresh_gen: 0,
            pi_header_parents: BTreeMap::new(),
        }
    }
}

impl CatalogCursor {
    fn prune_expired_fresh(&mut self) -> Instant {
        let now = Instant::now();
        self.pending_fresh.retain(|_, entry| {
            now.saturating_duration_since(entry.registered_at) < PENDING_FRESH_TTL
        });
        now
    }

    pub(super) fn register_fresh(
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

    pub(super) fn is_pending_fresh_child(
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

    #[cfg(test)]
    pub(super) fn has_matching_fresh(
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

    pub(super) fn remove_fresh(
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

    pub(super) fn agy_fresh_cwds(&mut self) -> BTreeMap<String, String> {
        self.prune_expired_fresh();
        self.pending_fresh
            .iter()
            .filter_map(|((kind, _, transcript_path), entry)| {
                (*kind == SessionCatalogRootKind::AgySessions)
                    .then(|| (transcript_path.clone(), entry.cwd.clone()))
            })
            .collect()
    }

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

    pub(super) fn invalidate_all(&mut self) {
        for cursor in self.roots.values_mut() {
            cursor.invalidate();
        }
        self.live_tail_probes.clear();
    }

    pub(super) fn clear_source_tail_probes(&mut self, source_key: &str) {
        self.live_tail_probes
            .remove(&(source_key.to_owned(), TailProbeKind::ProspectiveStart));
        self.live_tail_probes
            .remove(&(source_key.to_owned(), TailProbeKind::LiveAppend));
    }
}

#[derive(Clone, Default)]
pub(super) struct RootCatalogCursor {
    pub(super) after: Option<String>,
    round_root: Option<(u64, u64)>,
    recovery: BTreeMap<String, SourceObservation>,
    recovery_after: Option<String>,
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

    pub(super) fn invalidate(&mut self) {
        self.recovery.clear();
        self.round_root = None;
    }
}

impl SessionCatalogService {
    pub fn for_config(&self, config: &evertrace_domain::config::EffectiveConfig) -> Self {
        let mut operation = self.clone();
        operation.effective_config_hash = config.hash();
        operation.session_import_config = config.config().session_import.clone();
        operation
    }

    pub fn new(writer: WriterHandle, effective_config_hash: [u8; 32]) -> Self {
        Self {
            writer,
            effective_config_hash,
            session_import_config: evertrace_domain::config::SessionImportConfig::default(),
            cursor: Arc::new(Mutex::new(CatalogCursor::default())),
            #[cfg(test)]
            observation_commit_seam: None,
        }
    }

    #[cfg(test)]
    pub(super) fn with_observation_commit_seam(mut self, seam: ObservationCommitSeam) -> Self {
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
        match std::fs::symlink_metadata(&canonical_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Ok(false),
        }
        if !safe_pending_session_ancestor(&canonical_path) {
            return Err(SessionImportServiceError::Unavailable);
        }
        if !self.session_import_config.allows_auto_track(Some(cwd)) {
            return Ok(false);
        }
        let location = crate::repository::workspace_git_location(Path::new(cwd), deadline)
            .map_err(|_| SessionImportServiceError::Unavailable)?;
        let host_untrusted = location.as_ref().is_some_and(|location| {
            crate::repository::read_report_path_trust_before(
                report,
                location.worktree_path.to_str(),
                deadline,
            )
            .state
                == RepositoryTrustState::Untrusted
        });
        if host_untrusted {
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
        let mut page = CatalogPage::open(
            report,
            root_kind,
            qualified.path().to_path_buf(),
            agy_fresh_cwds,
            budget,
        )
        .map_err(|_| SessionImportServiceError::Unavailable)?;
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
        let source_instance_id = SourceInstanceId::parse(item.source_instance_id.clone())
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
            let source = SourceInstanceId::parse(current.source_instance().to_owned())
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
        let effective_has_parent = item.has_parent_session
            || hint_has_parent_session
            || permit
                ._cursor
                .is_pending_fresh_child(root_kind, session_id, &canonical_transcript);
        let is_subagent = metadata.is_subagent
            || (root_kind == SessionCatalogRootKind::AgySessions && effective_has_parent);
        let policy_allows = self
            .session_import_config
            .allows_auto_track(metadata.workspace_hint.as_deref());
        let host_untrusted = location.as_ref().is_some_and(|location| {
            crate::repository::read_report_path_trust_before(
                report,
                location.worktree_path.to_str(),
                deadline,
            )
            .state
                == RepositoryTrustState::Untrusted
        });
        if !policy_allows || host_untrusted || is_subagent {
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
        let Some(location) = location else {
            if metadata.workspace_hint.is_none() {
                return self
                    .observe_source_metadata(request_id, &item, None, deadline, budget.max_entries)
                    .await;
            }
            if root_kind == SessionCatalogRootKind::AgySessions {
                ensure_agy_root_session(qualified.path(), session_id, deadline).await?;
            }
            metadata.workspace_resolution_kind = WorkspaceResolutionKind::NonRepository;
            metadata.resolved_repository_instance_id = None;
            metadata.resolved_worktree_instance_id = None;
            metadata.repository_read_restrictions = Some(Vec::new());
            metadata.prospective_origin = Some(ProspectiveSourceOrigin {
                snapshot_ref: None,
                observed_end: 0,
                record_start: Some(0),
                closed: false,
            });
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
            let occurred_at_us = now_us().map_err(|_| SessionImportServiceError::Corrupt)?;
            let mut payloads = Vec::new();
            metadata_events(
                old.as_ref(),
                item.session_id.clone(),
                Some(item.source_instance_id.clone()),
                metadata,
                occurred_at_us,
                &mut payloads,
            )?;
            let cmd = command(
                request_id,
                &item.session_id,
                occurred_at_us,
                self.effective_config_hash,
                SourceKind::System,
                payloads,
            )?;
            tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.writer
                    .commit_if_frontier(cmd, occurred_at_us, frontier),
            )
            .await
            .map_err(|_| SessionImportServiceError::Unavailable)?
            .map_err(map_writer)?;
            permit
                ._cursor
                .remove_fresh(root_kind, session_id, &canonical_transcript);
            return Ok(true);
        };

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
            == RepositoryTrustState::Untrusted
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
        metadata.file_mtime_us =
            identity_mtime_us(identity).map_err(|_| SessionImportServiceError::Unavailable)?;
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
        metadata.prospective_origin = Some(ProspectiveSourceOrigin {
            snapshot_ref: Some(snapshot.worktree_snapshot_id),
            observed_end: 0,
            record_start: Some(0),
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
            == RepositoryTrustState::Untrusted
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
        if let Some((brain_root, conversation_id)) = agy_root_check {
            ensure_agy_root_session(&brain_root, &conversation_id, deadline).await?;
        }
        tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.writer
                .commit_source_observation(command, occurred_at_us, guard),
        )
        .await
        .map_err(|_| SessionImportServiceError::Unavailable)?
        .map_err(map_writer)?;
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
        if context.current.session_id != session_id
            || Path::new(&context.current.metadata.source_path) != relative
        {
            return Ok(false);
        }
        if context.current.access_decision == Some(SessionAccessDecision::Revoked)
            || context.current.metadata.is_subagent
            || !self
                .session_import_config
                .allows_auto_track(context.current.metadata.workspace_hint.as_deref())
        {
            return Ok(true);
        }
        Ok(context.current.metadata.prospective_origin.is_some()
            && source_header_current(
                report,
                &context.current,
                deadline.min(Instant::now() + Duration::from_millis(250)),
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
            let root_after = next_cursor.root_mut(root_kind, &path).after.clone();
            let Ok(mut page) = catalog_sessions_after_with_current(
                report,
                root_kind,
                &path,
                &repositories,
                &agy_fresh_cwds,
                Some(&current),
                Some(&mut next_cursor.pi_header_parents),
                SessionCatalogBudget {
                    max_entries: 4096,
                    max_metadata_bytes: 4 * 1024 * 1024,
                    deadline: Instant::now() + Duration::from_millis(250),
                },
                root_after.as_deref(),
                64,
            ) else {
                cursor.invalidate_root(root_kind, &path);
                next_cursor.invalidate_root(root_kind, &path);
                any_unavailable = true;
                continue;
            };
            let root_cursor = next_cursor.root_mut(root_kind, &path);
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
        let preflight_deadline = Instant::now() + Duration::from_millis(250);
        next_cursor.workspace_refresh_gen = next_cursor.workspace_refresh_gen.wrapping_add(1);
        let refresh_gen = next_cursor.workspace_refresh_gen;
        for (root_key, source_key, mut item) in updates {
            let page = pages
                .get(&root_key)
                .ok_or(SessionImportServiceError::Unavailable)?;
            let probed_identity = page.identities.get(&item.metadata.source_path).copied();
            let old = current.sessions.get(&source_key);
            if let Some(old) = old
                && old
                    .metadata
                    .prospective_origin
                    .as_ref()
                    .is_none_or(|origin| {
                        origin.closed
                            || (old.metadata.source_format != AGY_SOURCE_FORMAT
                                && origin.record_start == Some(0)
                                && old.body_state == SessionBodyState::Imported)
                    })
                && (old.metadata.prospective_origin.is_none()
                    || (old.metadata.workspace_resolution_kind
                        == WorkspaceResolutionKind::Repository
                        && old.metadata.metadata_state == MetadataState::Indexed))
                && old.metadata.source_revision == item.metadata.source_revision
                && old.metadata.file_size == item.metadata.file_size
                && old.metadata.file_mtime_us == item.metadata.file_mtime_us
                && old.metadata.source_fingerprint == item.metadata.source_fingerprint
                && old.metadata.workspace_hint == item.metadata.workspace_hint
                && old.metadata.workspace_resolution_kind == item.metadata.workspace_resolution_kind
                && old.metadata.resolved_repository_instance_id
                    == item.metadata.resolved_repository_instance_id
                && old.metadata.resolved_worktree_instance_id
                    == item.metadata.resolved_worktree_instance_id
                && old.metadata.metadata_state == item.metadata.metadata_state
                && old.metadata.title == item.metadata.title
                && old.metadata.is_subagent == item.metadata.is_subagent
                && old.metadata.source_missing == item.metadata.source_missing
                && old.metadata.parser_version == item.metadata.parser_version
            {
                let location = cached_workspace_location(
                    &mut next_cursor.workspace_locations,
                    refresh_gen,
                    &item.metadata,
                    preflight_deadline,
                );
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
                item.metadata.prospective_origin = old.metadata.prospective_origin.clone();
                retain_read_restrictions(
                    &mut item.metadata,
                    Some(&old.metadata),
                    &repositories,
                    location.as_ref(),
                )?;
                if old.metadata == item.metadata {
                    continue;
                }
            }
            let mut agy_authority_ok = true;
            if let Some(old) = old {
                if old.metadata.source_revision == item.metadata.source_revision {
                    let Ok(authority_ok) = reconcile_same_revision_item(
                        &page.root,
                        &source_key,
                        old,
                        &mut item,
                        probed_identity,
                        &repositories,
                        report,
                        &self.session_import_config,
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
            let location = cached_workspace_location(
                &mut next_cursor.workspace_locations,
                refresh_gen,
                &item.metadata,
                preflight_deadline,
            );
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
            let needs_existing_context = |old: &SessionImportCurrent| {
                agy_authority_ok
                    && old.metadata.source_revision == item.metadata.source_revision
                    && old
                        .metadata
                        .prospective_origin
                        .as_ref()
                        .is_some_and(|origin| !origin.closed)
            };
            let existing_context = if let Some(old) = old.filter(|old| needs_existing_context(old))
            {
                self.writer
                    .session_import_context(&old.source_key())
                    .await
                    .map_err(map_writer)?
            } else {
                None
            };
            emit_reconciled_item_events(
                &page.root,
                &source_key,
                old,
                item,
                probed_identity,
                existing_context.as_ref(),
                agy_authority_ok,
                &mut next_cursor,
                occurred_at_us,
                preflight_deadline,
                &mut payloads,
            )?;
        }
        any_has_more |= collect_missing_source_events(
            report,
            &pages,
            &current,
            &seen_keys,
            &mut next_cursor.missing_after,
            occurred_at_us,
            preflight_deadline,
            &mut payloads,
        );
        if payloads.is_empty() {
            *cursor = next_cursor;
            return if any_page_unavailable || (any_unavailable && healthy_roots == 0) {
                Err(SessionImportServiceError::Unavailable)
            } else {
                Ok(usize::from(any_has_more))
            };
        }
        fail_terminal_session_jobs(&self.writer, &mut payloads, true, false).await?;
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
        let deadline = Instant::now() + Duration::from_millis(250);
        let qualified_roots: Vec<(SessionCatalogRootKind, QualifiedSessionCatalogRoot)> = report
            .session_catalog_roots()
            .iter()
            .filter(|root| root.state == SessionCatalogRootState::Ready)
            .filter_map(|root| {
                let root_path = root.canonical_absolute_path.as_deref()?;
                let qualified =
                    qualify_requested_session_root(report, root.root_kind, Path::new(root_path))
                        .ok()?;
                Some((root.root_kind, qualified))
            })
            .collect();
        if qualified_roots.is_empty() {
            return Err(SessionImportServiceError::Unavailable);
        }
        let ready_kinds = qualified_roots
            .iter()
            .map(|(kind, _)| *kind)
            .collect::<Vec<_>>();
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
        if selected.is_empty() {
            return Ok(0);
        }
        let needed_kinds = selected
            .iter()
            .filter_map(|(_, old)| session_root_kind_for_format(&old.metadata.source_format))
            .collect::<BTreeSet<_>>();
        let mut pages: Vec<(
            SessionCatalogRootKind,
            QualifiedSessionCatalogRoot,
            CatalogPage,
        )> = Vec::new();
        let agy_fresh_cwds = cursor.agy_fresh_cwds();
        for (root_kind, qualified) in qualified_roots {
            if !needed_kinds.contains(&root_kind) {
                continue;
            }
            let Ok(page) = CatalogPage::open(
                report,
                root_kind,
                qualified.path().to_path_buf(),
                agy_fresh_cwds.clone(),
                SessionCatalogBudget {
                    max_entries: 4096,
                    max_metadata_bytes: 4 * 1024 * 1024,
                    deadline,
                },
            ) else {
                continue;
            };
            pages.push((root_kind, qualified, page));
        }
        if pages.is_empty() {
            return Err(SessionImportServiceError::Unavailable);
        }
        let mut page_payloads: Vec<Vec<JournalPayload>> = vec![Vec::new(); pages.len()];
        let mut missing_payloads: Vec<(SessionCatalogRootKind, JournalPayload)> = Vec::new();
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
                let kind_roots: Vec<&ConfinedRoot> = pages
                    .iter()
                    .filter(|(page_kind, _, _)| *page_kind == root_kind)
                    .map(|(_, _, page)| &page.root)
                    .collect();
                if root_kind_fully_ready(report, root_kind, kind_roots.len())
                    && source_confirmed_missing(kind_roots, &old.metadata.source_path, deadline)
                {
                    missing_payloads.push((root_kind, source_missing_event(&old, occurred_at_us)));
                }
                continue;
            };
            let page = &mut pages[page_idx].2;
            let probed_identity = page.identities.get(&item.metadata.source_path).copied();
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
                    probed_identity,
                    &catalog.repositories,
                    report,
                    &self.session_import_config,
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
            emit_reconciled_item_events(
                &page.root,
                &source_key,
                Some(&old),
                item,
                probed_identity,
                Some(&context),
                same_revision && agy_authority_ok,
                &mut cursor,
                occurred_at_us,
                deadline,
                &mut page_payloads[page_idx],
            )?;
        }
        let mut payloads = Vec::new();
        let mut any_revalidated_root = false;
        let mut revalidated_kinds: BTreeMap<SessionCatalogRootKind, usize> = BTreeMap::new();
        for (idx, (root_kind, qualified, _)) in pages.iter().enumerate() {
            if qualified.revalidate().is_ok() {
                any_revalidated_root = true;
                *revalidated_kinds.entry(*root_kind).or_default() += 1;
                payloads.append(&mut page_payloads[idx]);
            }
        }
        for (kind, payload) in missing_payloads {
            if root_kind_fully_ready(
                report,
                kind,
                revalidated_kinds.get(&kind).copied().unwrap_or(0),
            ) {
                payloads.push(payload);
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
        fail_terminal_session_jobs(&self.writer, &mut payloads, false, true).await?;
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
}

#[allow(clippy::too_many_arguments)]
fn emit_reconciled_item_events(
    root: &ConfinedRoot,
    source_key: &str,
    old: Option<&SessionImportCurrent>,
    item: CatalogedSession,
    probed_identity: Option<ConfinedFileIdentity>,
    existing_context: Option<&SessionImportContext>,
    allow_live_append: bool,
    cursor: &mut CatalogCursor,
    occurred_at_us: i64,
    deadline: Instant,
    payloads: &mut Vec<JournalPayload>,
) -> Result<(), SessionImportServiceError> {
    let queue_live = allow_live_append
        && old.is_some_and(|old| {
            should_queue_live_append_with_identity(
                root,
                old,
                &item.metadata,
                probed_identity,
                existing_context,
                &mut cursor.live_tail_probes,
                deadline,
            )
        });
    if old.is_some_and(|old| old.metadata == item.metadata) && !queue_live {
        return Ok(());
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
        payloads,
    )?;
    if payloads_replaced_source(&payloads[before_payloads..]) {
        cursor.clear_source_tail_probes(source_key);
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn catalog_codex_sessions(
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

pub(super) struct CatalogPage {
    root_kind: SessionCatalogRootKind,
    root_path: PathBuf,
    agy_config_dir: Option<PathBuf>,
    agy_fresh_cwds: BTreeMap<String, String>,
    pub(super) root: ConfinedRoot,
    pub(super) sessions: Vec<CatalogedSession>,
    pub(super) identities: BTreeMap<String, ConfinedFileIdentity>,
    pub(super) last_scanned: Option<String>,
    pub(super) has_more: bool,
    pub(super) unavailable: bool,
    remaining: SessionCatalogBudget,
}

impl CatalogPage {
    fn open(
        report: &CodexCapabilities,
        root_kind: SessionCatalogRootKind,
        root_path: PathBuf,
        agy_fresh_cwds: BTreeMap<String, String>,
        remaining: SessionCatalogBudget,
    ) -> Result<Self, ConfinedReadError> {
        let agy_config_dir = (root_kind == SessionCatalogRootKind::AgySessions)
            .then(|| agy_config_dir_for_brain_root(report, &root_path))
            .flatten();
        let root = ConfinedRoot::open_external_source(&root_path)?;
        Ok(Self {
            root_kind,
            root_path,
            agy_config_dir,
            agy_fresh_cwds: if root_kind == SessionCatalogRootKind::AgySessions {
                agy_fresh_cwds
            } else {
                BTreeMap::new()
            },
            root,
            sessions: Vec::new(),
            identities: BTreeMap::new(),
            last_scanned: None,
            has_more: false,
            unavailable: false,
            remaining,
        })
    }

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
            current_sessions: None,
            pi_header_parents: None,
            agy_project_cache: BTreeMap::new(),
            budget: self.remaining,
            seen_entries: 0,
            read_bytes: 0,
            sessions: Vec::new(),
            identities: BTreeMap::new(),
            after: None,
            max_sessions: 1,
            last_scanned: None,
            has_more: false,
            unavailable: false,
        };
        let mut result = reader.read_header(PathBuf::from(relative), identity);
        self.remaining.max_metadata_bytes -= reader.read_bytes;
        if let Ok(ref mut session) = result {
            if self.root_kind == SessionCatalogRootKind::CodexSessions {
                enrich_codex_titles(std::slice::from_mut(session), &self.root_path);
            }
            self.identities
                .insert(session.metadata.source_path.clone(), identity);
        }
        result.map(Some)
    }
}

#[cfg(test)]
pub(super) fn catalog_codex_sessions_after(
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

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn catalog_sessions_after(
    report: &CodexCapabilities,
    root_kind: SessionCatalogRootKind,
    requested_root: &Path,
    repositories: &RepositoryCurrentView,
    agy_fresh_cwds: &BTreeMap<String, String>,
    budget: SessionCatalogBudget,
    after: Option<&str>,
    max_sessions: usize,
) -> Result<CatalogPage, SessionCatalogError> {
    catalog_sessions_after_with_current(
        report,
        root_kind,
        requested_root,
        repositories,
        agy_fresh_cwds,
        None,
        None,
        budget,
        after,
        max_sessions,
    )
}

#[allow(clippy::too_many_arguments)]
fn catalog_sessions_after_with_current(
    report: &CodexCapabilities,
    root_kind: SessionCatalogRootKind,
    requested_root: &Path,
    repositories: &RepositoryCurrentView,
    agy_fresh_cwds: &BTreeMap<String, String>,
    current_sessions: Option<&SessionImportCurrentView>,
    pi_header_parents: Option<&mut BTreeMap<String, (String, bool)>>,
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
        current_sessions,
        pi_header_parents,
        agy_project_cache: BTreeMap::new(),
        budget,
        seen_entries: 0,
        read_bytes: 0,
        sessions: Vec::new(),
        identities: BTreeMap::new(),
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
        identities,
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
        identities,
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
    current_sessions: Option<&'a SessionImportCurrentView>,
    pi_header_parents: Option<&'a mut BTreeMap<String, (String, bool)>>,
    agy_project_cache: BTreeMap<String, Vec<PathBuf>>,
    budget: SessionCatalogBudget,
    seen_entries: usize,
    read_bytes: usize,
    sessions: Vec<CatalogedSession>,
    identities: BTreeMap<String, ConfinedFileIdentity>,
    after: Option<&'a str>,
    max_sessions: usize,
    last_scanned: Option<String>,
    has_more: bool,
    unavailable: bool,
}

fn cached_workspace_location(
    cache: &mut BTreeMap<String, CachedWorkspaceLocation>,
    refresh_gen: u64,
    metadata: &SessionMetadata,
    deadline: Instant,
) -> Option<crate::repository::WorkspaceGitLocation> {
    let hint = metadata.workspace_hint.as_deref()?;
    if let Some(entry) = cache.get_mut(hint) {
        if entry.last_refresh_gen == refresh_gen {
            return Some(entry.location.clone());
        }
        let hint_path = Path::new(hint);
        let valid = entry.location.worktree_path == hint_path
            && entry.hint_stamp.is_some()
            && PathStatStamp::from_path(hint_path) == entry.hint_stamp
            && PathStatStamp::from_path(&entry.location.git_dir) == entry.git_dir_stamp;
        if valid {
            entry.last_refresh_gen = refresh_gen;
            return Some(entry.location.clone());
        }
    }
    let resolved = workspace_location(metadata, deadline).ok().flatten()?;
    if !cache.contains_key(hint)
        && cache.len() >= MAX_CACHED_WORKSPACE_LOCATIONS
        && let Some(oldest) = cache
            .iter()
            .min_by_key(|(_, entry)| entry.last_refresh_gen)
            .map(|(key, _)| key.clone())
    {
        cache.remove(&oldest);
    }
    let hint_stamp = PathStatStamp::from_path(Path::new(hint));
    let git_dir_stamp = PathStatStamp::from_path(&resolved.git_dir);
    cache.insert(
        hint.to_owned(),
        CachedWorkspaceLocation {
            location: resolved.clone(),
            hint_stamp,
            git_dir_stamp,
            last_refresh_gen: refresh_gen,
        },
    );
    Some(resolved)
}

fn current_catalog_source_by_ids<'a>(
    current: &'a SessionImportCurrentView,
    session_id: &str,
    source_instance_id: &str,
) -> Option<&'a SessionImportCurrent> {
    current
        .sessions
        .get(session_id)
        .filter(|old| {
            session_root_kind_for_format(&old.metadata.source_format)
                .and_then(|kind| {
                    source_ids_from_relative(kind, Path::new(&old.metadata.source_path)).ok()
                })
                .is_some_and(|(_, existing_source_id)| source_instance_id == existing_source_id)
        })
        .or_else(|| current.sessions.get(source_instance_id))
}

fn current_catalog_source<'a>(
    current: &'a SessionImportCurrentView,
    item: &CatalogedSession,
) -> Option<&'a SessionImportCurrent> {
    current_catalog_source_by_ids(current, &item.session_id, &item.source_instance_id)
}

fn compatible_source_observation_replay(
    committed: &CommittedCommand,
    command_id: CommandId,
    session_id: &str,
    source: &SourceInstanceId,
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
                let Some(snapshot_ref) = origin.snapshot_ref else {
                    return false;
                };
                if origin.closed || origin_ref.is_some_and(|snapshot| snapshot != snapshot_ref) {
                    return false;
                }
                origin_ref = Some(snapshot_ref);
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

fn root_kind_fully_ready(
    report: &CodexCapabilities,
    root_kind: SessionCatalogRootKind,
    open_roots: usize,
) -> bool {
    let mut declared = 0usize;
    for root in report
        .session_catalog_roots()
        .iter()
        .filter(|root| root.root_kind == root_kind)
    {
        if root.state != SessionCatalogRootState::Ready {
            return false;
        }
        declared += 1;
    }
    declared > 0 && open_roots == declared
}

fn source_confirmed_missing<'a>(
    roots: impl IntoIterator<Item = &'a ConfinedRoot>,
    source_path: &str,
    deadline: Instant,
) -> bool {
    let relative = Path::new(source_path);
    let mut checked = false;
    for root in roots {
        checked = true;
        if !matches!(root.probe_regular_file(relative, deadline), Ok(None))
            || root.revalidate().is_err()
        {
            return false;
        }
    }
    checked
}

fn source_missing_event(old: &SessionImportCurrent, occurred_at_us: i64) -> JournalPayload {
    let mut metadata = old.metadata.clone();
    metadata.source_missing = true;
    JournalPayload::SessionImportEventRecorded(Box::new(evertrace_store::SessionImportEvent {
        session_id: old.session_id.clone(),
        source_instance_id: old.source_instance_id.clone(),
        revision: old.revision + 1,
        predecessor_revision: Some(old.revision),
        occurred_at_us,
        event: evertrace_store::SessionImportEventKind::MetadataObserved {
            metadata: Box::new(metadata),
        },
    }))
}

#[allow(clippy::too_many_arguments)]
fn collect_missing_source_events(
    report: &CodexCapabilities,
    pages: &BTreeMap<(SessionCatalogRootKind, PathBuf), CatalogPage>,
    current: &SessionImportCurrentView,
    seen_keys: &BTreeMap<String, usize>,
    missing_after: &mut Option<String>,
    occurred_at_us: i64,
    deadline: Instant,
    payloads: &mut Vec<JournalPayload>,
) -> bool {
    let mut healthy_roots: BTreeMap<SessionCatalogRootKind, Vec<&ConfinedRoot>> = BTreeMap::new();
    for ((root_kind, _), page) in pages {
        if !page.unavailable {
            healthy_roots
                .entry(*root_kind)
                .or_default()
                .push(&page.root);
        }
    }
    healthy_roots.retain(|kind, roots| root_kind_fully_ready(report, *kind, roots.len()));
    if healthy_roots.is_empty() {
        return false;
    }
    let after = missing_after.clone();
    let eligible = current.sessions.iter().filter_map(|(key, old)| {
        if old.metadata.source_missing || seen_keys.contains_key(key) {
            return None;
        }
        let roots = session_root_kind_for_format(&old.metadata.source_format)
            .and_then(|kind| healthy_roots.get(&kind))?;
        Some((key, old, roots.as_slice()))
    });
    let mut emitted = 0usize;
    for (source_key, old, roots) in eligible
        .clone()
        .filter(|(key, _, _)| after.as_ref().is_none_or(|a| *key > a))
        .chain(eligible.filter(|(key, _, _)| after.as_ref().is_some_and(|a| *key <= a)))
        .take(256)
    {
        if Instant::now() >= deadline || emitted >= 64 {
            return true;
        }
        *missing_after = Some(source_key.clone());
        if source_confirmed_missing(roots.iter().copied(), &old.metadata.source_path, deadline) {
            payloads.push(source_missing_event(old, occurred_at_us));
            emitted += 1;
        }
    }
    false
}

fn unavailable_metadata(metadata: &SessionMetadata) -> SessionMetadata {
    let mut metadata = metadata.clone();
    metadata.source_missing = false;
    metadata.workspace_resolution_kind = WorkspaceResolutionKind::Unavailable;
    metadata.resolved_repository_instance_id = None;
    metadata.resolved_worktree_instance_id = None;
    metadata.metadata_state = MetadataState::Partial;
    metadata
}

pub(super) fn reconcile_catalog_page(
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
                    carry_forward_agy_workspace(&old.metadata, metadata);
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

#[allow(clippy::too_many_arguments)]
fn reconcile_same_revision_item(
    root: &ConfinedRoot,
    source_key: &str,
    old: &SessionImportCurrent,
    item: &mut CatalogedSession,
    probed_identity: Option<ConfinedFileIdentity>,
    repositories: &RepositoryCurrentView,
    report: &CodexCapabilities,
    policy: &evertrace_domain::config::SessionImportConfig,
    active_live_only: bool,
    cursor: &mut CatalogCursor,
    deadline: Instant,
) -> Result<bool, ()> {
    let mut agy_authority_ok = true;
    let mut close_prospective = false;
    if item.metadata.source_format == AGY_SOURCE_FORMAT {
        let outcome =
            reconcile_same_revision_agy_metadata(old, item, repositories, report, policy, deadline)
                .map_err(|_| ())?;
        agy_authority_ok = outcome.authority_ok;
        close_prospective = outcome.close_prospective;
    } else if active_live_only {
        agy_authority_ok = policy.allows_workspace_path(old.metadata.workspace_hint.as_deref());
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
        agy_authority_ok = policy.allows_workspace_path(old.metadata.workspace_hint.as_deref());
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
        fill_prospective_record_start_with_identity(
            root,
            source_key,
            &mut item.metadata,
            probed_identity,
            &mut cursor.live_tail_probes,
            deadline,
        )?;
    }
    Ok(agy_authority_ok)
}

impl CatalogReader<'_> {
    fn walk(&mut self) -> Result<(), SessionCatalogError> {
        match self.root_kind {
            SessionCatalogRootKind::CodexSessions => {
                self.walk_codex()?;
                enrich_codex_titles(&mut self.sessions, self.root_path);
                Ok(())
            }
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
    ) -> Result<Vec<ConfinedDirectoryEntry>, SessionCatalogError> {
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
        let file_mtime_us = identity_mtime_us(identity)?;
        let relative_str = relative.to_string_lossy();
        let expected_format = match self.root_kind {
            SessionCatalogRootKind::CodexSessions => SOURCE_FORMAT,
            SessionCatalogRootKind::PiSessions => PI_SOURCE_FORMAT,
            SessionCatalogRootKind::AgySessions => AGY_SOURCE_FORMAT,
        };
        let fp = session_source_fingerprint(identity).to_string();
        let pi_cached_has_parent = (self.root_kind == SessionCatalogRootKind::PiSessions)
            .then(|| {
                self.pi_header_parents
                    .as_deref()
                    .and_then(|map| map.get(&source_instance_id))
                    .filter(|(cached_fp, _)| cached_fp == &fp)
                    .map(|(_, has_parent)| *has_parent)
            })
            .flatten();
        let cached_header = self.current_sessions.and_then(|current| {
            let old = current_catalog_source_by_ids(current, &session_id, &source_instance_id)?;
            if old.metadata.source_format != expected_format
                || old.metadata.parser_version != evertrace_store::SESSION_METADATA_PARSER_VERSION
                || old.metadata.started_at_us.is_none()
                || old.metadata.source_path != relative_str.as_ref()
                || old.metadata.file_size != identity.size
                || old.metadata.file_mtime_us != file_mtime_us
                || old.metadata.source_fingerprint != fp
            {
                return None;
            }
            let reusable = match self.root_kind {
                SessionCatalogRootKind::AgySessions => true,
                SessionCatalogRootKind::PiSessions => {
                    old.metadata.workspace_hint.is_some() && pi_cached_has_parent.is_some()
                }
                SessionCatalogRootKind::CodexSessions => {
                    old.metadata.workspace_hint.is_some()
                        && match old.metadata.workspace_resolution_kind {
                            WorkspaceResolutionKind::Repository => {
                                old.metadata
                                    .resolved_repository_instance_id
                                    .is_some_and(|id| {
                                        self.repositories.repositories.contains_key(&id)
                                    })
                                    && old.metadata.resolved_worktree_instance_id.is_some_and(
                                        |id| self.repositories.worktrees.contains_key(&id),
                                    )
                            }
                            WorkspaceResolutionKind::Ambiguous => {
                                !has_matching_snapshot_for_source(
                                    self.repositories,
                                    &source_instance_id,
                                    old.metadata.started_at_us,
                                )
                            }
                            WorkspaceResolutionKind::Unavailable
                            | WorkspaceResolutionKind::NonRepository => false,
                        }
                }
            };
            reusable.then(|| old)
        });
        let (
            fingerprint_str,
            started_at_us,
            header_originator,
            header_model_provider,
            header_cwd,
            header_git,
            header_has_parent,
            header_title,
            header_is_subagent,
            cached_codex_resolution,
        ) = if let Some(old) = cached_header {
            let codex_res = (self.root_kind == SessionCatalogRootKind::CodexSessions).then_some((
                old.metadata.workspace_resolution_kind,
                old.metadata.resolved_repository_instance_id,
                old.metadata.resolved_worktree_instance_id,
            ));
            (
                fp,
                old.metadata.started_at_us,
                old.metadata.host.clone(),
                old.metadata.model_profile.clone(),
                old.metadata.workspace_hint.clone(),
                evertrace_codex::session_import::SessionGit::default(),
                pi_cached_has_parent.unwrap_or(false),
                old.metadata.title.clone(),
                old.metadata.is_subagent,
                codex_res,
            )
        } else {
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
            if self.root_kind == SessionCatalogRootKind::PiSessions
                && let Some(cache) = self.pi_header_parents.as_deref_mut()
            {
                if !cache.contains_key(&source_instance_id) && cache.len() >= 512 {
                    cache.pop_first();
                }
                cache.insert(
                    source_instance_id.clone(),
                    (fp.clone(), header.has_parent_session),
                );
            }
            let started_at_us = source_timestamp_us(&header.timestamp);
            let is_subagent = header.is_subagent
                || (self.root_kind == SessionCatalogRootKind::PiSessions
                    && pi_parent_session_is_subagent(
                        self.root_path,
                        &relative,
                        header.parent_session.as_deref(),
                    ));
            (
                fp,
                started_at_us,
                header.originator,
                header.model_provider,
                header.cwd,
                header.git,
                header.has_parent_session,
                header.title,
                is_subagent,
                None,
            )
        };
        let (
            source_format,
            has_parent_session,
            title,
            is_subagent,
            workspace_hint,
            resolution,
            repository_id,
            worktree_id,
            repository_read_restrictions,
            metadata_state,
        ) = match self.root_kind {
            SessionCatalogRootKind::CodexSessions => {
                let workspace = header_cwd.as_deref();
                let (resolution, repository_id, worktree_id) = match cached_codex_resolution {
                    Some(cached) => cached,
                    None => resolve_workspace(
                        workspace,
                        &header_git,
                        started_at_us.map(|time| (source_instance_id.as_str(), time)),
                        self.repositories,
                    )?,
                };
                (
                    SOURCE_FORMAT,
                    header_has_parent,
                    header_title,
                    header_is_subagent,
                    workspace.map(ToOwned::to_owned),
                    resolution,
                    repository_id,
                    worktree_id,
                    None,
                    MetadataState::Indexed,
                )
            }
            SessionCatalogRootKind::PiSessions => {
                let workspace = header_cwd.as_deref();
                let (resolution, repository_id, worktree_id) =
                    resolve_worktree_by_path(workspace, self.repositories);
                (
                    PI_SOURCE_FORMAT,
                    header_has_parent,
                    header_title,
                    header_is_subagent,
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
                let agy_title = agy_summary
                    .and_then(|item| item.resolved_title.as_deref())
                    .and_then(evertrace_capture::sanitize_metadata_title);
                let mut paths = agy_summary
                    .map(|item| {
                        evertrace_agy::session_import::resolve_summary_workspace_paths_cached(
                            item,
                            self.agy_config_dir,
                            &mut self.agy_project_cache,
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
                let metadata_state = resolved.metadata_state;
                let restrictions = (!resolved.candidate_repository_ids.is_empty())
                    .then_some(resolved.candidate_repository_ids);
                (
                    AGY_SOURCE_FORMAT,
                    has_parent_session,
                    agy_title,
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
        let source_revision =
            session_source_revision(identity).map_err(|_| SessionCatalogError::Unsupported)?;
        let source_path = relative_str.into_owned();
        self.identities.insert(source_path.clone(), identity);
        Ok(CatalogedSession {
            source_instance_id,
            session_id,
            has_parent_session,
            metadata: SessionMetadata {
                source_path,
                source_format: source_format.into(),
                started_at_us,
                ended_at_us: None,
                host: header_originator,
                model_profile: header_model_provider,
                title,
                is_subagent,
                source_missing: false,
                workspace_hint,
                repository_hint: None,
                worktree_hint: None,
                workspace_resolution_kind: resolution,
                resolved_repository_instance_id: repository_id,
                resolved_worktree_instance_id: worktree_id,
                repository_read_restrictions,
                prospective_origin: None,
                file_size: identity.size,
                file_mtime_us,
                source_fingerprint: fingerprint_str,
                source_revision,
                parser_version: evertrace_store::SESSION_METADATA_PARSER_VERSION,
                metadata_state,
            },
        })
    }
}

fn enrich_codex_titles(sessions: &mut [CatalogedSession], sessions_root: &Path) {
    if sessions.is_empty() {
        return;
    }
    let ids: Vec<&str> = sessions.iter().map(|s| s.session_id.as_str()).collect();
    let titles = evertrace_codex::session_import::fetch_codex_thread_titles(sessions_root, &ids);
    for session in sessions {
        if let Some(info) = titles.get(&session.session_id) {
            if info.is_subagent {
                session.metadata.is_subagent = true;
            }
            if let Some(title) = info
                .title
                .as_deref()
                .and_then(evertrace_capture::sanitize_metadata_title)
            {
                session.metadata.title = Some(title);
            }
        }
    }
}

fn has_matching_snapshot_for_source(
    repositories: &RepositoryCurrentView,
    source_instance_id: &str,
    started_at_us: Option<i64>,
) -> bool {
    let Some(at) = started_at_us else {
        return false;
    };
    repositories.snapshots.values().any(|snapshot| {
        snapshot.captured_at_us == at
            && snapshot
                .evidence_refs
                .iter()
                .any(|reference| reference == source_instance_id)
    })
}

pub(super) fn pi_parent_session_is_subagent(
    root_path: &Path,
    relative: &Path,
    parent_session: Option<&str>,
) -> bool {
    let Some(parent_dir) = parent_session.and_then(|path| Path::new(path).parent()) else {
        return false;
    };
    root_path
        .join(relative)
        .parent()
        .is_some_and(|session_dir| session_dir != parent_dir)
}

async fn ensure_agy_root_session(
    brain_root: &Path,
    session_id: &str,
    deadline: Instant,
) -> Result<(), SessionImportServiceError> {
    loop {
        if Instant::now() >= deadline {
            return Err(SessionImportServiceError::Unavailable);
        }
        let brain = brain_root.to_path_buf();
        let cid = session_id.to_owned();
        let check = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            tokio::task::spawn_blocking(move || verify_agy_not_child_session(&brain, &cid)),
        )
        .await
        .map_err(|_| SessionImportServiceError::Unavailable)?
        .map_err(|_| SessionImportServiceError::Unavailable)?;
        match check {
            AgyRootCheckResult::Root => return Ok(()),
            AgyRootCheckResult::Child => return Err(SessionImportServiceError::StaleFrontier),
            AgyRootCheckResult::ReadError => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(SessionImportServiceError::Unavailable);
                }
                tokio::time::sleep(Duration::from_millis(15).min(remaining)).await;
            }
        }
    }
}
