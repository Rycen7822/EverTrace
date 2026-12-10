use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::{Arc, MutexGuard},
    time::Instant,
};

use fs2::FileExt;

use crate::{
    command::{
        CommitOutcome, JournalCommand, JournalPayload, StoreError, is_recall_retirement,
        prepare_command,
    },
    connection::StoreReadHandle,
    journal::{replay_outcome, rows_for_append, validate_complete_command},
    objects::ObjectRow,
    projections::{
        CurrentFacts, ProjectionSnapshot, ReconciliationArtifactDescriptor,
        ReconciliationArtifactFrontier, ReconciliationFrontier, StoreState,
    },
    sqlite_state::{
        AtomicProjectionDelta, IncrementalProjectionDelta, SqliteHandle, SqliteStamp, SqliteState,
    },
};

/// Existing native handles only: no replay, projection repair, or content verification.
pub struct NativeDiagnosticSummary {
    pub jobs_queued: u64,
    pub jobs_queued_primary: u64,
    pub jobs_queued_normalization: u64,
    pub jobs_leased_until_us: Vec<Option<i64>>,
    pub jobs_failed_history: u64,
    pub backup_create_completed: u64,
    pub backup_verify_completed: u64,
    pub latest_backup_create_job_id: Option<evertrace_domain::ids::JobId>,
    pub purge_current_count: u64,
    pub object_deletion_current_count: u64,
    pub derivation_run_usage: Vec<(i64, evertrace_domain::semantic::DerivationQuotaUsage)>,
}

pub struct NativeDiagnostics {
    pub tables: [NativeDiagnosticTable; 4],
    pub fts_index_present: Option<bool>,
    pub objects: Option<ProjectionSnapshot>,
    pub objects_data_row_count: Option<u64>,
    pub summary: Option<NativeDiagnosticSummary>,
}

pub struct NativeDiagnosticTable {
    pub schema_matches: Option<bool>,
    pub version: Option<u64>,
    pub checkpoint: Option<u64>,
}

pub(crate) struct GcAuthority {
    references: std::collections::BTreeSet<String>,
    backup_root: Option<evertrace_capture::confined_read::ConfinedRoot>,
    backup_names: Vec<String>,
    backups: Vec<crate::backup::BackupVerification>,
}

impl GcAuthority {
    pub(crate) fn revalidate(&self, data_dir: &Path) -> Result<(), StoreError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        let mut remaining = 100_000;
        let path = data_dir.join("backups");
        if let Some(root) = &self.backup_root {
            root.revalidate_stable()
                .map_err(|_| StoreError::StoreCorrupt)?;
            let names = root
                .list_directory(None, 64, deadline)
                .map_err(|_| StoreError::StoreCorrupt)?
                .into_iter()
                .map(|entry| entry.name)
                .collect::<Vec<_>>();
            if names != self.backup_names {
                return Err(StoreError::StoreCorrupt);
            }
            for backup in &self.backups {
                backup
                    .revalidate_gc_inputs(deadline, &mut remaining)
                    .map_err(|_| StoreError::StoreCorrupt)?;
            }
            root.revalidate_stable()
                .map_err(|_| StoreError::StoreCorrupt)?;
        } else if !matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
        {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedCommand {
    pub command_id: evertrace_domain::ids::CommandId,
    pub first_causation_id: Option<String>,
    pub event_ids: Vec<String>,
    pub payloads: Vec<JournalPayload>,
}

/// A named, request-local selection for ordinary MCP Search.  It carries only
/// the control and exact dependency rows consumed by that request; it is not a
/// partial `ProjectionSnapshot` and cannot be reused after the call returns.
#[derive(Debug)]
pub struct NormalSearchReadContext {
    pub frontier: u64,
    pub scope: crate::projections::ScopeCurrentContext,
    pub rows: Vec<ObjectRow>,
}

/// Candidate identifiers and the concrete scope needed to expand the finite
/// route closure for a normal Search request.
#[derive(Clone, Debug)]
pub struct NormalSearchCandidateRequest {
    pub identifiers: Vec<String>,
    pub task_id: Option<evertrace_domain::ids::TaskId>,
    pub repository_id: Option<evertrace_domain::ids::RepositoryId>,
    pub worktree_id: Option<evertrace_domain::ids::WorktreeId>,
    pub include_procedure_route: bool,
    /// A selected candidate is backed by an admission-derived family whose
    /// exact row is not addressable without its existing reducer.  Ordinary
    /// evidence and directly-addressable object candidates leave this false,
    /// so their finite verification never rebuilds unrelated derived rows.
    pub include_derived_candidate_rows: bool,
}

/// A transient replay read bound, not a persistent journal index.
pub const MAX_COMMITTED_COMMAND_READ: usize = 64;

const NORMAL_SEARCH_CLOSURE_ROUNDS: usize = 8;

pub(crate) fn normal_search_validate_candidate_request(
    candidate: &NormalSearchCandidateRequest,
) -> Result<(), StoreError> {
    if candidate.identifiers.is_empty()
        || candidate.identifiers.len() > 65
        || candidate.identifiers.iter().any(|value| value.is_empty())
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

pub(crate) fn normal_search_dedup_rows(rows: &mut Vec<ObjectRow>) -> Result<(), StoreError> {
    let mut by_id = BTreeMap::new();
    for row in std::mem::take(rows) {
        if let Some(previous) = by_id.get(&row.row_id) {
            if previous != &row {
                return Err(StoreError::StoreCorrupt);
            }
        } else {
            by_id.insert(row.row_id.clone(), row);
        }
    }
    *rows = by_id.into_values().collect();
    Ok(())
}

fn normal_search_has_reference(rows: &[ObjectRow], reference: &str) -> bool {
    rows.iter().any(|row| {
        row.row_id == reference
            || row.object_id.as_deref() == Some(reference)
            || row.current_revision_id.as_deref() == Some(reference)
    })
}

fn normal_search_proposal_references(rows: &[ObjectRow]) -> Result<BTreeSet<String>, StoreError> {
    let mut references = BTreeSet::new();
    for row in rows
        .iter()
        .filter(|row| row.object_kind.as_deref() == Some("revision_proposal_revision"))
    {
        let JournalPayload::RevisionProposalRecorded(proposal) = serde_json::from_str(
            row.payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?,
        )
        .map_err(|_| StoreError::StoreCorrupt)?
        else {
            return Err(StoreError::StoreCorrupt);
        };
        references.extend(proposal.source_cohort_refs.iter().cloned());
        references.extend(proposal.evidence_refs.iter().cloned());
        if let evertrace_domain::semantic::ProposalPayload::Procedure(payload) = &proposal.payload
            && let Some(draft) = payload.draft()
        {
            references.extend(draft.evidence_refs.iter().cloned());
        }
    }
    Ok(references)
}

pub(crate) fn normal_search_permission_scope_references(
    rows: &[ObjectRow],
    candidate: Option<&NormalSearchCandidateRequest>,
) -> BTreeSet<String> {
    let identifiers = candidate
        .map(|candidate| candidate.identifiers.iter().collect::<BTreeSet<_>>())
        .unwrap_or_default();
    rows.iter()
        .filter(|row| {
            matches!(
                row.object_kind.as_deref(),
                Some(
                    "source_receipt"
                        | "source_observation"
                        | "evidence_surface"
                        | "semantic_digest"
                        | "revision_proposal_revision"
                )
            ) || identifiers.contains(&row.row_id)
                || row
                    .object_id
                    .as_ref()
                    .is_some_and(|id| identifiers.contains(id))
                || row
                    .current_revision_id
                    .as_ref()
                    .is_some_and(|id| identifiers.contains(id))
        })
        .flat_map(|row| [row.task_id.as_deref(), row.worktree_id.as_deref()])
        .flatten()
        .map(str::to_owned)
        .collect()
}

fn normal_search_linked_references(
    rows: &[ObjectRow],
    include_route: bool,
    candidate_identifiers: Option<&BTreeSet<String>>,
) -> Result<BTreeSet<String>, StoreError> {
    let mut references = normal_search_proposal_references(rows)?;
    for row in rows {
        if candidate_identifiers.is_some_and(|identifiers| {
            identifiers.contains(&row.row_id)
                || row
                    .object_id
                    .as_ref()
                    .is_some_and(|id| identifiers.contains(id))
                || row
                    .current_revision_id
                    .as_ref()
                    .is_some_and(|id| identifiers.contains(id))
        }) && let Some(object_id) = &row.object_id
        {
            references.insert(object_id.clone());
        }
        let Some(payload) = row.payload_json.as_deref() else {
            continue;
        };
        let payload: JournalPayload =
            serde_json::from_str(payload).map_err(|_| StoreError::StoreCorrupt)?;
        match payload {
            JournalPayload::SourceObservationRecorded(value) => {
                references.insert(value.source_receipt_ref.to_string());
            }
            JournalPayload::EvidenceSurfaceRecorded(value) => {
                references.insert(value.source_observation_revision_ref.to_string());
            }
            JournalPayload::SemanticDigestRecorded(value) => {
                references.extend(value.selected_direct_refs.iter().cloned());
                if let Some(episode_id) = value.episode_id {
                    references.insert(episode_id.to_string());
                }
            }
            JournalPayload::WorkEpisodeRecorded(value) => {
                references.extend(
                    value
                        .source_observation_refs
                        .iter()
                        .map(ToString::to_string),
                );
                if include_route {
                    references.extend(value.checkpoint_refs.iter().cloned());
                }
            }
            JournalPayload::AttemptRecorded(value) if include_route => {
                references.extend(value.outcome_refs.iter().cloned());
            }
            JournalPayload::ResultEvidenceRecorded(value) if include_route => {
                references.insert(value.result_evidence_id.to_string());
                references.insert(value.attempt_id.to_string());
            }
            _ => {}
        }
    }
    Ok(references)
}

pub(crate) fn normal_search_expand_dependencies(
    state: &crate::projections::StoreState,
    rows: &mut Vec<ObjectRow>,
    candidate: Option<&NormalSearchCandidateRequest>,
) -> Result<(), StoreError> {
    let include_route = candidate.is_some_and(|candidate| candidate.include_procedure_route);
    let candidate_identifiers = candidate.map(|candidate| {
        candidate
            .identifiers
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
    });
    for _ in 0..NORMAL_SEARCH_CLOSURE_ROUNDS {
        let mut references =
            normal_search_linked_references(rows, include_route, candidate_identifiers.as_ref())?;
        references.retain(|reference| !normal_search_has_reference(rows, reference));
        if references.is_empty() {
            return Ok(());
        }
        let before = rows.len();
        rows.extend(state.normal_search_reference_rows(&references, false)?);
        normal_search_dedup_rows(rows)?;
        if rows.len() == before {
            return Ok(());
        }
    }
    Ok(())
}

pub(crate) fn decode_committed_command(
    mut rows: Vec<crate::JournalRow>,
) -> Result<CommittedCommand, StoreError> {
    validate_complete_command(&rows)?;
    rows.sort_by_key(|row| row.ordinal);
    Ok(CommittedCommand {
        command_id: rows[0].command_id,
        first_causation_id: rows[0].causation_id.clone(),
        event_ids: rows.iter().map(|row| row.event_id.clone()).collect(),
        payloads: rows
            .iter()
            .map(|row| row.payload())
            .collect::<Result<Vec<_>, _>>()?,
    })
}

#[derive(Debug)]
pub struct SiblingWriterLock {
    data_dir: PathBuf,
    lock_path: PathBuf,
    file: File,
    owner_pid: u32,
    parent_file: File,
    data_identity: (u64, u64),
}

impl SiblingWriterLock {
    pub fn acquire(data_dir: &Path) -> Result<Self, StoreError> {
        validate_lexical_data_dir(data_dir)?;
        let parent = data_dir.parent().ok_or(StoreError::InvalidPath)?;
        validate_parent(parent)?;
        let parent_file = File::open(parent).map_err(|_| StoreError::Io)?;
        let lock_path = sibling_lock_path(data_dir)?;
        let existed = match fs::symlink_metadata(&lock_path) {
            Ok(metadata) => {
                validate_lock_metadata(&metadata)?;
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(_) => return Err(StoreError::Io),
        };
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|_| StoreError::Io)?;
        validate_lock_identity(&lock_path, &file)?;
        if !existed {
            file.sync_all().map_err(|_| StoreError::Io)?;
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| StoreError::Io)?;
        }
        FileExt::try_lock_exclusive(&file).map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                StoreError::WriterAlreadyRunning
            } else {
                StoreError::Io
            }
        })?;
        validate_lock_identity(&lock_path, &file)?;
        ensure_data_root(data_dir, parent)?;
        let data_metadata = fs::symlink_metadata(data_dir).map_err(|_| StoreError::Io)?;
        Ok(Self {
            data_dir: data_dir.to_owned(),
            lock_path,
            file,
            owner_pid: std::process::id(),
            parent_file,
            data_identity: (data_metadata.dev(), data_metadata.ino()),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    pub fn inode_identity(&self) -> Result<(u64, u64), StoreError> {
        let metadata = self.file.metadata().map_err(|_| StoreError::Io)?;
        Ok((metadata.dev(), metadata.ino()))
    }

    fn validate_parent_and_lock(&self) -> Result<(), StoreError> {
        if self.owner_pid != std::process::id() {
            return Err(StoreError::WriterAlreadyRunning);
        }
        validate_lock_identity(&self.lock_path, &self.file)?;
        let parent = self.data_dir.parent().ok_or(StoreError::InvalidPath)?;
        validate_parent(parent)?;
        let located = fs::symlink_metadata(parent).map_err(|_| StoreError::Io)?;
        let held = self.parent_file.metadata().map_err(|_| StoreError::Io)?;
        if (located.dev(), located.ino()) != (held.dev(), held.ino()) {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }

    pub(crate) fn validate_held(&self) -> Result<(), StoreError> {
        self.validate_parent_and_lock()?;
        let metadata = fs::symlink_metadata(&self.data_dir).map_err(|_| StoreError::Io)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || (metadata.dev(), metadata.ino()) != self.data_identity
        {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(())
    }

    pub(crate) fn rebind_restored_root(&mut self, expected: (u64, u64)) -> Result<(), StoreError> {
        self.validate_parent_and_lock()?;
        let metadata = fs::symlink_metadata(&self.data_dir).map_err(|_| StoreError::Io)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || (metadata.dev(), metadata.ino()) != expected
        {
            return Err(StoreError::StoreCorrupt);
        }
        self.data_identity = expected;
        self.parent_file.sync_all().map_err(|_| StoreError::Io)?;
        self.validate_held()
    }
}

impl Drop for SiblingWriterLock {
    fn drop(&mut self) {
        // Closing one FD does not release flock while a fork child retains a
        // copy. Only the acquiring process may release the shared lock.
        if self.owner_pid == std::process::id() {
            let _ = FileExt::unlock(&self.file);
        }
    }
}

#[derive(Debug)]
pub struct ClosedJournalWriter {
    readers: StoreReadHandle,
    guard: Option<tokio::sync::OwnedRwLockWriteGuard<()>>,
    // Declared last: the sibling lock outlives the closed read binding.
    pub(crate) lock: SiblingWriterLock,
}

enum CommitCondition {
    Frontier(u64),
    SourceObservation(Box<crate::session_import::SourceObservationGuard>),
}

fn source_observation_command_matches(
    command: &JournalCommand,
    guard: &crate::session_import::SourceObservationGuard,
) -> bool {
    if command.command_id() != guard.selector.command_id {
        return false;
    }
    let mut origin_snapshot = None;
    let mut boundary_snapshot = None;
    let mut boundary_worktree = None;
    let mut matching_worktree_id = None;
    let mut boundary_snapshot_worktree_id = None;
    let mut matching_worktree_count = 0;
    let mut metadata_count = 0;
    let mut boundary_snapshots = 0;
    let mut replacement_transition = None;
    let mut metadata_revision = None;
    let mut metadata_predecessor_revision = None;
    for event in command.events() {
        match &event.payload {
            JournalPayload::SessionImportEventRecorded(value) => {
                if value.session_id != guard.selector.session_id
                    || value.source_instance_id.as_deref()
                        != Some(guard.selector.source_instance_id.as_str())
                {
                    return false;
                }
                let crate::SessionImportEventKind::MetadataObserved { metadata } = &value.event
                else {
                    if matches!(
                        &value.event,
                        crate::SessionImportEventKind::BodyStateAdvanced {
                            body_state: crate::SessionBodyState::SourceReplaced,
                            reason: crate::BodyStateReason::SourceReplaced,
                        }
                    ) && replacement_transition.is_none()
                    {
                        replacement_transition = Some((value.revision, value.predecessor_revision));
                        continue;
                    }
                    return false;
                };
                if metadata.source_revision != guard.selector.source_revision {
                    return false;
                }
                let Some(origin) = metadata.prospective_origin.as_ref() else {
                    return false;
                };
                if origin.closed {
                    return false;
                }
                let Some(snapshot_ref) = origin.snapshot_ref else {
                    return false;
                };
                metadata_count += 1;
                metadata_revision = Some(value.revision);
                metadata_predecessor_revision = value.predecessor_revision;
                origin_snapshot = Some(snapshot_ref);
            }
            JournalPayload::WorktreeInstanceRecorded(worktree)
                if worktree.lifecycle
                    == evertrace_domain::repository::WorktreeLifecycle::Active
                    && worktree.current_path.as_deref()
                        == Some(guard.selector.s11.repository.root_path.as_str()) =>
            {
                matching_worktree_count += 1;
                matching_worktree_id = Some(worktree.worktree_instance_id);
                boundary_worktree = Some(worktree.current_snapshot_id);
            }
            JournalPayload::WorktreeSnapshotRecorded(snapshot)
                if snapshot
                    .evidence_refs
                    .iter()
                    .any(|reference| reference == &guard.selector.s11.source_reference) =>
            {
                boundary_snapshots += 1;
                boundary_snapshot_worktree_id = Some(snapshot.worktree_instance_id);
                boundary_snapshot = Some(snapshot.worktree_snapshot_id);
            }
            _ => {}
        }
    }
    let replacement_transition_matches =
        replacement_transition.is_none_or(|(revision, predecessor)| {
            predecessor.is_some_and(|predecessor| predecessor.checked_add(1) == Some(revision))
                && metadata_predecessor_revision == Some(revision)
                && revision.checked_add(1) == metadata_revision
        });
    metadata_count == 1
        && boundary_snapshots == 1
        && matching_worktree_count == 1
        && matching_worktree_id.is_some()
        && matching_worktree_id == boundary_snapshot_worktree_id
        && origin_snapshot.is_some()
        && origin_snapshot == boundary_snapshot
        && boundary_worktree.flatten() == boundary_snapshot
        && replacement_transition_matches
}

fn close_shared_vector_index(
    vector_index: &crate::connection::SharedVectorIndex,
) -> Result<(), StoreError> {
    let mut slot = vector_index.write().map_err(|_| StoreError::StoreCorrupt)?;
    if let Some(index) = slot.take() {
        index.flush().and_then(|()| index.try_close())?;
    }
    Ok(())
}

fn command_purge_vector_targets(command: &JournalCommand) -> (bool, Vec<String>) {
    use evertrace_domain::purge::{ObjectDeletionPhase, ObjectDeletionTarget, ScopePurgeStage};
    let mut hard_purge = false;
    let mut row_ids = BTreeSet::new();
    for event in command.events() {
        match &event.payload {
            JournalPayload::ObjectDeletionLedgerRecorded(deletion) => {
                if deletion.phase == ObjectDeletionPhase::Purged {
                    hard_purge = true;
                }
                match deletion.target {
                    ObjectDeletionTarget::Atom { .. } => {
                        for rev in &deletion.exact_revision_ids {
                            row_ids
                                .insert(format!("search:object:object:atom:atom_revision:{rev}"));
                        }
                    }
                    ObjectDeletionTarget::Procedure { procedure_id } => {
                        for rev in &deletion.exact_revision_ids {
                            row_ids.insert(format!(
                                "search:object:object:procedure:{procedure_id}:{rev}"
                            ));
                        }
                    }
                    ObjectDeletionTarget::CoreMembership { .. } => {}
                }
            }
            JournalPayload::ScopePurgeProgressRecorded(progress)
                if progress.stage == ScopePurgeStage::Purged =>
            {
                hard_purge = true;
            }
            _ => {}
        }
    }
    (hard_purge, row_ids.into_iter().collect())
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StoreOpenOptions {
    pub verify_journal: bool,
}

pub struct JournalWriter {
    sqlite: SqliteHandle,
    cold_backing: Arc<crate::cold_facts::ColdBacking>,
    vector_index: crate::connection::SharedVectorIndex,
    readers: StoreReadHandle,
    next_seq: u64,
    state: Arc<std::sync::RwLock<StoreState>>,
    // Declared last: the sibling lock must be released only after the SQLite
    // and optional vector index handles of this writer have been dropped.
    _lock: SiblingWriterLock,
}

impl JournalWriter {
    fn state_read(&self) -> Result<std::sync::RwLockReadGuard<'_, StoreState>, StoreError> {
        self.state.read().map_err(|_| StoreError::StoreCorrupt)
    }

    /// The persisted committed frontier. Reserved sequence numbers are not a
    /// frontier and may leave legal gaps.
    pub fn frontier(&self) -> u64 {
        self.state
            .read()
            .map(|guard| guard.committed_frontier())
            .unwrap_or(0)
    }

    pub fn read_handle(&self) -> StoreReadHandle {
        self.readers.clone()
    }

    /// Select GC candidates from already validated journal admission state.
    /// Actual GC claims and authority checks still use their normal write path.
    pub fn queued_gc_jobs(&self) -> Vec<crate::DurableJob> {
        self.state
            .read()
            .map(|guard| guard.queued_gc_jobs())
            .unwrap_or_default()
    }

    /// Select compatibility repairs from already validated writer state.
    pub fn missed_procedure_support_holds(&self) -> Vec<crate::ObjectDeletionProcedureImpact> {
        self.state
            .read()
            .map(|guard| guard.missed_procedure_support_holds())
            .unwrap_or_default()
    }

    pub fn procedure_restoration(
        &self,
        trigger: &crate::projections::ProcedureRestorationTrigger,
        expected_frontier: u64,
    ) -> Result<Option<(JournalPayload, Option<&'static str>)>, StoreError> {
        let guard = self.state_read()?;
        if guard.committed_frontier() != expected_frontier {
            return Err(StoreError::StaleFrontier);
        }
        Ok(guard.procedure_restoration(trigger))
    }

    pub fn missed_web_atom_support_impacts(
        &self,
    ) -> Result<Vec<crate::purge::ObjectDeletionSupportImpact>, StoreError> {
        self.state_read()?.missed_web_atom_support_impacts()
    }

    pub async fn recover_interrupted_recall_retrievals(
        &mut self,
        config_hash: [u8; 32],
    ) -> Result<(), StoreError> {
        let occurred_at_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_micros()).ok())
            .ok_or(StoreError::InvalidInput)?;
        self.recover_interrupted_recall_retrievals_at(occurred_at_us, config_hash)
            .await
    }

    pub(crate) async fn recover_interrupted_recall_retrievals_at(
        &mut self,
        occurred_at_us: i64,
        config_hash: [u8; 32],
    ) -> Result<(), StoreError> {
        use crate::JournalEventDraft;
        use evertrace_domain::{ids::CommandId, recall::RecallLedgerEvent};
        let mut after = None;
        loop {
            let outcomes = self
                .state_read()?
                .interrupted_recall_retrievals(after, occurred_at_us)?;
            let Some(last) = outcomes.last() else {
                return Ok(());
            };
            after = Some(last.recall_need_id);
            let events = outcomes
                .into_iter()
                .map(|outcome| {
                    JournalEventDraft::runtime(
                        occurred_at_us,
                        config_hash,
                        "recall_retrieval_recovery_v1",
                        JournalPayload::RecallLedgerRecorded(Box::new(
                            RecallLedgerEvent::RetrievalOutcome { outcome },
                        )),
                    )
                })
                .collect();
            let command = JournalCommand::new(CommandId::new_v7(), events)?;
            self.commit(&command, occurred_at_us).await?;
        }
    }

    pub fn recall_current_contexts(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::projections::RecallCurrentContext>, StoreError> {
        let guard = self.state_read()?;
        guard.recall_current_contexts(guard.committed_frontier(), limit)
    }

    pub fn session_import_context(
        &self,
        source: &str,
    ) -> Result<Option<crate::SessionImportContext>, StoreError> {
        let guard = self.state_read()?;
        guard.session_import_context(guard.committed_frontier(), source)
    }

    /// Read the catalog resolver's complete typed closure without formatting
    /// unrelated captured payloads into a `ProjectionSnapshot`.
    pub async fn session_catalog_current_context(
        &self,
    ) -> Result<crate::SessionCatalogCurrentContext, StoreError> {
        self.validated_current_read(|state, _| state.session_catalog_current_context())
            .await
    }

    /// Current source state only: no obligation, delivery, or presentation data.
    pub fn recall_source_contexts(
        &self,
        episode: evertrace_domain::revision::RevisionId,
        limit: usize,
    ) -> Result<Vec<crate::projections::RecallCurrentContext>, StoreError> {
        let guard = self.state_read()?;
        guard.recall_source_contexts(guard.committed_frontier(), episode, limit)
    }

    /// None means unavailable metadata, not an unscoped observation.
    pub fn observation_repository_scopes(
        &self,
        sources: &std::collections::BTreeSet<evertrace_domain::ids::SourceObservationId>,
        deadline: std::time::Instant,
    ) -> Result<Option<crate::projections::ObservationRepositoryScopes>, StoreError> {
        self.state_read()?
            .observation_repository_scopes(sources, deadline)
    }

    pub fn repository_read_context(
        &self,
        ids: &std::collections::BTreeSet<evertrace_domain::ids::RepositoryId>,
    ) -> Result<crate::projections::RepositoryReadContext, StoreError> {
        self.state_read()?.repository_read_context(ids)
    }

    pub fn source_repository_read_context(
        &self,
        identity: evertrace_domain::repository::FilesystemIdentity,
        retained_ids: &std::collections::BTreeSet<evertrace_domain::ids::RepositoryId>,
    ) -> Result<crate::projections::RepositoryReadContext, StoreError> {
        self.state_read()?
            .source_repository_read_context(identity, retained_ids)
    }

    pub fn recorded_repository_contains_path(&self, path: &str) -> Result<bool, StoreError> {
        self.state_read()?.recorded_repository_contains_path(path)
    }

    pub fn repository_resolution_context(
        &self,
        identity: evertrace_domain::repository::FilesystemIdentity,
    ) -> Result<
        (
            crate::repository::RepositoryCurrentView,
            std::collections::BTreeSet<evertrace_domain::ids::RepositoryId>,
        ),
        StoreError,
    > {
        self.state_read()?.repository_resolution_context(identity)
    }

    pub async fn source_observation_authority_context(
        &self,
        selector: &crate::session_import::SourceObservationRepositorySelector,
    ) -> Result<crate::RepositoryReadContext, StoreError> {
        self.validated_current_read(|state, _| {
            state.source_observation_repository_read_context(selector)
        })
        .await
    }

    pub async fn source_observation_revision_has_facts(
        &self,
        source: &evertrace_domain::evidence::SourceInstanceId,
        revision: &evertrace_domain::evidence::SourceRevision,
    ) -> Result<bool, StoreError> {
        self.validated_current_read(|state, _| {
            Ok(state.source_observation_revision_has_facts(source, revision))
        })
        .await
    }

    pub fn inventory_context(
        &self,
        context: &evertrace_domain::inventory::InventoryContext,
        job_id: Option<evertrace_domain::ids::JobId>,
    ) -> Result<crate::projections::InventoryCurrentContext, StoreError> {
        self.state_read()?.inventory_context(context, job_id)
    }

    pub fn session_import_contexts(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<crate::SessionImportSelection, StoreError> {
        let guard = self.state_read()?;
        guard.session_import_contexts(guard.committed_frontier(), after, limit)
    }

    /// Nominate a bounded prefix cohort from the existing byte-range index; this grants no read access.
    pub fn search_source_prefix_roots(
        &self,
        frontier: u64,
        anchor: evertrace_domain::ids::SourceObservationId,
        through: u64,
        limit: usize,
    ) -> Result<Option<BTreeSet<evertrace_domain::ids::SourceObservationId>>, StoreError> {
        if limit == 0 || limit > usize::from(evertrace_domain::query::METADATA_READ_LIMIT) {
            return Err(StoreError::InvalidInput);
        }
        let guard = self.state_read()?;
        if frontier != guard.committed_frontier() {
            return Ok(None);
        }
        guard.search_source_prefix_roots(anchor, through, limit)
    }

    pub fn session_import_prefix_page(
        &self,
        request: &crate::SessionImportPrefixRequest,
    ) -> Result<crate::SessionImportPrefixPage, StoreError> {
        let guard = self.state_read()?;
        guard.session_import_prefix_page(guard.committed_frontier(), request)
    }

    pub fn session_import_context_with_repository(
        &self,
        source: &str,
        identity: evertrace_domain::repository::FilesystemIdentity,
        common_dir: &str,
    ) -> Result<Option<crate::SessionImportContext>, StoreError> {
        if common_dir.len() > 4096 || !std::path::Path::new(common_dir).is_absolute() {
            return Err(StoreError::InvalidInput);
        }
        let guard = self.state_read()?;
        guard.session_import_context_with_repository(
            guard.committed_frontier(),
            source,
            Some((identity, common_dir)),
        )
    }

    pub async fn open(data_dir: &Path) -> Result<Self, StoreError> {
        Self::open_with_options(data_dir, StoreOpenOptions::default()).await
    }

    pub async fn open_with_options(
        data_dir: &Path,
        options: StoreOpenOptions,
    ) -> Result<Self, StoreError> {
        let lock = SiblingWriterLock::acquire(data_dir)?;
        let readers = StoreReadHandle::open(data_dir);
        Self::open_with_lock_options(lock, readers, options).await
    }

    pub(crate) async fn open_with_lock(
        lock: SiblingWriterLock,
        readers: StoreReadHandle,
    ) -> Result<Self, StoreError> {
        Self::open_with_lock_options(lock, readers, StoreOpenOptions::default()).await
    }

    async fn open_with_lock_options(
        lock: SiblingWriterLock,
        readers: StoreReadHandle,
        options: StoreOpenOptions,
    ) -> Result<Self, StoreError> {
        let data_dir = lock.data_dir().to_owned();
        crate::connection::prepare_native_root(&data_dir)?;
        lock.validate_held()?;
        Self::open_on_sqlite(lock, &data_dir, readers, options).await
    }

    pub(crate) fn store_database_exists(data_dir: &Path) -> Result<bool, StoreError> {
        let path = crate::connection::sqlite_path(data_dir);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(StoreError::Io),
            Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
                Err(StoreError::StoreCorrupt)
            }
            Ok(_) => Ok(true),
        }
    }

    pub(crate) async fn open_at_with_lock(
        lock: SiblingWriterLock,
        data_dir: &Path,
        readers: StoreReadHandle,
    ) -> Result<Self, StoreError> {
        lock.validate_held()?;
        Self::open_on_sqlite(lock, data_dir, readers, StoreOpenOptions::default()).await
    }

    async fn open_on_sqlite(
        lock: SiblingWriterLock,
        data_dir: &Path,
        readers: StoreReadHandle,
        options: StoreOpenOptions,
    ) -> Result<Self, StoreError> {
        lock.validate_held()?;
        let (mut sqlite_state, startup) = SqliteState::open_for_writer(data_dir)?;
        if startup.meta_frontier > startup.journal_frontier {
            return Err(StoreError::StoreCorrupt);
        }
        if startup.journal_frontier == 0
            && (startup.has_object_rows || startup.has_relation_rows || startup.has_search_rows)
        {
            return Err(StoreError::StoreCorrupt);
        }
        let cold_backing = crate::cold_facts::ColdBacking::new(
            sqlite_state.path().to_path_buf(),
            sqlite_state.file_identity(),
        );
        let fast_boot_empty = !options.verify_journal
            && !startup.migrated_from_v4
            && startup.journal_frontier == 0
            && startup.meta_frontier == 0
            && startup.meta_digest == crate::sqlite_state::EMPTY_DIGEST
            && startup.meta_last_event_hash == crate::sqlite_state::EMPTY_DIGEST
            && !startup.has_object_rows
            && sqlite_state.search_fts_matches_rows()?;
        let fast_boot_nonempty = !options.verify_journal
            && !startup.migrated_from_v4
            && startup.journal_frontier > 0
            && startup.meta_frontier == startup.journal_frontier
            && startup.meta_digest != crate::sqlite_state::EMPTY_DIGEST
            && startup.meta_last_event_hash == startup.journal_tip_hash
            && startup.has_object_rows
            && sqlite_state.search_fts_matches_rows()?;

        let (state, journal_frontier, needs_rebuild, mut live_search_rows) = if fast_boot_empty {
            let mut state = StoreState::default();
            state.attach_cold_backing(Arc::clone(&cold_backing));
            (state, 0_u64, false, None)
        } else if fast_boot_nonempty {
            let hot_rows = sqlite_state.hot_boot_object_rows()?;
            match StoreState::from_hot_boot_rows(
                &hot_rows,
                startup.journal_frontier,
                Arc::clone(&cold_backing),
            ) {
                Ok(state) => (state, startup.journal_frontier, false, None),
                Err(_) => {
                    let (mut state, journal_frontier, digest, tip_hash) =
                        sqlite_state.stream_replay_state()?;
                    if journal_frontier != startup.journal_frontier {
                        return Err(StoreError::StoreCorrupt);
                    }
                    let (rebuilt, search_rows) = if startup.meta_digest == digest
                        && startup.meta_last_event_hash == tip_hash
                    {
                        (false, None)
                    } else {
                        let (objects, l0002) =
                            state.materialize_commit_projections(journal_frontier)?;
                        sqlite_state.commit_atomic_rebuild(
                            &AtomicProjectionDelta {
                                objects: &objects,
                                relations: &l0002.relations,
                                search: &l0002.search,
                                frontier: journal_frontier,
                            },
                            digest,
                            tip_hash,
                        )?;
                        (true, Some(l0002.search))
                    };
                    state.attach_cold_backing(Arc::clone(&cold_backing));
                    (state, journal_frontier, rebuilt, search_rows)
                }
            }
        } else {
            let (mut state, journal_frontier, digest, tip_hash) =
                sqlite_state.stream_replay_state()?;
            if journal_frontier != startup.journal_frontier {
                return Err(StoreError::StoreCorrupt);
            }
            if startup.meta_frontier > journal_frontier {
                return Err(StoreError::StoreCorrupt);
            }
            let needs_rebuild = startup.migrated_from_v4
                || startup.meta_frontier < journal_frontier
                || (journal_frontier > 0 && !startup.has_object_rows)
                || (journal_frontier > 0
                    && (startup.meta_digest != digest || startup.meta_last_event_hash != tip_hash));
            let live_search_rows = if needs_rebuild {
                let (objects, l0002) = state.materialize_commit_projections(journal_frontier)?;
                sqlite_state.commit_atomic_rebuild(
                    &AtomicProjectionDelta {
                        objects: &objects,
                        relations: &l0002.relations,
                        search: &l0002.search,
                        frontier: journal_frontier,
                    },
                    digest,
                    tip_hash,
                )?;
                Some(l0002.search)
            } else {
                if !sqlite_state.search_fts_matches_rows()? {
                    return Err(StoreError::StoreCorrupt);
                }
                if startup.meta_digest != digest || startup.meta_last_event_hash != tip_hash {
                    sqlite_state.seal_store_meta(journal_frontier, digest, tip_hash)?;
                }
                None
            };
            state.attach_cold_backing(Arc::clone(&cold_backing));
            (state, journal_frontier, needs_rebuild, live_search_rows)
        };
        let next_seq = journal_frontier
            .checked_add(1)
            .ok_or(StoreError::StoreCorrupt)?;
        let native_dir = crate::connection::native_root(data_dir);
        let zvec_path = native_dir.join(crate::vector_index::VECTOR_INDEX_DIR);
        // Validate existing Zvec directory confinement fail-closed, reconcile any crash-interrupted
        // vector deletions/purges against live SQLite search_rows, and keep the handle lazy (`None`).
        match fs::symlink_metadata(&zvec_path) {
            Ok(_) => {
                evertrace_capture::ConfinedRoot::open_owned_private(&zvec_path)
                    .map_err(|_| StoreError::StoreCorrupt)?;
                if needs_rebuild || crate::vector_index::has_pending_cleanup(&zvec_path) {
                    let rows = match live_search_rows.take() {
                        Some(rows) => rows,
                        None => sqlite_state.search_rows()?,
                    };
                    let live_refs = rows
                        .iter()
                        .map(|row| row.row_id.as_str())
                        .collect::<Vec<_>>();
                    crate::vector_index::reconcile_pending_cleanup(
                        &zvec_path,
                        &live_refs,
                        needs_rebuild,
                    )?;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(StoreError::Io),
        }
        let sqlite = sqlite_state.handle();
        let vector_index: crate::connection::SharedVectorIndex =
            Arc::new(std::sync::RwLock::new(None));
        let state = Arc::new(std::sync::RwLock::new(state));
        readers.publish_writer_binding(&sqlite, Arc::clone(&state), Arc::clone(&vector_index))?;
        Ok(Self {
            _lock: lock,
            sqlite,
            cold_backing,
            vector_index,
            readers,
            next_seq,
            state,
        })
    }

    #[cfg(test)]
    pub(crate) fn projection_handle(&self) -> crate::sqlite_state::SqliteHandle {
        self.sqlite.clone()
    }

    fn lock_sqlite(&self) -> Result<MutexGuard<'_, SqliteState>, StoreError> {
        self.sqlite.lock().map_err(|_| StoreError::StoreCorrupt)
    }

    fn physical_stamp(&self) -> Result<SqliteStamp, StoreError> {
        self.lock_sqlite()?.stamp()
    }

    fn validate_live_state(&self, check_indexes: bool) -> Result<SqliteStamp, StoreError> {
        self._lock.validate_held()?;
        let live = self.physical_stamp()?;
        let sqlite = self.lock_sqlite()?;
        let meta_frontier = sqlite.meta_frontier()?;
        if live.frontier != self.state_read()?.committed_frontier()
            || meta_frontier != live.frontier
        {
            return Err(StoreError::StoreCorrupt);
        }
        if check_indexes && !sqlite.search_fts_matches_rows()? {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(live)
    }

    pub async fn read_diagnostics(&self) -> NativeDiagnostics {
        let journal_checkpoint = self.physical_stamp().map(|stamp| stamp.frontier).ok();
        let meta_frontier = self
            .lock_sqlite()
            .and_then(|state| state.meta_frontier())
            .ok();
        let validated_objects = self.lock_sqlite().and_then(|state| state.object_rows());
        let fts_index_present = self
            .lock_sqlite()
            .and_then(|state| state.search_fts_present())
            .ok();
        let search_fts_ok = self
            .lock_sqlite()
            .and_then(|state| state.search_fts_matches_rows())
            .ok();
        let search_checkpoint = match search_fts_ok {
            Some(true) => meta_frontier,
            _ => None,
        };
        let tables = [
            NativeDiagnosticTable {
                schema_matches: Some(true),
                version: None,
                checkpoint: journal_checkpoint,
            },
            NativeDiagnosticTable {
                schema_matches: Some(true),
                version: None,
                checkpoint: meta_frontier,
            },
            NativeDiagnosticTable {
                schema_matches: Some(true),
                version: None,
                checkpoint: meta_frontier,
            },
            NativeDiagnosticTable {
                schema_matches: fts_index_present,
                version: None,
                checkpoint: search_checkpoint,
            },
        ];
        let objects = meta_frontier.and_then(|frontier| {
            validated_objects
                .ok()
                .map(|rows| ProjectionSnapshot { frontier, rows })
        });
        let objects_data_row_count = objects
            .as_ref()
            .map(|snapshot| snapshot.data_rows().count() as u64);
        NativeDiagnostics {
            tables,
            fts_index_present,
            objects,
            objects_data_row_count,
            summary: None,
        }
    }

    pub async fn backup_table_states(&self) -> Result<crate::BackupTableStates, StoreError> {
        let stamp = self.validate_live_state(true)?;
        Ok(crate::BackupTableStates {
            journal: crate::BackupTableState {
                checkpoint: stamp.frontier,
                projection_generation: None,
            },
            objects: crate::BackupTableState {
                checkpoint: stamp.frontier,
                projection_generation: Some(crate::projections::PROJECTION_GENERATION),
            },
            relations: Some(crate::BackupTableState {
                checkpoint: stamp.frontier,
                projection_generation: Some(1),
            }),
            search: Some(crate::BackupTableState {
                checkpoint: stamp.frontier,
                projection_generation: Some(crate::SEARCH_PROJECTION_GENERATION),
            }),
        })
    }

    /// Drain every external reader lease, flush/close any open vector index,
    /// checkpoint the WAL with TRUNCATE and actually close the physical
    /// connection. `Some(guard)` means the store is confirmed closed and the
    /// guard must be held until the reopened writer is installed. `None` means
    /// SQLite explicitly reported the checkpoint busy: this backup failed, but
    /// the writer keeps its open database and published read binding.
    pub async fn quiesce_for_backup(
        &mut self,
    ) -> Result<Option<tokio::sync::OwnedRwLockWriteGuard<()>>, StoreError> {
        let guard = self.readers.quiesce().await;
        if let Ok(state) = self.state_read() {
            state.close_cold_backing_connection();
        }
        if let Err(error) = close_shared_vector_index(&self.vector_index) {
            self.readers.revoke();
            drop(guard);
            return Err(error);
        }
        match self
            .lock_sqlite()
            .and_then(|mut state| state.checkpoint_and_close())
        {
            Ok(true) => {
                self.readers.revoke();
                Ok(Some(guard))
            }
            Ok(false) => {
                drop(guard);
                Ok(None)
            }
            Err(error) => {
                self.readers.revoke();
                drop(guard);
                Err(error)
            }
        }
    }

    /// Terminal cleanup for the writer actor. Wait for every real reader (and
    /// block new ones), revoke the read binding, close the physical SQLite
    /// connection without a normal checkpoint, close any open vector index,
    /// and only then release the sibling lock.
    pub async fn shutdown(self) -> Result<(), StoreError> {
        let guard = self.readers.quiesce().await;
        let Self {
            sqlite,
            cold_backing,
            vector_index,
            readers,
            next_seq,
            state,
            _lock,
        } = self;
        readers.revoke();
        cold_backing.close_connection();
        if let Ok(guard) = state.read() {
            guard.close_cold_backing_connection();
        }
        let vector_closed = close_shared_vector_index(&vector_index);
        let closed = match sqlite.lock() {
            Ok(mut state) => state.close_connection(),
            Err(_) => Err(StoreError::StoreCorrupt),
        };
        drop((next_seq, state, cold_backing, vector_index));
        drop(sqlite);
        drop(readers);
        drop(guard);
        drop(_lock);
        vector_closed?;
        closed
    }

    pub fn close_for_backup(
        self,
        guard: tokio::sync::OwnedRwLockWriteGuard<()>,
    ) -> Result<ClosedJournalWriter, StoreError> {
        let Self {
            _lock: lock,
            sqlite,
            cold_backing,
            vector_index,
            readers,
            next_seq,
            state: store_state,
        } = self;
        readers.revoke();
        close_shared_vector_index(&vector_index)?;
        drop((next_seq, store_state, cold_backing, vector_index));
        let state = Arc::try_unwrap(sqlite)
            .map_err(|_| StoreError::Io)?
            .into_inner()
            .map_err(|_| StoreError::StoreCorrupt)?;
        if state.has_open_connection() {
            return Err(StoreError::Io);
        }
        drop(state);
        Ok(ClosedJournalWriter {
            lock,
            readers,
            guard: Some(guard),
        })
    }

    pub fn upsert_vectors(
        &mut self,
        expected_frontier: u64,
        model: &str,
        dimension: u32,
        entries: &[crate::vector_index::VectorUpsertEntry],
    ) -> Result<usize, StoreError> {
        self._lock.validate_held()?;
        if self.frontier() != expected_frontier {
            return Err(StoreError::StaleFrontier);
        }
        if entries.is_empty() {
            return Ok(0);
        }
        let zvec_path = self.zvec_path();
        let mut slot = self
            .vector_index
            .write()
            .map_err(|_| StoreError::StoreCorrupt)?;
        let need_reopen = match slot.as_ref() {
            Some(existing) => {
                existing.model() != Some(model.trim()) || existing.dimension() != Some(dimension)
            }
            None => true,
        };
        if need_reopen {
            if let Some(existing) = slot.take() {
                existing.try_close()?;
            }
            *slot = Some(crate::vector_index::ZvecVectorIndex::create_or_open(
                &zvec_path, model, dimension,
            )?);
        }
        let index = slot.as_ref().ok_or(StoreError::SearchEngine)?;
        index.upsert_entries(entries)?;
        index.flush()?;
        Ok(entries.len())
    }

    fn zvec_path(&self) -> PathBuf {
        crate::connection::native_root(self._lock.data_dir())
            .join(crate::vector_index::VECTOR_INDEX_DIR)
    }

    fn sync_vector_deletions_after_commit(
        &self,
        deleted_search_rows: &[String],
        purged_target_rows: &[String],
        live_search_rows: &[crate::SearchProjectionRow],
        hard_purge: bool,
    ) -> Result<(), StoreError> {
        let live_refs = live_search_rows
            .iter()
            .map(|row| row.row_id.as_str())
            .collect::<Vec<_>>();
        self.sync_vector_deletions_with_live_refs(
            deleted_search_rows,
            purged_target_rows,
            &live_refs,
            hard_purge,
        )
    }

    fn sync_vector_deletions_with_live_refs(
        &self,
        deleted_search_rows: &[String],
        purged_target_rows: &[String],
        live_refs: &[&str],
        hard_purge: bool,
    ) -> Result<(), StoreError> {
        if !hard_purge && deleted_search_rows.is_empty() && purged_target_rows.is_empty() {
            return Ok(());
        }
        let zvec_path = self.zvec_path();
        let mut slot = self
            .vector_index
            .write()
            .map_err(|_| StoreError::StoreCorrupt)?;
        if slot.is_none() {
            match fs::symlink_metadata(&zvec_path) {
                Ok(_) => {
                    evertrace_capture::ConfinedRoot::open_owned_private(&zvec_path)
                        .map_err(|_| StoreError::StoreCorrupt)?;
                    *slot = Some(
                        crate::vector_index::ZvecVectorIndex::open_writable_existing(&zvec_path)?,
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(_) => return Err(StoreError::Io),
            }
        }
        let mut to_delete = BTreeSet::new();
        to_delete.extend(deleted_search_rows.iter().map(String::as_str));
        to_delete.extend(purged_target_rows.iter().map(String::as_str));
        let delete_refs = to_delete.into_iter().collect::<Vec<_>>();
        let index = slot.as_ref().ok_or(StoreError::SearchEngine)?;
        match index.apply_cleanup(&delete_refs, live_refs, hard_purge, false)? {
            crate::vector_index::VectorCleanupOutcome::Kept => {
                crate::vector_index::clear_pending_cleanup(&zvec_path)?;
                Ok(())
            }
            crate::vector_index::VectorCleanupOutcome::ResidualDeletedIds => {
                Err(StoreError::StoreCorrupt)
            }
            crate::vector_index::VectorCleanupOutcome::OrphanRows => {
                if let Some(stale) = slot.take() {
                    stale.try_close()?;
                }
                fs::remove_dir_all(&zvec_path).map_err(|_| StoreError::Io)
            }
        }
    }

    pub fn lock_path(&self) -> &Path {
        self._lock.lock_path()
    }

    pub fn lock_inode_identity(&self) -> Result<(u64, u64), StoreError> {
        self._lock.inode_identity()
    }

    pub(crate) fn validate_restore_lock(&self) -> Result<(), StoreError> {
        self._lock.validate_held()
    }

    pub(crate) async fn rebuild_restore_projections(&self) -> Result<(), StoreError> {
        self.validate_restore_lock()?;
        let expected = self.full_projection().await?;
        let l0002 = crate::query::derive_l0002_projections(&expected)?;
        let zvec_path = self.zvec_path();
        let (commit_epoch, deleted_search_rows) = {
            let mut sqlite = self.lock_sqlite()?;
            let deleted = sqlite.commit_atomic_delta_with_before_commit(
                &[],
                &AtomicProjectionDelta {
                    objects: &expected.rows,
                    relations: &l0002.relations,
                    search: &l0002.search,
                    frontier: expected.frontier,
                },
                |deleted_search_rows| {
                    crate::vector_index::mark_pending_cleanup(
                        &zvec_path,
                        deleted_search_rows,
                        &[],
                        true,
                    )
                },
            )?;
            (sqlite.commit_epoch(), deleted)
        };
        self.cold_backing.invalidate_scan_caches();
        self.sync_vector_deletions_after_commit(&deleted_search_rows, &[], &l0002.search, true)?;
        self.readers.note_commit_epoch(commit_epoch);
        self.validate_restore_lock()
    }

    pub(crate) async fn import_restore_ledger(
        &mut self,
        current: &crate::restore::CurrentLedger,
        occurred_at_us: i64,
        config_hash: [u8; 32],
    ) -> Result<Vec<JournalPayload>, StoreError> {
        let support = self.state_read()?.restored_deletion_support(
            current.object_deletions(),
            occurred_at_us,
            config_hash,
        )?;
        for command in current.commands(self, occurred_at_us, config_hash)? {
            let command = command?;
            let prepared = prepare_command(&command)?;
            let rows = rows_for_append(&prepared, self.next_seq, occurred_at_us)?;
            let last_seq = rows.last().ok_or(StoreError::StoreCorrupt)?.seq;
            let next_state = self
                .state_read()?
                .clone()
                .apply_row_batch(&rows.iter().collect::<Vec<_>>())?;
            let (objects, l0002) = next_state.materialize_commit_projections(last_seq)?;
            self.validate_restore_lock()?;
            reserve_range(&mut self.next_seq, prepared.event_count)?;
            let zvec_path = self.zvec_path();
            let (hard_purge, purged_targets) = command_purge_vector_targets(&command);
            let (commit_epoch, deleted_search_rows) = {
                let mut sqlite = self.lock_sqlite()?;
                let deleted = sqlite.commit_atomic_delta_with_before_commit(
                    &rows,
                    &AtomicProjectionDelta {
                        objects: &objects,
                        relations: &l0002.relations,
                        search: &l0002.search,
                        frontier: last_seq,
                    },
                    |deleted_search_rows| {
                        crate::vector_index::mark_pending_cleanup_if_needed(
                            &zvec_path,
                            deleted_search_rows,
                            &purged_targets,
                            hard_purge,
                        )
                    },
                )?;
                (sqlite.commit_epoch(), deleted)
            };
            self._lock.validate_held()?;
            let mut state_guard = self.state.write().map_err(|_| StoreError::StoreCorrupt)?;
            *state_guard = next_state;
            state_guard.clear_cold_overlays();
            self.cold_backing.invalidate_scan_caches();
            drop(state_guard);
            self.sync_vector_deletions_after_commit(
                &deleted_search_rows,
                &purged_targets,
                &l0002.search,
                hard_purge,
            )?;
            self.readers.note_commit_epoch(commit_epoch);
        }
        Ok(support)
    }

    pub async fn commit(
        &mut self,
        command: &JournalCommand,
        ingested_at_us: i64,
    ) -> Result<CommitOutcome, StoreError> {
        self.commit_inner(command, ingested_at_us, None).await
    }

    pub async fn commit_if_frontier(
        &mut self,
        command: &JournalCommand,
        ingested_at_us: i64,
        expected_frontier: u64,
    ) -> Result<CommitOutcome, StoreError> {
        self.commit_inner(
            command,
            ingested_at_us,
            Some(CommitCondition::Frontier(expected_frontier)),
        )
        .await
    }

    pub async fn commit_source_observation(
        &mut self,
        command: &JournalCommand,
        ingested_at_us: i64,
        guard: crate::session_import::SourceObservationGuard,
    ) -> Result<CommitOutcome, StoreError> {
        self.commit_inner(
            command,
            ingested_at_us,
            Some(CommitCondition::SourceObservation(Box::new(guard))),
        )
        .await
    }

    pub async fn committed_command(
        &self,
        command_id: evertrace_domain::ids::CommandId,
    ) -> Result<Option<CommittedCommand>, StoreError> {
        let rows = self.existing_command_rows(command_id)?;
        if rows.is_empty() {
            return Ok(None);
        }
        decode_committed_command(rows).map(Some)
    }

    pub async fn committed_commands(
        &self,
        command_ids: &[evertrace_domain::ids::CommandId],
    ) -> Result<BTreeMap<evertrace_domain::ids::CommandId, CommittedCommand>, StoreError> {
        if command_ids.len() > MAX_COMMITTED_COMMAND_READ {
            return Err(StoreError::StoreCorrupt);
        }
        let ids = command_ids.iter().copied().collect::<BTreeSet<_>>();
        let state = self.lock_sqlite()?;
        let mut grouped = BTreeMap::<_, Vec<_>>::new();
        for id in ids {
            let rows = state.committed_rows(id)?;
            if !rows.is_empty() {
                grouped.insert(id, rows);
            }
        }
        drop(state);
        grouped
            .into_iter()
            .map(|(id, rows)| Ok((id, decode_committed_command(rows)?)))
            .collect()
    }

    fn existing_command_rows(
        &self,
        command_id: evertrace_domain::ids::CommandId,
    ) -> Result<Vec<crate::JournalRow>, StoreError> {
        self.lock_sqlite()?.committed_rows(command_id)
    }

    async fn commit_inner(
        &mut self,
        command: &JournalCommand,
        ingested_at_us: i64,
        condition: Option<CommitCondition>,
    ) -> Result<CommitOutcome, StoreError> {
        if ingested_at_us < 0
            || command.events().iter().any(|event| {
                event.algorithm_revision == crate::restore::LEDGER_REVISION
                    || is_recall_retirement(&event.algorithm_revision)
            })
        {
            return Err(StoreError::InvalidInput);
        }
        let prepared = prepare_command(command)?;
        if let Some(CommitCondition::SourceObservation(guard)) = &condition
            && !source_observation_command_matches(command, guard)
        {
            return Err(StoreError::InvalidInput);
        }
        let live = self.physical_stamp()?;
        let existing = self.existing_command_rows(prepared.command_id)?;
        if let Some(outcome) = replay_outcome(&existing, &prepared)? {
            return Ok(outcome);
        }
        match condition {
            Some(CommitCondition::Frontier(expected)) if live.frontier != expected => {
                return Err(StoreError::StaleFrontier);
            }
            Some(CommitCondition::SourceObservation(guard)) => {
                let matches = self
                    .state_read()?
                    .source_observation_guard_matches(&guard)?;
                if !matches {
                    return Err(StoreError::StaleFrontier);
                }
            }
            _ => {}
        }
        let retirements = self.state_read()?.compile_recall_retirements(
            command.events().iter().map(|event| {
                (
                    &event.payload,
                    event.occurred_at_us,
                    event.effective_config_hash,
                )
            }),
            None,
        )?;
        let prepared = if retirements.is_empty() {
            prepared
        } else {
            let mut events = command.events().to_vec();
            events.extend(retirements.iter().cloned());
            prepare_command(&JournalCommand::new(command.command_id(), events)?)?
        };
        let rows = rows_for_append(&prepared, self.next_seq, ingested_at_us)?;
        let last_seq = rows.last().ok_or(StoreError::StoreCorrupt)?.seq;
        if self
            .state_read()?
            .can_commit_incrementally(command, &retirements, true)
        {
            let first_seq = self.next_seq;
            let next_seq_after = self
                .next_seq
                .checked_add(u64::from(prepared.event_count))
                .ok_or(StoreError::StoreCorrupt)?;
            self.apply_incremental_commit(&[(command, rows.as_slice())], &rows, next_seq_after)?;
            return Ok(CommitOutcome {
                command_id: prepared.command_id,
                first_seq,
                last_seq,
                event_ids: rows.into_iter().map(|row| row.event_id).collect(),
                replayed: false,
            });
        }
        let next_state = self
            .state_read()?
            .prepare_command(command, &retirements, &rows)?;
        let (objects, l0002) = next_state.materialize_commit_projections(last_seq)?;
        let first_seq = reserve_range(&mut self.next_seq, prepared.event_count)?;
        let zvec_path = self.zvec_path();
        let (hard_purge, purged_targets) = command_purge_vector_targets(command);
        let (commit_epoch, deleted_search_rows) = {
            let mut sqlite = self.sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            let deleted = sqlite.commit_atomic_delta_with_before_commit(
                &rows,
                &AtomicProjectionDelta {
                    objects: &objects,
                    relations: &l0002.relations,
                    search: &l0002.search,
                    frontier: last_seq,
                },
                |deleted_search_rows| {
                    crate::vector_index::mark_pending_cleanup_if_needed(
                        &zvec_path,
                        deleted_search_rows,
                        &purged_targets,
                        hard_purge,
                    )
                },
            )?;
            (sqlite.commit_epoch(), deleted)
        };
        self._lock.validate_held()?;
        let mut state_guard = self.state.write().map_err(|_| StoreError::StoreCorrupt)?;
        *state_guard = next_state;
        state_guard.clear_cold_overlays();
        self.cold_backing.invalidate_scan_caches();
        drop(state_guard);
        self.sync_vector_deletions_after_commit(
            &deleted_search_rows,
            &purged_targets,
            &l0002.search,
            hard_purge,
        )?;
        self.readers.note_commit_epoch(commit_epoch);
        Ok(CommitOutcome {
            command_id: prepared.command_id,
            first_seq,
            last_seq,
            event_ids: rows.into_iter().map(|row| row.event_id).collect(),
            replayed: false,
        })
    }

    pub async fn commit_batch(
        &mut self,
        commands: &[(JournalCommand, i64)],
    ) -> Result<Vec<CommitOutcome>, StoreError> {
        if commands.is_empty() {
            return Ok(Vec::new());
        }
        if commands.len() == 1 {
            return Ok(vec![self.commit(&commands[0].0, commands[0].1).await?]);
        }
        let mut prepared_list = Vec::with_capacity(commands.len());
        let mut seen_ids = BTreeSet::new();
        let mut can_batch = true;
        let ids = commands
            .iter()
            .map(|(cmd, _)| cmd.command_id())
            .collect::<Vec<_>>();
        let existing_ids = self.lock_sqlite()?.existing_command_ids(&ids)?;
        {
            let state = self.state_read()?;
            for (command, ingested_at_us) in commands {
                if *ingested_at_us < 0
                    || command.events().iter().any(|event| {
                        event.algorithm_revision == crate::restore::LEDGER_REVISION
                            || is_recall_retirement(&event.algorithm_revision)
                    })
                {
                    return Err(StoreError::InvalidInput);
                }
                let prepared = prepare_command(command)?;
                if !seen_ids.insert(prepared.command_id) {
                    can_batch = false;
                    break;
                }
                if existing_ids.contains(&prepared.command_id) {
                    can_batch = false;
                    break;
                }
                let retirements = state.compile_recall_retirements(
                    command.events().iter().map(|event| {
                        (
                            &event.payload,
                            event.occurred_at_us,
                            event.effective_config_hash,
                        )
                    }),
                    None,
                )?;
                if !state.can_commit_incrementally(command, &retirements, false) {
                    can_batch = false;
                    break;
                }
                prepared_list.push(prepared);
            }
        }
        if !can_batch {
            let mut outcomes = Vec::with_capacity(commands.len());
            for (command, ingested_at_us) in commands {
                outcomes.push(self.commit(command, *ingested_at_us).await?);
            }
            return Ok(outcomes);
        }
        let _ = self.physical_stamp()?;
        let mut cursor_seq = self.next_seq;
        let mut per_cmd_rows = Vec::with_capacity(commands.len());
        let mut all_rows = Vec::new();
        for (prepared, (_, ingested_at_us)) in prepared_list.iter().zip(commands.iter()) {
            let rows = rows_for_append(prepared, cursor_seq, *ingested_at_us)?;
            cursor_seq = cursor_seq
                .checked_add(u64::from(prepared.event_count))
                .ok_or(StoreError::StoreCorrupt)?;
            all_rows.extend(rows.iter().cloned());
            per_cmd_rows.push(rows);
        }
        let items = commands
            .iter()
            .zip(per_cmd_rows.iter())
            .map(|((command, _), rows)| (command, rows.as_slice()))
            .collect::<Vec<_>>();
        self.apply_incremental_commit(&items, &all_rows, cursor_seq)?;
        let mut outcomes = Vec::with_capacity(commands.len());
        for (prepared, rows) in prepared_list.into_iter().zip(per_cmd_rows) {
            let first_seq = rows.first().ok_or(StoreError::StoreCorrupt)?.seq;
            let last_seq = rows.last().ok_or(StoreError::StoreCorrupt)?.seq;
            outcomes.push(CommitOutcome {
                command_id: prepared.command_id,
                first_seq,
                last_seq,
                event_ids: rows.into_iter().map(|row| row.event_id).collect(),
                replayed: false,
            });
        }
        Ok(outcomes)
    }

    fn apply_incremental_commit(
        &mut self,
        items: &[(&JournalCommand, &[crate::JournalRow])],
        all_rows: &[crate::JournalRow],
        next_seq_after: u64,
    ) -> Result<(), StoreError> {
        let incremental = self.state_read()?.prepare_incremental_batch(items)?;
        let zvec_path = self.zvec_path();
        let mut hard_purge = false;
        let mut purged_targets_set = BTreeSet::new();
        for (command, _) in items {
            let (cmd_hard, cmd_targets) = command_purge_vector_targets(command);
            hard_purge |= cmd_hard;
            purged_targets_set.extend(cmd_targets);
        }
        let purged_targets = purged_targets_set.into_iter().collect::<Vec<_>>();
        let (commit_epoch, live_search_ids) = {
            let state_read = self.state_read()?;
            let mut sqlite = self.sqlite.lock().map_err(|_| StoreError::StoreCorrupt)?;
            sqlite.commit_incremental_delta_with_before_commit(
                all_rows,
                &IncrementalProjectionDelta {
                    objects: &incremental.objects,
                    deleted_object_ids: &incremental.deleted_object_ids,
                    relations: &incremental.relations,
                    deleted_relation_endpoints: &incremental.deleted_relation_endpoints,
                    deleted_source_seqs: &incremental.deleted_source_seqs,
                    relation_endpoint_bumps: &incremental.relation_endpoint_bumps,
                    search: &incremental.search,
                    deleted_search_ids: &incremental.deleted_search_ids,
                    frontier: incremental.frontier,
                },
                |endpoint| {
                    state_read.surviving_dirty_max_seq(endpoint, &incremental.deleted_object_ids)
                },
                |deleted_search_rows| {
                    crate::vector_index::mark_pending_cleanup_if_needed(
                        &zvec_path,
                        deleted_search_rows,
                        &purged_targets,
                        hard_purge,
                    )
                },
            )?;
            let needs_live_ids = (hard_purge
                || !incremental.deleted_search_ids.is_empty()
                || !purged_targets.is_empty())
                && fs::symlink_metadata(&zvec_path).is_ok();
            let live_ids = if needs_live_ids {
                Some(sqlite.search_row_ids()?)
            } else {
                None
            };
            (sqlite.commit_epoch(), live_ids)
        };
        self._lock.validate_held()?;
        self.next_seq = next_seq_after;
        {
            let mut state_guard = self.state.write().map_err(|_| StoreError::StoreCorrupt)?;
            state_guard.apply_incremental_batch_in_place(items)?;
            state_guard.clear_cold_overlays();
            if incremental.deleted_object_ids.iter().any(|id| {
                id.starts_with("object:evidence:source_receipt:")
                    || id.starts_with("object:evidence:source_observation:")
            }) {
                self.cold_backing.invalidate_scan_caches();
            }
        }
        if hard_purge || !incremental.deleted_search_ids.is_empty() || !purged_targets.is_empty() {
            let live_refs = live_search_ids
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            self.sync_vector_deletions_with_live_refs(
                &incremental.deleted_search_ids,
                &purged_targets,
                &live_refs,
                hard_purge,
            )?;
        }
        self.readers.note_incremental_commit_epoch(
            commit_epoch,
            incremental.frontier,
            &incremental.objects,
            &incremental.deleted_object_ids,
        );
        Ok(())
    }

    /// Restore and validate current objects without driving unrelated indexes.
    pub async fn project_objects(&self) -> Result<ProjectionSnapshot, StoreError> {
        self.load_live_snapshot(false)
    }

    /// Read the already-validated current objects, without advancing a lagging projection.
    pub fn current_objects_for_read(
        &self,
        cancelled: &Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
    ) -> Result<Option<ProjectionSnapshot>, StoreError> {
        let check = || {
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) || Instant::now() >= deadline {
                return Err(StoreError::Io);
            }
            Ok(())
        };
        check()?;
        let live = self.validate_live_state(false)?;
        let rows = self
            .lock_sqlite()?
            .search_object_rows(cancelled, deadline)?;
        check()?;
        self._lock.validate_held()?;
        if self.physical_stamp()? != live {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(Some(ProjectionSnapshot {
            frontier: live.frontier,
            rows,
        }))
    }

    /// Synchronize objects without returning their rows to the caller.
    pub async fn sync_objects_frontier(&self) -> Result<u64, StoreError> {
        Ok(self.validate_live_state(false)?.frontier)
    }

    /// A zero proof limit reads listing facts only. Review selection keeps the original detail proofs.
    pub async fn inbox_current_context(
        &self,
        after: Option<&str>,
        limit: usize,
        proof_limit: usize,
    ) -> Result<crate::projections::InboxCurrentContext, StoreError> {
        self.validated_current_read(|state, has_failed_job| {
            state.inbox_current_context(after, limit, proof_limit, has_failed_job)
        })
        .await
    }

    pub async fn current_negative_review_facts(
        &self,
        id: evertrace_domain::ids::ProcedureNegativeEvidenceId,
        expected_frontier: u64,
        proof_limit: usize,
    ) -> Result<Option<crate::projections::NegativeReviewFacts>, StoreError> {
        self.validated_current_read(|state, _| {
            state.current_negative_review_facts(id, expected_frontier, proof_limit)
        })
        .await
    }

    pub async fn competing_selection_current(
        &self,
        revision: evertrace_domain::revision::RevisionId,
        expected_frontier: u64,
    ) -> Result<crate::projections::CompetingSelectionCurrentView, StoreError> {
        self.validated_current_read(|state, _| {
            state.competing_selection_current(revision, expected_frontier)
        })
        .await
    }

    pub fn mark_new_attempt_current(
        &self,
        revision: evertrace_domain::revision::RevisionId,
    ) -> Result<Option<crate::projections::MarkNewAttemptCurrentView>, StoreError> {
        let frontier = self.confirmed_admission_frontier()?;
        let view = self.state_read()?.mark_new_attempt_current(revision)?;
        if self.confirmed_admission_frontier()? != frontier {
            return Ok(None);
        }
        Ok(view)
    }

    /// One bounded scope candidate cohort at the canonical writer binding; no presentation or diagnostics.
    pub fn read_scope_metadata_context(
        &self,
        query: &evertrace_domain::query::ScopeDirectoryQuery,
        after: Option<&str>,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<(
            evertrace_domain::query::ObjectReadState,
            crate::projections::ScopeDirectoryReadContext,
        )>,
        StoreError,
    > {
        use evertrace_domain::query::MetadataReadOutcome as O;
        let (before, state) = self.metadata_read_boundary(config_hash)?;
        let context = self
            .state_read()?
            .scope_directory_context(query, after, 64, deadline, cancelled)?;
        self.finish_metadata_read(before, cancelled)?;
        if !context.complete && context.parent_available || std::time::Instant::now() >= deadline {
            return Ok(O::TooLarge);
        }
        Ok(O::Page(Box::new((state, context))))
    }

    pub fn read_reference_metadata_context(
        &self,
        reference: &evertrace_domain::query::ExactRecordRef,
        after: Option<&str>,
        limit: u16,
        cancelled: &Arc<std::sync::atomic::AtomicBool>,
        deadline: std::time::Instant,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<crate::projections::ReferenceReadContext>,
        StoreError,
    > {
        use evertrace_domain::query::{ExactReadQuery, ExactRecordQuery, MetadataReadOutcome as O};
        let (before, state) = self.metadata_read_boundary(config_hash)?;
        let mut budget = crate::projections::ReadDependencyBudget::default();
        let context = (|| {
            if reference.revision_ref.is_none() {
                return Err(StoreError::InvalidInput);
            }
            let query = ExactReadQuery::Record(ExactRecordQuery {
                reference: reference.clone(),
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            });
            let cached = if self
                .state_read()?
                .checkpoint_by_reference(&reference.stable_key)
                .is_some()
                || evertrace_domain::query::parse_operation_revision(query.lookup_ref()).is_some()
            {
                self.stored_fields_at_state(
                    &query,
                    state.clone(),
                    cancelled,
                    deadline,
                    &mut budget,
                )?
            } else {
                self.state_read()?.stored_fields_context_with_budget(
                    query.lookup_ref(),
                    state.clone(),
                    cancelled,
                    deadline,
                    &mut budget,
                    crate::projections::SupportRead::Frozen,
                )?
            };
            let source = if matches!(&cached, O::Page(context) if context.selected.is_none())
                && (query
                    .lookup_ref()
                    .parse::<evertrace_domain::revision::RevisionId>()
                    .is_ok()
                    || evertrace_domain::query::parse_worktree_revision(query.lookup_ref())
                        .is_some()
                    || evertrace_domain::query::parse_transition_revision(query.lookup_ref())
                        .is_some())
            {
                self.stored_fields_at_state(&query, state, cancelled, deadline, &mut budget)?
            } else {
                cached
            };
            let source = match source {
                O::Page(source) => *source,
                O::TooLarge => return Ok(O::TooLarge),
                O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
            };
            let predecessor = match source
                .selected
                .as_ref()
                .filter(|row| {
                    matches!(
                        row.object_kind.as_deref(),
                        Some("task" | "workstream" | "worktree" | "worktree_transition")
                    )
                })
                .and_then(|row| row.payload_json.as_deref())
            {
                Some(json) => match serde_json::from_str::<JournalPayload>(json)
                    .map_err(|_| StoreError::StoreCorrupt)?
                {
                    JournalPayload::TaskRecorded(value) => {
                        value.predecessor_revision_id.map(|id| id.to_string())
                    }
                    JournalPayload::WorkstreamRecorded(value) => {
                        value.predecessor_revision_id.map(|id| id.to_string())
                    }
                    JournalPayload::WorktreeInstanceRecorded(value) => value
                        .predecessor_revision
                        .map(|revision| format!("{}@{revision}", value.worktree_instance_id)),
                    JournalPayload::WorktreeTransitionRecorded(value) => value
                        .predecessor_revision
                        .map(|revision| format!("{}@{revision}", value.worktree_transition_id)),
                    _ => None,
                },
                None => None,
            };
            let historical = if let Some(revision) = predecessor {
                match self.historical_revision_row(&revision, None, cancelled, deadline)? {
                    O::Page(row) => *row,
                    O::TooLarge => return Ok(O::TooLarge),
                    O::Conflict(frontier) => return Ok(O::Conflict(frontier)),
                }
            } else {
                None
            };
            let retained = historical.into_iter().collect::<Vec<_>>();
            let checkpoint_tools = if let Some(root) = source.selected.as_ref()
                && root.object_kind.as_deref() == Some("work_checkpoint")
            {
                self.lock_sqlite()?
                    .checkpoint_tool_revisions(root.source_event_seq)?
            } else {
                Vec::new()
            };
            let command_end = if let Some(root) = source.selected.as_ref()
                && matches!(
                    root.object_kind.as_deref(),
                    Some(
                        "attempt"
                            | "result_evidence"
                            | "segmentation_correction"
                            | "execution_lane"
                            | "capture_receipt"
                            | "procedure_negative_evidence"
                    )
                ) {
                Some(
                    self.lock_sqlite()?
                        .admission_command_end(root.source_event_seq)?,
                )
            } else {
                None
            };
            self.state_read()?.reference_metadata_context(
                reference,
                after,
                limit,
                source,
                budget,
                retained,
                &checkpoint_tools,
                command_end,
                |revision| self.historical_revision_row(revision, None, cancelled, deadline),
                cancelled,
                deadline,
            )
        })()?;
        self.finish_metadata_read(before, cancelled)?;
        Ok(context)
    }

    pub fn read_archive_metadata_context(
        &self,
        query: &evertrace_domain::source::SourceArchiveQuery,
        after: Option<&evertrace_domain::source::SourceArchivePosition>,
        limit: u16,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<(
            evertrace_domain::query::ObjectReadState,
            crate::projections::SourceArchiveMetadataContext,
        )>,
        StoreError,
    > {
        use evertrace_domain::query::MetadataReadOutcome as O;
        let (before, state) = self.metadata_read_boundary(config_hash)?;
        let context = self
            .state_read()?
            .source_archive_metadata(query, after, limit, cancelled, deadline)?;
        self.finish_metadata_read(before, cancelled)?;
        Ok(match context {
            O::Page(context) => O::Page(Box::new((state, *context))),
            O::TooLarge => O::TooLarge,
            O::Conflict(frontier) => O::Conflict(frontier),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_session_episodes_metadata_context(
        &self,
        session_id: &str,
        source_instance_id: Option<&str>,
        after: Option<&str>,
        limit: u16,
        descending: bool,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: std::time::Instant,
        config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<(
            evertrace_domain::query::ObjectReadState,
            crate::projections::SessionEpisodesReadContext,
        )>,
        StoreError,
    > {
        use evertrace_domain::query::MetadataReadOutcome as O;
        let (before, state) = self.metadata_read_boundary(config_hash)?;
        let context = self.state_read()?.session_episodes_metadata(
            session_id,
            source_instance_id,
            after,
            limit,
            descending,
            cancelled,
            deadline,
        )?;
        self.finish_metadata_read(before, cancelled)?;
        Ok(match context {
            O::Page(context) => O::Page(Box::new((state, *context))),
            O::TooLarge => O::TooLarge,
            O::Conflict(frontier) => O::Conflict(frontier),
        })
    }

    pub async fn compiled_entries_context(
        &self,
        query: &evertrace_domain::query::CompiledProjectionQuery,
        offset: u64,
        limit: usize,
    ) -> Result<crate::projections::CompiledEntriesContext, StoreError> {
        let evertrace_domain::query::CompiledProjectionQuery::Entries { reference, .. } = query
        else {
            return Err(StoreError::InvalidInput);
        };
        self.validated_current_read(|state, _| {
            let row = self.lock_sqlite()?.object_row(reference)?;
            state.compiled_entries_context(query, row.as_ref(), offset, limit)
        })
        .await
    }

    pub async fn compiled_directory_context(
        &self,
        query: &evertrace_domain::query::CompiledProjectionQuery,
        after: Option<&str>,
        limit: usize,
    ) -> Result<crate::projections::CompiledDirectoryContext, StoreError> {
        let evertrace_domain::query::CompiledProjectionQuery::Directory { projection, .. } = query
        else {
            return Err(StoreError::InvalidInput);
        };
        self.validated_current_read(|state, _| {
            let sqlite = self.lock_sqlite()?;
            state.compiled_directory_context(query, after, limit, |key| {
                sqlite.compiled_object_page(*projection, key)
            })
        })
        .await
    }

    /// Borrow only canonical job facts. No projection synchronization or System diagnostics.
    pub fn read_jobs(
        &self,
        query: &evertrace_domain::query::JobsReadQuery,
        cancelled: &std::sync::atomic::AtomicBool,
        effective_config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ObjectReadJobs>,
        StoreError,
    > {
        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        let (before, state) = self.metadata_read_boundary(effective_config_hash)?;
        let result = self.state_read()?.read_jobs(query, state, cancelled)?;
        self.finish_metadata_read(before, cancelled)?;
        Ok(result)
    }

    pub fn stored_fields_context(
        &self,
        query: &evertrace_domain::query::ExactReadQuery,
        cancelled: &Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        effective_config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<crate::projections::StoredFieldsContext>,
        StoreError,
    > {
        let (before, state) = self.metadata_read_boundary(effective_config_hash)?;
        let mut budget = crate::projections::ReadDependencyBudget::default();
        let result = self.stored_fields_at_state(query, state, cancelled, deadline, &mut budget)?;
        self.finish_metadata_read(before, cancelled)?;
        Ok(result)
    }

    fn stored_fields_at_state(
        &self,
        query: &evertrace_domain::query::ExactReadQuery,
        state: evertrace_domain::query::ObjectReadState,
        cancelled: &Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        budget: &mut crate::projections::ReadDependencyBudget,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<crate::projections::StoredFieldsContext>,
        StoreError,
    > {
        use evertrace_domain::query::{ExactReadQuery, MetadataReadOutcome as O};
        if !query.validate() {
            return Err(StoreError::InvalidInput);
        }
        if let ExactReadQuery::Record(record) = query
            && let Some(row) = self
                .state_read()?
                .historical_operation_row(&record.reference)?
        {
            let fence = self
                .lock_sqlite()?
                .admission_command_end(row.source_event_seq)?;
            return self
                .state_read()?
                .stored_fields_context_with_operation_fence(
                    Some(row),
                    state,
                    cancelled,
                    deadline,
                    budget,
                    crate::projections::SupportRead::Frozen,
                    Some(fence),
                );
        }
        let current = self.state_read()?.stored_fields_context(
            query,
            state.clone(),
            cancelled,
            deadline,
            budget,
        )?;
        let recall_need = match (&current, query) {
            (O::Conflict(_), ExactReadQuery::Record(record))
                if record.reference.revision_ref.is_some() =>
            {
                let key = record.reference.stable_key.as_str();
                key.strip_prefix("runtime:recall_need:")
                    .unwrap_or(key)
                    .parse::<evertrace_domain::ids::RecallNeedId>()
                    .ok()
            }
            _ => None,
        };
        if recall_need.is_none()
            && !matches!(&current, O::Page(context) if context.selected.is_none())
        {
            return Ok(current);
        }
        match self.historical_revision_row(query.lookup_ref(), recall_need, cancelled, deadline)? {
            O::Page(row) if row.is_some() => self.state_read()?.stored_fields_context_for_row(
                *row,
                state,
                cancelled,
                deadline,
                budget,
                crate::projections::SupportRead::Frozen,
            ),
            O::Page(_) => Ok(current),
            O::TooLarge => Ok(O::TooLarge),
            O::Conflict(frontier) => Ok(O::Conflict(frontier)),
        }
    }

    fn historical_revision_row(
        &self,
        reference: &str,
        recall_need: Option<evertrace_domain::ids::RecallNeedId>,
        cancelled: &Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
    ) -> Result<evertrace_domain::query::MetadataReadOutcome<Option<ObjectRow>>, StoreError> {
        use evertrace_domain::query::MetadataReadOutcome as O;
        if reference
            .parse::<evertrace_domain::revision::RevisionId>()
            .is_err()
            && evertrace_domain::query::parse_worktree_revision(reference).is_none()
            && evertrace_domain::query::parse_transition_revision(reference).is_none()
        {
            return Ok(O::Page(Box::new(None)));
        }
        match self.lock_sqlite()?.historical_revision(
            reference,
            recall_need,
            self.frontier(),
            cancelled,
            deadline,
        )? {
            O::Page(row) => {
                let Some(row) = *row else {
                    return Ok(O::Page(Box::new(None)));
                };
                let payload = row.payload()?;
                payload.validate()?;
                use evertrace_domain::canonical::sha256;
                if row.payload_schema != crate::command::JOURNAL_PAYLOAD_SCHEMA
                    || row.event_type != payload.event_type()
                    || row.record_class != payload.record_class()
                    || row.content_hash
                        != sha256(
                            "journal_payload_v1",
                            u32::from(row.payload_schema),
                            &payload.canonical_value(),
                        )
                        .map_err(|_| StoreError::StoreCorrupt)?
                {
                    return Err(StoreError::StoreCorrupt);
                }
                if let Some(id) = recall_need {
                    use evertrace_domain::recall::RecallLedgerEvent;
                    let JournalPayload::RecallLedgerRecorded(event) = payload else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    let RecallLedgerEvent::NeedRecorded { need } = *event else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    if need.recall_need_id != id
                        || need.revision_id.to_string() != reference
                        || row.seq > self.frontier()
                    {
                        return Err(StoreError::StoreCorrupt);
                    }
                    let selected = crate::projections::selected_need_row(
                        *need,
                        row.seq,
                        crate::projections::PROJECTION_GENERATION,
                    )?;
                    return Ok(O::Page(Box::new(Some(selected))));
                }
                let revision = match &payload {
                    JournalPayload::TaskRecorded(value) => value.revision_id.to_string(),
                    JournalPayload::WorkstreamRecorded(value) => value.revision_id.to_string(),
                    JournalPayload::WorktreeInstanceRecorded(value) => {
                        format!("{}@{}", value.worktree_instance_id, value.worktree_revision)
                    }
                    JournalPayload::WorktreeTransitionRecorded(value) => {
                        format!(
                            "{}@{}",
                            value.worktree_transition_id, value.transition_revision
                        )
                    }
                    _ => return Err(StoreError::StoreCorrupt),
                };
                if revision != reference || row.seq > self.frontier() {
                    return Err(StoreError::StoreCorrupt);
                }
                Ok(O::Page(Box::new(
                    self.state_read()?.scope_fact_row(&payload, row.seq)?,
                )))
            }
            O::TooLarge => Ok(O::TooLarge),
            O::Conflict(frontier) => Ok(O::Conflict(frontier)),
        }
    }

    pub fn stored_fields_pair_context(
        &self,
        query: &evertrace_domain::query::RevisionCompareQuery,
        cancelled: &std::sync::atomic::AtomicBool,
        deadline: Instant,
        effective_config_hash: [u8; 32],
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<Vec<crate::projections::StoredFieldsContext>>,
        StoreError,
    > {
        let (before, state) = self.metadata_read_boundary(effective_config_hash)?;
        let result = self
            .state_read()?
            .stored_fields_pair_context(query, state, cancelled, deadline)?;
        self.finish_metadata_read(before, cancelled)?;
        Ok(result)
    }

    fn metadata_read_boundary(
        &self,
        effective_config_hash: [u8; 32],
    ) -> Result<(SqliteStamp, evertrace_domain::query::ObjectReadState), StoreError> {
        self._lock.validate_held()?;
        let (stamp, (database_device, database_inode)) = {
            let mut physical = self.lock_sqlite()?;
            (physical.stamp()?, physical.file_identity())
        };
        if stamp.frontier != self.frontier() {
            return Err(StoreError::StoreCorrupt);
        }
        Ok((
            stamp,
            evertrace_domain::query::ObjectReadState {
                frontier: stamp.frontier,
                data_identity: evertrace_domain::query::ReadDataIdentity {
                    database_device,
                    database_inode,
                    incarnation: stamp.incarnation,
                },
                effective_config_hash: evertrace_domain::evidence::hex(&effective_config_hash),
            },
        ))
    }

    fn finish_metadata_read(
        &self,
        before: SqliteStamp,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<(), StoreError> {
        if self.physical_stamp()? != before {
            return Err(StoreError::StoreCorrupt);
        }
        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        Ok(())
    }

    /// All subqueries borrow one canonical admission state and, when needed, one short SQL time reader.
    pub fn read_metadata_batch(
        &self,
        query: &evertrace_domain::query::MetadataBatchQuery,
        cancelled: &std::sync::atomic::AtomicBool,
        effective_config_hash: [u8; 32],
        deadline: std::time::Instant,
    ) -> Result<
        evertrace_domain::query::MetadataReadOutcome<evertrace_domain::query::ObjectReadBatch>,
        StoreError,
    > {
        use evertrace_domain::query::{
            MemoryMetadataPage, MetadataReadOutcome as Outcome, MetadataReadPage,
            MetadataReadQuery, ObjectReadBatch, ScopedReviewMetadata, ScopedWorkMetadata,
        };
        if !query.validate() {
            return Err(StoreError::InvalidInput);
        }
        if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        let (before, state) = self.metadata_read_boundary(effective_config_hash)?;
        if query
            .expected_frontier
            .is_some_and(|value| value != state.frontier)
            || query
                .expected_data_identity
                .is_some_and(|value| value != state.data_identity)
        {
            return Ok(Outcome::Conflict(state.frontier));
        }
        let build = |mut times: Option<&mut crate::sqlite_state::JournalTimeReader<'_>>| {
            let store_state = self.state_read()?;
            let mut items = Vec::with_capacity(query.items.len());
            for item in &query.items {
                if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(StoreError::Io);
                }
                if std::time::Instant::now() >= deadline {
                    return Ok(Outcome::TooLarge);
                }
                let page = match item {
                    MetadataReadQuery::Scopes { .. }
                    | MetadataReadQuery::Archive { .. }
                    | MetadataReadQuery::SessionEpisodes { .. }
                    | MetadataReadQuery::References { .. }
                    | MetadataReadQuery::ProcedureUsages { .. }
                    | MetadataReadQuery::RecallLedger { .. } => {
                        return Err(StoreError::InvalidInput);
                    }
                    MetadataReadQuery::Sources {
                        query,
                        after,
                        limit,
                    } => {
                        match store_state.source_metadata(
                            query,
                            after.as_deref(),
                            *limit,
                            cancelled,
                            deadline,
                        )? {
                            Outcome::Page(page) => MetadataReadPage::Sources { page },
                            Outcome::TooLarge => return Ok(Outcome::TooLarge),
                            Outcome::Conflict(frontier) => return Ok(Outcome::Conflict(frontier)),
                        }
                    }
                    MetadataReadQuery::Revisions {
                        reference,
                        after,
                        limit,
                    } => {
                        match store_state.revision_metadata(
                            reference,
                            after.as_ref(),
                            *limit,
                            state.clone(),
                            cancelled,
                            deadline,
                        )? {
                            Outcome::Page(page) => MetadataReadPage::Revisions { page },
                            Outcome::TooLarge => return Ok(Outcome::TooLarge),
                            Outcome::Conflict(frontier) => return Ok(Outcome::Conflict(frontier)),
                        }
                    }
                    MetadataReadQuery::Work { query } => {
                        let context = store_state.memory_overview_work_context(
                            query,
                            times.as_deref_mut(),
                            Some(cancelled),
                        )?;
                        let records = context
                            .episodes
                            .into_iter()
                            .map(|row| {
                                let event = context.event_times.get(&row.source_event_seq).copied();
                                Self::metadata_record(&row, event)
                            })
                            .collect();
                        MetadataReadPage::Work {
                            page: Box::new(ScopedWorkMetadata {
                                records,
                                scope_available: context.scope_available,
                                counts_complete: context.complete,
                                work_count: context.scope_available.then_some(context.work_count),
                                open_work_count: context
                                    .scope_available
                                    .then_some(context.open_work_count),
                                loop_count: context.scope_available.then_some(context.loop_count),
                                no_inputs: context.no_inputs,
                                last_run: context
                                    .last_run
                                    .map(serde_json::to_value)
                                    .transpose()
                                    .map_err(|_| StoreError::StoreCorrupt)?,
                                llm_enabled: None,
                                episode_enrichment_enabled: None,
                            }),
                        }
                    }
                    MetadataReadQuery::Review { query } => {
                        let context = store_state.memory_overview_review_context(
                            query,
                            64,
                            false,
                            times.as_deref_mut(),
                            Some(cancelled),
                        )?;
                        let records = context
                            .page
                            .items
                            .into_iter()
                            .map(|row| {
                                let event = context.event_times.get(&row.source_event_seq).copied();
                                Self::metadata_record(&row, event)
                            })
                            .collect();
                        MetadataReadPage::Review {
                            page: Box::new(ScopedReviewMetadata {
                                records,
                                metadata_only_refs: context
                                    .reasons
                                    .iter()
                                    .filter(|(_, reason)| reason.is_metadata_only())
                                    .map(|(id, _)| id.clone())
                                    .collect(),
                                scope_available: context.scope_available,
                                counts_complete: context.complete,
                                matching_count: context.count,
                                reasons: context.reasons,
                            }),
                        }
                    }
                    MetadataReadQuery::Jobs {
                        after,
                        job_id,
                        limit,
                    } => {
                        let jobs = evertrace_domain::query::JobsReadQuery {
                            expected_frontier: Some(state.frontier),
                            expected_data_identity: Some(state.data_identity),
                            after: *after,
                            job_id: *job_id,
                            limit: *limit,
                        };
                        match store_state.read_jobs(&jobs, state.clone(), cancelled)? {
                            Outcome::Page(page) => MetadataReadPage::Jobs { page },
                            Outcome::Conflict(frontier) => return Ok(Outcome::Conflict(frontier)),
                            Outcome::TooLarge => return Ok(Outcome::TooLarge),
                        }
                    }
                    MetadataReadQuery::Memories {
                        query,
                        after,
                        limit,
                    } => {
                        let cursor = after
                            .as_deref()
                            .map(serde_json::from_str)
                            .transpose()
                            .map_err(|_| StoreError::InvalidInput)?;
                        let context = store_state.memory_browse_context(
                            query,
                            cursor.as_ref(),
                            usize::from(*limit),
                            false,
                            times.as_deref_mut(),
                            Some(cancelled),
                        )?;
                        let records = context
                            .page
                            .items
                            .into_iter()
                            .map(|row| {
                                let event = context.event_times.get(&row.source_event_seq).copied();
                                Self::metadata_record(&row, event)
                            })
                            .collect();
                        MetadataReadPage::Memories {
                            page: Box::new(MemoryMetadataPage {
                                query: query.clone(),
                                records,
                                total_count: context.total_count,
                                matching_count: context.matching_count,
                                scope_available: context.scope_available,
                                counts_complete: context.counts_complete,
                                unresolved_scope_count: context.unresolved_scope_count,
                                next_cursor: context.page.next_cursor,
                            }),
                        }
                    }
                };
                items.push(page);
            }
            let result = ObjectReadBatch {
                state: state.clone(),
                items,
            };
            if !result.validate() {
                return Ok(Outcome::TooLarge);
            }
            Ok(Outcome::Page(Box::new(result)))
        };
        let needs_times = query.items.iter().any(|item| match item {
            MetadataReadQuery::Memories { query, .. } => {
                query.time_range.is_some() || query.order.uses_event_time()
            }
            MetadataReadQuery::Work { query } | MetadataReadQuery::Review { query } => {
                query.time_range.is_some()
            }
            MetadataReadQuery::Jobs { .. }
            | MetadataReadQuery::Revisions { .. }
            | MetadataReadQuery::Scopes { .. }
            | MetadataReadQuery::Sources { .. }
            | MetadataReadQuery::Archive { .. }
            | MetadataReadQuery::SessionEpisodes { .. }
            | MetadataReadQuery::References { .. }
            | MetadataReadQuery::ProcedureUsages { .. }
            | MetadataReadQuery::RecallLedger { .. } => false,
        });
        let result = if needs_times {
            self.lock_sqlite()?
                .with_memory_journal_times(|times| build(Some(times)))
        } else {
            build(None)
        }?;
        self.finish_metadata_read(before, cancelled)?;
        Ok(result)
    }

    /// Stored metadata columns only; no payload or permission decision.
    pub fn metadata_record(row: &ObjectRow, event_time_us: Option<i64>) -> serde_json::Value {
        serde_json::json!({
            "row_id": row.row_id, "object_kind": row.object_kind, "object_id": row.object_id,
            "current_revision_id": row.current_revision_id, "lifecycle": row.lifecycle,
            "epistemic": row.epistemic, "authority": row.authority, "publication_state": row.publication_state,
            "support_state": row.support_state, "repository_id": row.repository_id, "worktree_id": row.worktree_id,
            "task_id": row.task_id, "workstream_id": row.workstream_id, "source_event_seq": row.source_event_seq,
            "projection_generation": row.projection_generation, "event_time_us": event_time_us,
        })
    }

    pub async fn memory_browse_context(
        &self,
        query: &evertrace_domain::query::MemoryBrowseQuery,
        after: Option<&evertrace_domain::query::MemoryBrowseCursor>,
        limit: usize,
    ) -> Result<crate::projections::MemoryBrowseContext, StoreError> {
        self.validated_current_read(|state, has_failed_job| {
            if query.time_range.is_some() || query.order.uses_event_time() {
                self.lock_sqlite()?.with_memory_journal_times(|times| {
                    state.memory_browse_context(
                        query,
                        after,
                        limit,
                        has_failed_job,
                        Some(times),
                        None,
                    )
                })
            } else {
                state.memory_browse_context(query, after, limit, has_failed_job, None, None)
            }
        })
        .await
    }

    pub async fn capture_current_context(
        &self,
        after: Option<&str>,
        exact: Option<&str>,
        limit: usize,
    ) -> Result<crate::projections::CaptureCurrentContext, StoreError> {
        self.validated_current_read(|state, has_failed_job| {
            state.capture_current_context(after, exact, limit, has_failed_job)
        })
        .await
    }

    pub async fn idle_checkpoint_current_context(
        &self,
        episodes: std::collections::BTreeSet<evertrace_domain::ids::WorkEpisodeId>,
    ) -> Result<Option<crate::SegmentationReadContext>, StoreError> {
        self.validated_current_read(|state, _| state.idle_checkpoint_current_context(&episodes))
            .await
    }

    pub async fn phase_refinement_current_context(
        &self,
        episode: evertrace_domain::ids::WorkEpisodeId,
    ) -> Result<Option<crate::SegmentationReadContext>, StoreError> {
        self.validated_current_read(|state, _| state.phase_refinement_current_context(episode))
            .await
    }

    pub async fn segmentation_current_context(
        &self,
        after: u64,
    ) -> Result<Option<crate::SegmentationReadContext>, StoreError> {
        self.validated_current_read(|state, _| state.segmentation_current_context(after))
            .await
    }

    pub async fn scope_current_context(
        &self,
        request: &crate::projections::ScopeCurrentRequest,
    ) -> Result<crate::projections::ScopeCurrentContext, StoreError> {
        self.validated_current_read(|state, _| state.scope_current_context(request))
            .await
    }

    /// Select the compact control closure ordinary Search needs before its
    /// native FTS pin.  Full `project()` callers retain their existing path.
    pub async fn normal_search_current_context(
        &self,
        request: &crate::projections::ScopeCurrentRequest,
    ) -> Result<NormalSearchReadContext, StoreError> {
        self.normal_search_context(request, None).await
    }

    /// Re-read only selected Search candidates and their concrete dependency
    /// closure at the writer's current validated stamp.  This is deliberately
    /// a request-local fresh read, not a cache or a partial projection.
    pub async fn normal_search_candidate_context(
        &self,
        request: &crate::projections::ScopeCurrentRequest,
        candidate: &NormalSearchCandidateRequest,
    ) -> Result<NormalSearchReadContext, StoreError> {
        self.normal_search_context(request, Some(candidate)).await
    }

    async fn normal_search_context(
        &self,
        request: &crate::projections::ScopeCurrentRequest,
        candidate: Option<&NormalSearchCandidateRequest>,
    ) -> Result<NormalSearchReadContext, StoreError> {
        let before = self.validate_live_state(false)?;
        let frontier = before.frontier;
        let state = self.state_read()?;
        let scope = state.scope_current_context(request)?;
        let mut rows = state.normal_search_control_rows()?;
        if let Some(candidate) = candidate {
            normal_search_validate_candidate_request(candidate)?;
            let references = candidate.identifiers.iter().cloned().collect();
            rows.extend(state.normal_search_reference_rows(
                &references,
                candidate.include_derived_candidate_rows,
            )?);
            if candidate.include_procedure_route {
                rows.extend(self.lock_sqlite()?.normal_search_route_scope_rows(
                    candidate.task_id,
                    candidate.repository_id,
                    candidate.worktree_id,
                )?);
            }
        }
        normal_search_dedup_rows(&mut rows)?;
        normal_search_expand_dependencies(&state, &mut rows, candidate)?;
        let scope_references = normal_search_permission_scope_references(&rows, candidate);
        rows.extend(state.normal_search_reference_rows(&scope_references, false)?);
        drop(state);
        normal_search_dedup_rows(&mut rows)?;
        if self.validate_live_state(false)? != before {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(NormalSearchReadContext {
            frontier,
            scope,
            rows,
        })
    }

    fn confirmed_admission_frontier(&self) -> Result<u64, StoreError> {
        Ok(self.validate_live_state(false)?.frontier)
    }

    /// Resolve metadata locators only, under the already confirmed Search boundary.
    pub fn search_revision_witness_refs(
        &self,
        frontier: u64,
        source: &evertrace_domain::evidence::SourceInstanceId,
        revision: &evertrace_domain::evidence::SourceRevision,
        descriptor_seq: u64,
    ) -> Result<Option<Vec<evertrace_domain::ids::SourceObservationId>>, StoreError> {
        if self.confirmed_admission_frontier()? != frontier {
            return Ok(None);
        }
        if descriptor_seq == 0 || descriptor_seq > frontier {
            return Err(StoreError::InvalidInput);
        }
        let refs = if crate::session_import::is_session_import_source(source.as_str()) {
            self.state_read()?
                .archived_revision_witness_refs(source, revision)?
        } else {
            self.lock_sqlite()?
                .source_revision_capture_witness(descriptor_seq)?
                .into_iter()
                .collect()
        };
        Ok((self.confirmed_admission_frontier()? == frontier).then_some(refs))
    }

    pub async fn passive_source_current_context(
        &self,
        selection: &crate::projections::PassiveSourceSelection,
    ) -> Result<crate::projections::PassiveSourceCurrentContext, StoreError> {
        self.validated_current_read(|state, _| state.passive_source_current_context(selection))
            .await
    }

    async fn validated_current_read<T>(
        &self,
        read: impl FnOnce(&crate::projections::StoreState, bool) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let live = self.validate_live_state(false)?;
        let guard = self.state_read()?;
        let context = read(&guard, guard.has_failed_job())?;
        drop(guard);
        if self.physical_stamp()? != live {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(context)
    }

    /// Verify all projections and indexes match the committed journal frontier.
    pub async fn sync_frontier(&self) -> Result<u64, StoreError> {
        Ok(self.validate_live_state(true)?.frontier)
    }

    pub fn runtime_scheduler_view(&self) -> Result<crate::RuntimeSchedulerView, StoreError> {
        Ok(self.state_read()?.runtime_scheduler_view())
    }

    pub async fn project(&self) -> Result<ProjectionSnapshot, StoreError> {
        self.load_live_snapshot(true)
    }

    pub async fn project_current(&self, indexes: bool) -> Result<CurrentFacts, StoreError> {
        let live = self.validate_live_state(indexes)?;
        let fast = {
            let guard = self.state_read()?;
            guard.has_no_scope_purges() && guard.has_no_deleted_support_contracts()
        };
        if fast {
            let other_rows = self.lock_sqlite()?.hot_boot_object_rows()?;
            let guard = self.state_read()?;
            let facts = CurrentFacts::from_state_and_other_rows(live.frontier, other_rows, &guard)?;
            drop(guard);
            self._lock.validate_held()?;
            if self.physical_stamp()? != live {
                return Err(StoreError::StoreCorrupt);
            }
            return Ok(facts);
        }
        CurrentFacts::from_full_snapshot(self.load_live_snapshot(indexes)?)
    }

    fn load_live_snapshot(&self, check_indexes: bool) -> Result<ProjectionSnapshot, StoreError> {
        let live = self.validate_live_state(check_indexes)?;
        let rows = self.lock_sqlite()?.object_rows()?;
        if live.frontier > 0 && rows.is_empty() {
            return Err(StoreError::StoreCorrupt);
        }
        self._lock.validate_held()?;
        if self.physical_stamp()? != live {
            return Err(StoreError::StoreCorrupt);
        }
        Ok(ProjectionSnapshot {
            frontier: live.frontier,
            rows,
        })
    }

    pub async fn reconciliation_frontier(
        &self,
        limit: usize,
    ) -> Result<ReconciliationFrontier, StoreError> {
        self.project_current(false)
            .await?
            .reconciliation_frontier(limit)
    }

    pub async fn reconciliation_artifact_context(
        &self,
        descriptors: &[ReconciliationArtifactDescriptor],
        limit: usize,
    ) -> Result<ReconciliationArtifactFrontier, StoreError> {
        self.project_current(false)
            .await?
            .reconciliation_artifact_context(descriptors, limit)
    }

    pub async fn full_projection(&self) -> Result<ProjectionSnapshot, StoreError> {
        let rows = self.lock_sqlite()?.rows()?;
        crate::projections::reduce_journal(&rows)
    }

    pub async fn journal_rows(&self) -> Result<Vec<crate::JournalRow>, StoreError> {
        self.lock_sqlite()?.rows()
    }

    pub async fn project_at_frontier(
        &self,
        frontier: u64,
    ) -> Result<ProjectionSnapshot, StoreError> {
        let rows = self.lock_sqlite()?.rows_until(frontier)?;
        if frontier > rows.last().map_or(0, |row| row.seq) {
            return Err(StoreError::InvalidInput);
        }
        let end = rows.partition_point(|row| row.seq <= frontier);
        if frontier > 0 && rows.get(end.saturating_sub(1)).map(|row| row.seq) != Some(frontier) {
            return Err(StoreError::StoreCorrupt);
        }
        crate::projections::reduce_journal(&rows[..end])
    }

    pub async fn mark_gc(
        &self,
        runtime: &evertrace_capture::RuntimeSnapshot,
        shard: u8,
    ) -> Result<crate::optimize::GcRound, StoreError> {
        Ok(self
            .mark_gc_page(runtime, evertrace_capture::cas::CasGcCursor::new(shard))
            .await?
            .round)
    }

    pub async fn mark_gc_page(
        &self,
        runtime: &evertrace_capture::RuntimeSnapshot,
        mut cursor: evertrace_capture::cas::CasGcCursor,
    ) -> Result<crate::optimize::GcScanPage, StoreError> {
        if runtime.data_dir().map_err(|_| StoreError::InvalidInput)? != self._lock.data_dir() {
            return Err(StoreError::InvalidInput);
        }
        self._lock.validate_held()?;
        let guard = evertrace_capture::MaintenanceFence::open(self._lock.data_dir())
            .and_then(|fence| fence.exclusive())
            .map_err(|_| StoreError::Io)?;
        let cas = evertrace_capture::CasStore::open_existing(runtime.cas_dir.clone())
            .map_err(|_| StoreError::StoreCorrupt)?;
        let candidates = cas
            .gc_candidates(
                &guard,
                &mut cursor,
                crate::optimize::GC_MAX_FILES,
                crate::optimize::GC_MAX_BYTES,
            )
            .map_err(|_| StoreError::StoreCorrupt)?;
        drop(guard);
        cas.verify_gc_candidates(&candidates)
            .map_err(|_| StoreError::StoreCorrupt)?;
        let ids = candidates
            .iter()
            .map(|candidate| candidate.digest.as_hex())
            .collect();
        let authority = self.gc_authority(runtime, &ids).await?;
        self._lock.validate_held()?;
        let guard = evertrace_capture::MaintenanceFence::open(self._lock.data_dir())
            .and_then(|fence| fence.exclusive())
            .map_err(|_| StoreError::Io)?;
        authority.revalidate(self._lock.data_dir())?;
        evertrace_capture::CasStore::validate_gc_candidates(&guard, &candidates)
            .map_err(|_| StoreError::StoreCorrupt)?;
        let mut references = authority.references;
        references.extend(self.gc_spool_references(runtime, &ids)?);
        Ok(crate::optimize::GcScanPage {
            cursor,
            round: crate::optimize::GcRound::mark(
                candidates,
                &references,
                self.frontier(),
                std::time::Instant::now(),
            ),
        })
    }

    #[cfg(test)]
    pub(crate) async fn historical_cas_refs_intersect(
        &self,
        candidates: &std::collections::BTreeSet<String>,
    ) -> Result<std::collections::BTreeSet<String>, StoreError> {
        crate::optimize::historical_cas_refs(
            &self.sqlite,
            self.frontier(),
            candidates,
            &std::collections::BTreeMap::new(),
            None,
        )
        .await
    }

    pub async fn sweep_gc(
        &self,
        runtime: &evertrace_capture::RuntimeSnapshot,
        job_id: evertrace_domain::ids::JobId,
        round: &crate::optimize::GcRound,
    ) -> Result<crate::optimize::GcReport, StoreError> {
        if runtime.data_dir().map_err(|_| StoreError::InvalidInput)? != self._lock.data_dir() {
            return Err(StoreError::InvalidInput);
        }
        self._lock.validate_held()?;
        let ids = round.candidates();
        let authority = self.gc_authority(runtime, &ids).await?;
        self._lock.validate_held()?;
        let guard = evertrace_capture::MaintenanceFence::open(self._lock.data_dir())
            .and_then(|fence| fence.exclusive())
            .map_err(|_| StoreError::Io)?;
        authority.revalidate(self._lock.data_dir())?;
        let mut references = authority.references;
        references.extend(self.gc_spool_references(runtime, &ids)?);
        let candidates = round.sweep_candidates(&guard, &references, std::time::Instant::now())?;
        let report = crate::optimize::delete_and_report(
            self._lock.data_dir(),
            &guard,
            job_id,
            round,
            &candidates,
            self.frontier(),
        )?;
        drop(guard);
        self._lock.validate_held()?;
        crate::optimize::conservative_prune(
            self._lock.data_dir(),
            &self.sqlite,
            &self.vector_index,
            report,
        )
        .await
    }

    pub(crate) async fn gc_authority(
        &self,
        runtime: &evertrace_capture::RuntimeSnapshot,
        candidates: &std::collections::BTreeSet<String>,
    ) -> Result<GcAuthority, StoreError> {
        if runtime.data_dir().map_err(|_| StoreError::InvalidInput)? != self._lock.data_dir() {
            return Err(StoreError::InvalidInput);
        }
        let snapshot = self.project().await?;
        let distilled = crate::optimize::distilled_hook_session_watermarks(&snapshot)?;
        let hook_expiry_cutoff_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_micros()).ok())
            .map(|now_us| now_us.saturating_sub(crate::optimize::HOOK_CAS_RETENTION_US));
        let mut refs = crate::optimize::historical_cas_refs(
            &self.sqlite,
            self.frontier(),
            candidates,
            &distilled,
            hook_expiry_cutoff_us,
        )
        .await?;
        refs.extend(snapshot.live_cas_refs_intersect_with_hook_expiry(
            candidates,
            &distilled,
            hook_expiry_cutoff_us,
        )?);
        let mut authority = GcAuthority {
            references: refs,
            backup_root: None,
            backup_names: Vec::new(),
            backups: Vec::new(),
        };
        let backups = self._lock.data_dir().join("backups");
        let backups_present = match std::fs::symlink_metadata(&backups) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err(StoreError::Io),
        };
        if backups_present {
            let root = evertrace_capture::confined_read::ConfinedRoot::open_owned_private(&backups)
                .map_err(|_| StoreError::StoreCorrupt)?;
            let entries = root
                .list_directory(
                    None,
                    64,
                    std::time::Instant::now() + std::time::Duration::from_secs(5),
                )
                .map_err(|_| StoreError::StoreCorrupt)?;
            for entry in entries {
                let id = entry
                    .name
                    .strip_prefix("backup-")
                    .ok_or(StoreError::StoreCorrupt)?
                    .parse()
                    .map_err(|_| StoreError::StoreCorrupt)?;
                let verification =
                    crate::backup::prepare_backup_verification(self._lock.data_dir(), id)
                        .map_err(|_| StoreError::StoreCorrupt)?;
                authority
                    .references
                    .extend(verification.cas_refs_intersect(candidates));
                authority.backup_names.push(entry.name);
                authority.backups.push(verification);
            }
            root.revalidate_stable()
                .map_err(|_| StoreError::StoreCorrupt)?;
            authority.backup_root = Some(root);
        }
        Ok(authority)
    }

    fn gc_spool_references(
        &self,
        runtime: &evertrace_capture::RuntimeSnapshot,
        candidates: &std::collections::BTreeSet<String>,
    ) -> Result<std::collections::BTreeSet<String>, StoreError> {
        let limits = runtime
            .spool_limits()
            .map_err(|_| StoreError::InvalidInput)?;
        let spool =
            evertrace_capture::DurableSpool::open_read_only(runtime.spool_dir.clone(), limits)
                .map_err(|_| StoreError::StoreCorrupt)?;
        spool
            .gc_cas_refs_intersect(
                candidates,
                limits.max_main_files as usize,
                limits.high_watermark_bytes,
            )
            .map_err(|_| StoreError::StoreCorrupt)
    }

    pub async fn object_rows(&self) -> Result<Vec<crate::ObjectRow>, StoreError> {
        self.lock_sqlite()?.object_rows()
    }

    pub async fn relation_rows(&self) -> Result<Vec<crate::RelationProjectionRow>, StoreError> {
        self.lock_sqlite()?.relation_rows()
    }

    pub async fn search_rows(&self) -> Result<Vec<crate::SearchProjectionRow>, StoreError> {
        self.lock_sqlite()?.search_rows()
    }
}

impl ClosedJournalWriter {
    pub fn stage_backup(
        self,
        config_path: PathBuf,
        runtime: evertrace_capture::RuntimeSnapshot,
        backup_job_id: evertrace_domain::ids::JobId,
        snapshot: ProjectionSnapshot,
        table_states: crate::BackupTableStates,
        boundary: crate::backup::BackupFrozenBoundary,
    ) -> (
        Self,
        Result<crate::backup::BackupStaging, crate::BackupError>,
    ) {
        if self.lock.validate_held().is_err() {
            return (self, Err(crate::BackupError::IdentityChanged));
        }
        let data_dir = match runtime.data_dir() {
            Ok(data_dir) => data_dir.to_owned(),
            Err(_) => return (self, Err(crate::BackupError::InvalidInput)),
        };
        let result = crate::backup::prepare_backup(
            (&data_dir, &crate::connection::native_root(&data_dir)),
            (&config_path, &runtime),
            backup_job_id,
            &snapshot,
            table_states,
            boundary,
        )
        .and_then(crate::backup::stage_backup);
        if self.lock.validate_held().is_err() {
            if let Ok(staging) = &result {
                let _ = crate::backup::discard_backup(staging);
            }
            return (self, Err(crate::BackupError::IdentityChanged));
        }
        (self, result)
    }

    pub async fn verify_staged_backup(
        &self,
        staging: &crate::backup::BackupStaging,
    ) -> Result<crate::BackupSummary, crate::BackupError> {
        if self.lock.validate_held().is_err() {
            return Err(crate::BackupError::IdentityChanged);
        }
        let result = crate::backup::verify_staged_backup(staging).await;
        if self.lock.validate_held().is_err() {
            return Err(crate::BackupError::IdentityChanged);
        }
        result
    }

    pub fn publish_staged_backup(
        self,
        staging: crate::backup::BackupStaging,
        summary: crate::BackupSummary,
    ) -> (Self, Result<crate::BackupSummary, crate::BackupError>) {
        if self.lock.validate_held().is_err() {
            return (self, Err(crate::BackupError::IdentityChanged));
        }
        let result = crate::backup::publish_backup(staging, summary);
        if self.lock.validate_held().is_err() {
            return (self, Err(crate::BackupError::IdentityChanged));
        }
        (self, result)
    }

    pub fn discard_staged_backup(
        &self,
        staging: &crate::backup::BackupStaging,
    ) -> Result<(), crate::backup::BackupError> {
        crate::backup::discard_backup(staging)
    }

    pub async fn reopen(mut self) -> Result<JournalWriter, StoreError> {
        let writer = JournalWriter::open_with_lock(self.lock, self.readers.clone()).await?;
        drop(self.guard.take());
        Ok(writer)
    }

    pub(crate) async fn open_restore_candidate(
        mut self,
        candidate: &Path,
    ) -> Result<JournalWriter, StoreError> {
        self.lock.validate_held()?;
        if candidate.parent() != self.lock.data_dir.parent() {
            return Err(StoreError::InvalidPath);
        }
        crate::connection::prepare_native_root(candidate)?;
        let readers = StoreReadHandle::open(candidate);
        let writer = JournalWriter::open_at_with_lock(self.lock, candidate, readers).await?;
        drop(self.guard.take());
        Ok(writer)
    }
}

fn reserve_range(next_seq: &mut u64, count: u16) -> Result<u64, StoreError> {
    if count == 0 {
        return Err(StoreError::InvalidInput);
    }
    let first = *next_seq;
    *next_seq = next_seq
        .checked_add(u64::from(count))
        .ok_or(StoreError::StoreCorrupt)?;
    Ok(first)
}

fn validate_lexical_data_dir(path: &Path) -> Result<(), StoreError> {
    if !path.is_absolute()
        || path.parent().is_none()
        || path.file_name().is_none()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(StoreError::InvalidPath);
    }
    Ok(())
}

fn validate_parent(path: &Path) -> Result<(), StoreError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| StoreError::Io)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(StoreError::InvalidType);
    }
    Ok(())
}

fn ensure_data_root(path: &Path, parent: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_data_root_metadata(&metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder
                .mode(0o700)
                .create(path)
                .map_err(|_| StoreError::Io)?;
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| StoreError::Io)?;
            validate_data_root_metadata(&fs::symlink_metadata(path).map_err(|_| StoreError::Io)?)
        }
        Err(_) => Err(StoreError::Io),
    }
}

fn validate_data_root_metadata(metadata: &fs::Metadata) -> Result<(), StoreError> {
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(StoreError::InvalidType);
    }
    if metadata.uid() != current_uid()? {
        return Err(StoreError::WrongOwner);
    }
    if metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(StoreError::InvalidPermissions);
    }
    Ok(())
}

fn sibling_lock_path(data_dir: &Path) -> Result<PathBuf, StoreError> {
    let parent = data_dir.parent().ok_or(StoreError::InvalidPath)?;
    let mut name = OsString::from(data_dir.file_name().ok_or(StoreError::InvalidPath)?);
    name.push(".writer.lock");
    Ok(parent.join(name))
}

fn validate_lock_metadata(metadata: &fs::Metadata) -> Result<(), StoreError> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(StoreError::InvalidType);
    }
    if metadata.uid() != current_uid()? {
        return Err(StoreError::WrongOwner);
    }
    if metadata.permissions().mode() & 0o777 != 0o600 {
        return Err(StoreError::InvalidPermissions);
    }
    Ok(())
}

fn validate_lock_identity(path: &Path, file: &File) -> Result<(), StoreError> {
    let path_metadata = fs::symlink_metadata(path).map_err(|_| StoreError::Io)?;
    let file_metadata = file.metadata().map_err(|_| StoreError::Io)?;
    validate_lock_metadata(&path_metadata)?;
    validate_lock_metadata(&file_metadata)?;
    if path_metadata.dev() != file_metadata.dev() || path_metadata.ino() != file_metadata.ino() {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn current_uid() -> Result<u32, StoreError> {
    fs::metadata("/proc/self")
        .map(|metadata| metadata.uid())
        .map_err(|_| StoreError::Io)
}

#[cfg(test)]
mod tests {
    use std::{str::FromStr, time::Duration};

    use evertrace_domain::{
        evidence::{IdentityStrength, SourceInstanceId, SourceRevision},
        ids::{CaptureReceiptId, CommandId, ExecutionLaneId, RepositoryId},
        repository::{FilesystemIdentity, GitObjectFormat, PathObservation, RepositoryInstance},
        work::{
            AdmissionFailureObservability, CaptureReceipt, CoverageLevel, ExecutionLane,
            LaneStatus, LivenessState, OrderingIntegrity, PairingIntegrity, PayloadIntegrity,
            SourceCoverage,
        },
    };

    use super::*;
    use crate::{
        DirtyTarget, DirtyTargetKind, JournalEventDraft, JournalPayload, SourceCloseRange,
        SourceCloseReconciliation, reduce_journal,
    };

    async fn read_journal_frontier(sqlite: &SqliteHandle) -> Result<u64, StoreError> {
        Ok(sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .rows()?
            .last()
            .map(|row| row.seq)
            .unwrap_or(0))
    }

    async fn append_rows(
        sqlite: &SqliteHandle,
        rows: &[crate::JournalRow],
    ) -> Result<(), StoreError> {
        sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .append_rows_for_test(rows)
    }

    async fn overwrite_rows(
        sqlite: &SqliteHandle,
        rows: &[crate::JournalRow],
    ) -> Result<(), StoreError> {
        sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .overwrite_rows_for_test(rows)
    }

    async fn read_command_rows(
        sqlite: &SqliteHandle,
        command_id: CommandId,
    ) -> Result<Vec<crate::JournalRow>, StoreError> {
        sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .committed_rows(command_id)
    }

    async fn clear_object_rows(sqlite: &SqliteHandle) -> Result<(), StoreError> {
        sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .clear_object_rows_for_test()
    }

    async fn insert_object_row(sqlite: &SqliteHandle, row: &ObjectRow) -> Result<(), StoreError> {
        sqlite
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .insert_object_row_for_test(row)
    }

    fn commit_epoch(writer: &JournalWriter) -> Result<u64, StoreError> {
        Ok(writer
            .projection_handle()
            .lock()
            .map_err(|_| StoreError::StoreCorrupt)?
            .stamp()?
            .commit_epoch)
    }

    #[tokio::test]
    async fn startup_admission_failure_precedes_missing_objects_repair() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let seed = JournalCommand::new(
            CommandId::from_str("01890f47-6a4a-7cc1-98b9-01890f476a81").unwrap(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "objects-v1",
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::ObjectsProjection,
                    target_id: "seed-before-corrupt".into(),
                    algorithm_revision: "objects-v1".into(),
                    source_watermark: 0,
                }),
            )],
        )
        .unwrap();
        writer.commit(&seed, 1).await.unwrap();
        let (lane, _) = capture_pair(
            ExecutionLaneId::new_v7(),
            CaptureReceiptId::new_v7(),
            1,
            None,
        );
        let command = capture_command("01890f47-6a4a-7cc1-98b9-01890f476a82", lane, None);
        let rows =
            rows_for_append(&prepare_command(&command).unwrap(), writer.next_seq, 0).unwrap();
        crate::journal::validate_journal_rows(&rows).unwrap();
        append_rows(&writer.projection_handle(), &rows)
            .await
            .unwrap();
        let journal_before = writer.journal_rows().await.unwrap();
        clear_object_rows(&writer.projection_handle())
            .await
            .unwrap();
        drop(writer);
        assert!(matches!(
            JournalWriter::open(&root).await,
            Err(StoreError::StoreCorrupt)
        ));
        let state = SqliteState::open(&root).unwrap();
        assert_eq!(state.rows().unwrap(), journal_before);
        assert!(state.object_rows().unwrap().is_empty());
    }

    #[tokio::test]
    async fn projection_stamp_rejects_replaced_native_directory_with_same_versions() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("data");
        let writer = JournalWriter::open(&root).await.unwrap();
        writer.sync_frontier().await.unwrap();
        assert_eq!(
            writer.read_diagnostics().await.tables[0].checkpoint,
            Some(writer.frontier())
        );
        let _ = commit_epoch(&writer).unwrap();
        let native = crate::connection::native_root(&root);
        let moved = root.join("previous-store");
        fs::rename(&native, &moved).unwrap();
        DirBuilder::new().mode(0o700).create(&native).unwrap();
        let database = native.join(crate::sqlite_state::SQLITE_FILE_NAME);
        fs::copy(moved.join(crate::sqlite_state::SQLITE_FILE_NAME), &database).unwrap();
        assert_eq!(
            fs::read(&database).unwrap(),
            fs::read(moved.join(crate::sqlite_state::SQLITE_FILE_NAME)).unwrap()
        );
        assert_eq!(
            writer.projection_handle().lock().unwrap().revalidate(),
            Err(StoreError::StoreCorrupt)
        );
        assert!(matches!(
            writer
                .normal_search_current_context(&Default::default())
                .await,
            Err(StoreError::StoreCorrupt)
        ));
        assert!(matches!(
            writer.reconciliation_frontier(8).await,
            Err(StoreError::StoreCorrupt)
        ));
        assert!(matches!(
            writer.reconciliation_artifact_context(&[], 8).await,
            Err(StoreError::StoreCorrupt)
        ));
        assert_eq!(writer.sync_frontier().await, Err(StoreError::StoreCorrupt));
        assert!(matches!(
            writer.capture_current_context(None, None, 8).await,
            Err(StoreError::StoreCorrupt)
        ));
        assert!(
            writer
                .scope_current_context(&Default::default())
                .await
                .is_err()
        );
        assert!(
            writer
                .passive_source_current_context(&crate::PassiveSourceSelection::Session(
                    "missing".into()
                ))
                .await
                .is_err()
        );
        assert_eq!(
            writer.project_objects().await,
            Err(StoreError::StoreCorrupt)
        );
        assert_eq!(commit_epoch(&writer), Err(StoreError::StoreCorrupt));
    }

    #[tokio::test]
    async fn diagnostics_read_existing_tables_without_repair() {
        let temp = tempfile::tempdir().unwrap();
        let mut writer = JournalWriter::open(&temp.path().join("data"))
            .await
            .unwrap();
        let seed = JournalCommand::new(
            CommandId::from_str("01890f47-6a4a-7cc1-98b9-01890f476a89").unwrap(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "objects-v1",
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::ObjectsProjection,
                    target_id: "diagnostics-seed".into(),
                    algorithm_revision: "objects-v1".into(),
                    source_watermark: 0,
                }),
            )],
        )
        .unwrap();
        writer.commit(&seed, 1).await.unwrap();
        let before = writer.backup_table_states().await.unwrap();
        let read = writer.read_diagnostics().await;
        assert!(
            read.tables
                .iter()
                .all(|table| table.schema_matches == Some(true))
        );
        assert_eq!(read.fts_index_present, Some(true));
        assert!(read.objects.is_some());
        assert_eq!(writer.backup_table_states().await.unwrap(), before);
        writer.sync_frontier().await.unwrap();
        writer
            .projection_handle()
            .lock()
            .unwrap()
            .drop_search_fts_for_test()
            .unwrap();
        assert_eq!(
            writer.read_diagnostics().await.fts_index_present,
            Some(false)
        );
        writer
            .projection_handle()
            .lock()
            .unwrap()
            .clear_search_rows_for_test()
            .unwrap();
        assert!(writer.sync_frontier().await.is_err());
        let epoch = commit_epoch(&writer).unwrap();
        let read = writer.read_diagnostics().await;
        assert_eq!(read.tables[3].checkpoint, None);
        assert_eq!(commit_epoch(&writer).unwrap(), epoch);
        let objects = writer.project_objects().await.unwrap();
        assert_eq!(objects.frontier, writer.frontier());
        assert_eq!(commit_epoch(&writer).unwrap(), epoch);
        writer
            .projection_handle()
            .lock()
            .unwrap()
            .set_meta_frontier_for_test(objects.frontier + 1)
            .unwrap();
        let read = writer.read_diagnostics().await;
        assert_eq!(read.tables[1].checkpoint, Some(objects.frontier + 1));
        assert!(read.objects.is_some());
        assert_eq!(
            writer.sync_objects_frontier().await,
            Err(StoreError::StoreCorrupt)
        );
        assert_eq!(
            writer
                .projection_handle()
                .lock()
                .unwrap()
                .meta_frontier()
                .unwrap(),
            objects.frontier + 1
        );
        writer
            .projection_handle()
            .lock()
            .unwrap()
            .set_meta_frontier_for_test(objects.frontier)
            .unwrap();
        let malformed = ObjectRow {
            row_id: "diagnostic:malformed".into(),
            row_class: Some(crate::objects::ObjectRowClass::Runtime),
            payload_json: Some("{}".into()),
            ..ObjectRow::default()
        };
        insert_object_row(&writer.projection_handle(), &malformed)
            .await
            .unwrap();
        let read = writer.read_diagnostics().await;
        assert_eq!(read.tables[1].checkpoint, Some(objects.frontier));
        assert!(read.objects.is_none());
        clear_object_rows(&writer.projection_handle())
            .await
            .unwrap();
        assert!(writer.project_objects().await.is_err());
    }

    fn capture_pair(
        lane_id: ExecutionLaneId,
        receipt_id: CaptureReceiptId,
        lane_revision: u32,
        predecessor_receipt: Option<CaptureReceiptId>,
    ) -> (ExecutionLane, CaptureReceipt) {
        let lane = ExecutionLane {
            execution_lane_id: lane_id,
            lane_revision,
            predecessor_revision: lane_revision.checked_sub(1).filter(|_| lane_revision > 1),
            host_session_id: "session-a".into(),
            agent_id: "agent-a".into(),
            host_lane_key: "lane-a".into(),
            incarnation_ref: "incarnation-a".into(),
            parent_lane_id: None,
            parent_host_lane_key: None,
            spawn_event_ref: Some("spawn-a".into()),
            terminal_event_ref: None,
            termination_evidence_refs: Vec::new(),
            delegated_goal_ref: None,
            delegated_target_refs: Vec::new(),
            delegated_acceptance_refs: Vec::new(),
            status: LaneStatus::Active,
            terminal_kind: None,
            liveness_state: LivenessState::Live,
            liveness_probe_refs: Vec::new(),
            finalized: false,
            event_watermark: 0,
            adapter_manifest_ids: vec!["manifest-a".into()],
            active_capture_receipt_revision_id: receipt_id,
            coverage_level: CoverageLevel::Opaque,
            source_coverage: SourceCoverage::Open,
            pairing_integrity: PairingIntegrity::Unavailable,
            payload_integrity: PayloadIntegrity::Unavailable,
            ordering_integrity: OrderingIntegrity::Unavailable,
            reasoning_visibility: Vec::new(),
            operation_ids: Vec::new(),
            correction_reason: None,
        };
        let receipt = CaptureReceipt {
            capture_receipt_revision_id: receipt_id,
            execution_lane_id: lane_id,
            predecessor_revision_id: predecessor_receipt,
            adapter_manifest_ids: vec!["manifest-a".into()],
            eligible_event_manifest_refs: Vec::new(),
            source_revision_refs: Vec::new(),
            source_close_watermark_refs: Vec::new(),
            source_close_reconciliation_refs: Vec::new(),
            admission_failure_evidence_refs: Vec::new(),
            admission_failure_observability: AdmissionFailureObservability::Unavailable,
            identity_strength: IdentityStrength::SynthesizedBestEffort,
            delegation_start_seen: false,
            child_session_linked: false,
            child_session_id: None,
            parent_session_end_seen: false,
            lifecycle_end_seen: false,
            terminal_event_kind: None,
            terminal_event_ref: None,
            termination_evidence_refs: Vec::new(),
            source_closed_refs: Vec::new(),
            liveness_probe_refs: Vec::new(),
            finalization_reason: None,
            first_sequence: None,
            last_sequence: None,
            sequence_gaps: Vec::new(),
            capture_gap_marker_refs: Vec::new(),
            capture_outage_interval_refs: Vec::new(),
            tool_calls_seen: Vec::new(),
            tool_results_seen: Vec::new(),
            unmatched_tool_call_ids: Vec::new(),
            unmatched_tool_result_ids: Vec::new(),
            payload_truncations: Vec::new(),
            redaction_refs: Vec::new(),
            corrupt_payload_refs: Vec::new(),
            unsupported_record_types: Vec::new(),
            import_watermark: 0,
            finalized: false,
            coverage_level: CoverageLevel::Opaque,
            source_coverage: SourceCoverage::Open,
            pairing_integrity: PairingIntegrity::Unavailable,
            payload_integrity: PayloadIntegrity::Unavailable,
            ordering_integrity: OrderingIntegrity::Unavailable,
            reasoning_visibility: Vec::new(),
            exact_byte_replay: false,
            resolver_version: 1,
        };
        (lane, receipt)
    }

    fn capture_command(
        command_id: &str,
        lane: ExecutionLane,
        receipt: Option<CaptureReceipt>,
    ) -> JournalCommand {
        let mut events = vec![JournalEventDraft::runtime(
            1,
            [1; 32],
            "capture-v1",
            JournalPayload::ExecutionLaneRecorded(Box::new(lane)),
        )];
        if let Some(receipt) = receipt {
            events.push(JournalEventDraft::runtime(
                1,
                [1; 32],
                "capture-v1",
                JournalPayload::CaptureReceiptRecorded(Box::new(receipt)),
            ));
        }
        JournalCommand::new(CommandId::from_str(command_id).unwrap(), events).unwrap()
    }

    #[test]
    fn reserved_sequences_may_leave_gaps_without_reuse_in_one_writer() {
        let mut next = 10;
        assert_eq!(reserve_range(&mut next, 2), Ok(10));
        assert_eq!(next, 12);
        assert_eq!(reserve_range(&mut next, 1), Ok(12));
        assert_eq!(next, 13);
    }

    #[tokio::test]
    async fn injected_precommit_and_lost_ack_boundaries_are_retry_safe() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let command = JournalCommand::new(
            CommandId::from_str("01890f47-6a4a-7cc1-98b9-01890f476a7a").unwrap(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "objects-v1",
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::ObjectsProjection,
                    target_id: "fault-boundary".into(),
                    algorithm_revision: "objects-v1".into(),
                    source_watermark: 1,
                }),
            )],
        )
        .unwrap();
        let prepared = prepare_command(&command).unwrap();

        assert!(
            writer
                .committed_command(command.command_id())
                .await
                .unwrap()
                .is_none()
        );
        let abandoned = reserve_range(&mut writer.next_seq, prepared.event_count).unwrap();
        let committed_frontier = read_journal_frontier(&writer.projection_handle())
            .await
            .unwrap();
        assert!(writer.next_seq > abandoned);
        assert_eq!(writer.frontier(), committed_frontier);
        assert_eq!(
            writer.read_diagnostics().await.tables[0].checkpoint,
            Some(committed_frontier)
        );
        assert_eq!(
            writer.sync_objects_frontier().await.unwrap(),
            committed_frontier
        );
        assert_eq!(writer.sync_frontier().await.unwrap(), committed_frontier);
        let first_seq = reserve_range(&mut writer.next_seq, prepared.event_count).unwrap();
        assert_eq!(first_seq, abandoned + u64::from(prepared.event_count));
        let rows = rows_for_append(&prepared, first_seq, 2).unwrap();
        append_rows(&writer.projection_handle(), &rows)
            .await
            .unwrap();
        assert_eq!(
            writer.read_diagnostics().await.tables[0].checkpoint,
            Some(first_seq)
        );
        assert!(
            writer
                .committed_command(command.command_id())
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            writer.sync_objects_frontier().await,
            Err(StoreError::StoreCorrupt)
        );
        drop(writer);

        let mut reopened = JournalWriter::open(&root).await.unwrap();
        assert_eq!(reopened.sync_frontier().await.unwrap(), first_seq);
        assert_eq!(
            reopened.project_objects().await.unwrap(),
            reopened.full_projection().await.unwrap()
        );
        let replay = reopened.commit(&command, 3).await.unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.first_seq, first_seq);
        assert_eq!(replay.last_seq, first_seq);
        let inspected = reopened
            .committed_command(command.command_id())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(inspected.command_id, command.command_id());
        assert_eq!(inspected.event_ids, replay.event_ids);
        assert_eq!(inspected.payloads.len(), 1);
        assert_eq!(reopened.journal_rows().await.unwrap().len(), 1);
        let absent = CommandId::new_v7();
        let batch = reopened
            .committed_commands(&[absent, command.command_id(), command.command_id()])
            .await
            .unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[&command.command_id()], inspected);
        let mut partial = rows[0].clone();
        partial.ordinal = 1;
        partial.command_event_count = 2;
        partial.event_id.push_str("-partial");
        partial.seq = 100;
        append_rows(&reopened.projection_handle(), &[partial])
            .await
            .unwrap();
        assert!(
            reopened
                .committed_commands(&[command.command_id()])
                .await
                .is_err()
        );
        assert!(
            reopened
                .committed_command(command.command_id())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn conditional_commit_is_replay_first_and_compare_before_append() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let initial_frontier = writer.project().await.unwrap().frontier;
        let initial_epoch = commit_epoch(&writer).unwrap();
        let first = JournalCommand::new(
            CommandId::from_str("01890f47-6a4a-7cc1-98b9-01890f476a7b").unwrap(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "objects-v1",
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::ObjectsProjection,
                    target_id: "conditional-first".into(),
                    algorithm_revision: "objects-v1".into(),
                    source_watermark: initial_frontier,
                }),
            )],
        )
        .unwrap();
        let second = JournalCommand::new(
            CommandId::from_str("01890f47-6a4a-7cc1-98b9-01890f476a7c").unwrap(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "objects-v1",
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::ObjectsProjection,
                    target_id: "conditional-second".into(),
                    algorithm_revision: "objects-v1".into(),
                    source_watermark: initial_frontier,
                }),
            )],
        )
        .unwrap();

        let committed = writer
            .commit_if_frontier(&first, 1, initial_frontier)
            .await
            .unwrap();
        assert!(!committed.replayed);
        let after_first_epoch = commit_epoch(&writer).unwrap();
        assert_eq!(after_first_epoch, initial_epoch + 1);
        assert_eq!(
            read_command_rows(&writer.projection_handle(), first.command_id())
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(writer.commit(&first, 1).await.unwrap().replayed);
        assert_eq!(writer.sync_frontier().await.unwrap(), committed.last_seq);
        assert_eq!(commit_epoch(&writer).unwrap(), after_first_epoch);
        assert_eq!(
            writer.project_objects().await.unwrap(),
            writer.full_projection().await.unwrap()
        );
        assert_eq!(
            writer.commit(&second, -1).await,
            Err(StoreError::InvalidInput)
        );
        assert_eq!(commit_epoch(&writer).unwrap(), after_first_epoch);
        let replayed = writer
            .commit_if_frontier(&first, 2, initial_frontier)
            .await
            .unwrap();
        assert!(replayed.replayed);
        assert_eq!(replayed.first_seq, committed.first_seq);
        assert_eq!(commit_epoch(&writer).unwrap(), after_first_epoch);
        assert_eq!(
            writer
                .commit_if_frontier(&second, 2, initial_frontier)
                .await,
            Err(StoreError::StaleFrontier)
        );
        assert_eq!(commit_epoch(&writer).unwrap(), after_first_epoch);
        assert_eq!(writer.sync_frontier().await.unwrap(), committed.last_seq);
        assert_eq!(writer.journal_rows().await.unwrap().len(), 1);
        reserve_range(&mut writer.next_seq, 2).unwrap();
        assert_eq!(writer.frontier(), committed.last_seq);
        assert!(writer.next_seq > writer.frontier());
        let capture = writer.capture_current_context(None, None, 8).await.unwrap();
        assert_eq!(capture.frontier, committed.last_seq);
        assert!(capture.items.is_empty());
        let inbox = writer.inbox_current_context(None, 8, 64).await.unwrap();
        assert_eq!(inbox.frontier, committed.last_seq);
        assert!(inbox.items.is_empty());
        assert!(
            writer
                .scope_current_context(&Default::default())
                .await
                .unwrap()
                .facts
                .is_empty()
        );
        assert!(
            writer
                .passive_source_current_context(&crate::PassiveSourceSelection::Session(
                    "missing".into()
                ))
                .await
                .unwrap()
                .items
                .is_empty()
        );
        assert_eq!(commit_epoch(&writer).unwrap(), after_first_epoch);
        let appended = writer.commit(&second, 3).await.unwrap();
        reserve_range(&mut writer.next_seq, 2).unwrap();
        assert_eq!(writer.frontier(), appended.last_seq);
        assert!(writer.next_seq > writer.frontier());
        assert_eq!(
            writer.sync_objects_frontier().await.unwrap(),
            appended.last_seq
        );
        assert_eq!(
            writer.project_objects().await.unwrap(),
            writer.full_projection().await.unwrap()
        );
        let journal_before = writer.journal_rows().await.unwrap();
        let lagging = journal_before[..journal_before.len() - 1].to_vec();
        overwrite_rows(&writer.projection_handle(), &lagging)
            .await
            .unwrap();
        assert!(matches!(
            writer.inbox_current_context(None, 8, 64).await,
            Err(StoreError::StoreCorrupt)
        ));
        assert!(
            writer
                .scope_current_context(&Default::default())
                .await
                .is_err()
        );
        assert!(
            writer
                .passive_source_current_context(&crate::PassiveSourceSelection::Session(
                    "missing".into()
                ))
                .await
                .is_err()
        );
        assert!(matches!(
            writer.capture_current_context(None, None, 8).await,
            Err(StoreError::StoreCorrupt)
        ));
        overwrite_rows(&writer.projection_handle(), &journal_before)
            .await
            .unwrap();
        assert!(writer.capture_current_context(None, None, 8).await.is_ok());
        overwrite_rows(&writer.projection_handle(), &lagging)
            .await
            .unwrap();
        assert!(matches!(
            writer.capture_current_context(None, None, 8).await,
            Err(StoreError::StoreCorrupt)
        ));
    }

    #[tokio::test]
    async fn source_observation_replay_precedes_changed_guard_and_conflict_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let session_id = "019d0000-0000-7000-8000-0000000000e1";
        let source = SourceInstanceId::parse(format!(
            "session-rollout:{session_id}:019d0000-0000-7000-8000-0000000000e2"
        ))
        .unwrap();
        let source_revision = SourceRevision::parse("same-logical-revision").unwrap();
        let command_id = CommandId::new_v7();
        let request_id = evertrace_domain::ids::RequestId::new_v7();
        let source_reference = "native_session_source_observation:r494-replay".to_owned();
        let repository_id = RepositoryId::new_v7();
        let worktree_id = evertrace_domain::ids::WorktreeId::new_v7();
        let snapshot_id = evertrace_domain::ids::WorktreeSnapshotId::new_v7();
        let path_observation = |path: &str| evertrace_domain::repository::PathObservation {
            path: path.into(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec![source_reference.clone()],
        };
        let build_command = |source_fingerprint: String| {
            let repository = evertrace_domain::repository::RepositoryInstance {
                repository_id,
                repository_revision: 1,
                predecessor_revision: None,
                current_path: "/repo".into(),
                path_history: vec![path_observation("/repo")],
                git_common_dir_path: Some("/repo/.git".into()),
                common_dir_filesystem: Some(FilesystemIdentity {
                    device: 1,
                    inode: 2,
                }),
                object_format: Some(GitObjectFormat::Sha1),
                remote_fingerprints: Vec::new(),
                derived_from: None,
                identity_evidence_refs: vec![source_reference.clone()],
                recorded_at_us: 1,
                user_disabled: false,
                capability_state: None,
            };
            let worktree = evertrace_domain::repository::WorktreeInstance {
                worktree_instance_id: worktree_id,
                worktree_revision: 1,
                predecessor_revision: None,
                repository_instance_id: repository_id,
                kind: evertrace_domain::repository::WorktreeKind::Main,
                lifecycle: evertrace_domain::repository::WorktreeLifecycle::Active,
                current_path: Some("/repo".into()),
                path_history: vec![path_observation("/repo")],
                git_admin_path_history: vec![path_observation("/repo/.git")],
                git_registration_state:
                    evertrace_domain::repository::GitRegistrationState::Registered,
                current_snapshot_id: Some(snapshot_id),
                created_event_ref: source_reference.clone(),
                terminal_event_ref: None,
                recreated_from_worktree_instance_id: None,
                recorded_at_us: 1,
            };
            let snapshot = evertrace_domain::repository::WorktreeSnapshot {
                worktree_snapshot_id: snapshot_id,
                worktree_instance_id: worktree_id,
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
                evidence_refs: vec![source_reference.clone()],
                capture_status: evertrace_domain::repository::SnapshotCaptureStatus::Complete,
                omission_reasons: Vec::new(),
            };
            let metadata = crate::SessionMetadata {
                source_path: "/sessions/replay-source.jsonl".into(),
                source_format: "codex_rollout_jsonl_v1".into(),
                started_at_us: Some(1),
                ended_at_us: None,
                host: None,
                model_profile: None,
                title: None,
                is_subagent: false,
                source_missing: false,
                workspace_hint: Some("/repo".into()),
                repository_hint: None,
                worktree_hint: None,
                workspace_resolution_kind: crate::WorkspaceResolutionKind::Repository,
                resolved_repository_instance_id: Some(repository_id),
                resolved_worktree_instance_id: Some(worktree_id),
                repository_read_restrictions: Some(vec![repository_id]),
                prospective_origin: Some(crate::ProspectiveSourceOrigin {
                    snapshot_ref: Some(snapshot_id),
                    observed_end: 1,
                    record_start: Some(1),
                    closed: false,
                }),
                file_size: 1,
                file_mtime_us: 1,
                source_fingerprint,
                source_revision: source_revision.clone(),
                parser_version: 1,
                metadata_state: crate::MetadataState::Indexed,
            };
            let payloads = vec![
                JournalPayload::RepositoryInstanceRecorded(Box::new(repository)),
                JournalPayload::WorktreeInstanceRecorded(Box::new(worktree)),
                JournalPayload::WorktreeSnapshotRecorded(Box::new(snapshot)),
                JournalPayload::SessionImportEventRecorded(Box::new(crate::SessionImportEvent {
                    session_id: session_id.into(),
                    source_instance_id: Some(source.as_str().into()),
                    revision: 1,
                    predecessor_revision: None,
                    occurred_at_us: 1,
                    event: crate::SessionImportEventKind::MetadataObserved {
                        metadata: Box::new(metadata),
                    },
                })),
            ];
            JournalCommand::new(
                command_id,
                payloads
                    .into_iter()
                    .map(|payload| {
                        JournalEventDraft::runtime(1, [1; 32], "session_import_admin_v1", payload)
                    })
                    .collect(),
            )
            .unwrap()
        };
        let original = build_command(
            evertrace_capture::CasDigest::for_protected_bytes(b"source-a").to_string(),
        );
        let repository_selector = crate::session_import::SourceObservationRepositorySelector {
            identity: FilesystemIdentity {
                device: 1,
                inode: 2,
            },
            root_path: "/repo".into(),
            workspace_hints: std::collections::BTreeSet::from(["/repo".into()]),
            retained_repository_ids: std::collections::BTreeSet::new(),
        };
        let authority = writer
            .source_observation_authority_context(&repository_selector)
            .await
            .unwrap();
        let guard = crate::session_import::SourceObservationGuard::from_preparation(
            crate::session_import::SourceObservationGuardInput {
                selector: crate::session_import::SourceObservationGuardSelector {
                    session_id: session_id.into(),
                    source_instance_id: source.clone(),
                    source_revision: source_revision.clone(),
                    command_id,
                    s11: crate::session_import::SourceObservationS11Selector {
                        repository: repository_selector,
                        source_reference: source_reference.clone(),
                        worktree_entry_paths: std::collections::BTreeSet::from(["/repo".into()]),
                    },
                },
                source_slots: std::collections::BTreeMap::from([
                    (session_id.into(), None),
                    (source.as_str().into(), None),
                ]),
                source_progress: Vec::new(),
                target_revision_has_facts: false,
                raw_repositories: authority,
            },
            crate::session_import::SourceObservationS11Facts::default(),
        )
        .unwrap();
        let first = writer
            .commit_source_observation(&original, 1, guard.clone())
            .await
            .unwrap();
        let revoke = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                2,
                [1; 32],
                "session_import_admin_v1",
                JournalPayload::SessionImportEventRecorded(Box::new(crate::SessionImportEvent {
                    session_id: session_id.into(),
                    source_instance_id: Some(source.as_str().into()),
                    revision: 2,
                    predecessor_revision: Some(1),
                    occurred_at_us: 2,
                    event: crate::SessionImportEventKind::AccessDecision {
                        decision: crate::SessionAccessDecision::Revoked,
                        local_request_ref: request_id,
                        provenance_refs: vec![source_reference.clone()],
                    },
                })),
            )],
        )
        .unwrap();
        writer.commit(&revoke, 2).await.unwrap();
        let count_after_permission_change = writer.journal_rows().await.unwrap().len();
        let replay = writer
            .commit_source_observation(&original, 3, guard.clone())
            .await
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.first_seq, first.first_seq);
        assert_eq!(replay.last_seq, first.last_seq);
        let conflict = build_command(
            evertrace_capture::CasDigest::for_protected_bytes(b"source-b").to_string(),
        );
        assert_eq!(
            writer.commit_source_observation(&conflict, 3, guard).await,
            Err(StoreError::IdempotencyConflict)
        );
        assert_eq!(
            writer.journal_rows().await.unwrap().len(),
            count_after_permission_change
        );
    }

    #[tokio::test]
    async fn normal_search_candidate_context_accepts_an_unrelated_append_at_its_fresh_stamp() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let initial = writer
            .normal_search_current_context(&Default::default())
            .await
            .unwrap();
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "normal-search-test-v1",
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::ObjectsProjection,
                    target_id: "unrelated-normal-search-work".into(),
                    algorithm_revision: "normal-search-test-v1".into(),
                    source_watermark: 1,
                }),
            )],
        )
        .unwrap();
        let appended = writer.commit(&command, 2).await.unwrap();
        let fresh = writer
            .normal_search_candidate_context(
                &Default::default(),
                &NormalSearchCandidateRequest {
                    identifiers: vec!["not-a-current-object".into()],
                    task_id: None,
                    repository_id: None,
                    worktree_id: None,
                    include_procedure_route: false,
                    include_derived_candidate_rows: false,
                },
            )
            .await
            .unwrap();

        assert!(fresh.frontier > initial.frontier);
        assert_eq!(fresh.frontier, appended.last_seq);
        assert!(fresh.rows.is_empty());
    }

    #[tokio::test]
    async fn normal_search_procedure_candidate_syncs_intervening_native_route_input() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        writer
            .normal_search_current_context(&Default::default())
            .await
            .unwrap();
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "normal-search-test-v1",
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::ObjectsProjection,
                    target_id: "procedure-route-interleaving".into(),
                    algorithm_revision: "normal-search-test-v1".into(),
                    source_watermark: 1,
                }),
            )],
        )
        .unwrap();
        let appended = writer.commit(&command, 2).await.unwrap();

        let fresh = writer
            .normal_search_candidate_context(
                &Default::default(),
                &NormalSearchCandidateRequest {
                    identifiers: vec!["not-a-current-procedure".into()],
                    task_id: None,
                    repository_id: None,
                    worktree_id: None,
                    include_procedure_route: true,
                    include_derived_candidate_rows: false,
                },
            )
            .await
            .unwrap();

        assert_eq!(fresh.frontier, appended.last_seq);
    }

    #[tokio::test]
    async fn normal_search_candidate_context_rechecks_a_related_repository_successor() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let repository_id = RepositoryId::new_v7();
        let path = temp.path().join("repository").display().to_string();
        let repository = RepositoryInstance {
            repository_id,
            repository_revision: 1,
            predecessor_revision: None,
            current_path: path.clone(),
            path_history: vec![PathObservation {
                path: path.clone(),
                first_observed_at_us: 1,
                last_observed_at_us: 1,
                evidence_refs: vec!["normal-search-repository-evidence".into()],
            }],
            git_common_dir_path: Some(format!("{path}/.git")),
            common_dir_filesystem: Some(FilesystemIdentity {
                device: 1,
                inode: 1,
            }),
            object_format: Some(GitObjectFormat::Sha1),
            remote_fingerprints: Vec::new(),
            derived_from: None,
            identity_evidence_refs: vec!["normal-search-repository-identity".into()],
            recorded_at_us: 1,
            user_disabled: false,
            capability_state: None,
        };
        writer
            .commit(
                &JournalCommand::new(
                    CommandId::new_v7(),
                    vec![JournalEventDraft::runtime(
                        1,
                        [1; 32],
                        "normal-search-test-v1",
                        JournalPayload::RepositoryInstanceRecorded(Box::new(repository.clone())),
                    )],
                )
                .unwrap(),
                1,
            )
            .await
            .unwrap();
        let initial = writer
            .normal_search_current_context(&Default::default())
            .await
            .unwrap();
        let mut disabled = repository;
        disabled.repository_revision = 2;
        disabled.predecessor_revision = Some(1);
        disabled.recorded_at_us = 2;
        disabled.user_disabled = true;
        let mut disabled_event = JournalEventDraft::runtime(
            2,
            [1; 32],
            "normal-search-test-v1",
            JournalPayload::RepositoryInstanceRecorded(Box::new(disabled)),
        );
        disabled_event.source_kind = crate::command::SourceKind::Manual;
        let appended = writer
            .commit(
                &JournalCommand::new(CommandId::new_v7(), vec![disabled_event]).unwrap(),
                2,
            )
            .await
            .unwrap();
        let fresh = writer
            .normal_search_candidate_context(
                &Default::default(),
                &NormalSearchCandidateRequest {
                    identifiers: vec![repository_id.to_string()],
                    task_id: None,
                    repository_id: Some(repository_id),
                    worktree_id: None,
                    include_procedure_route: false,
                    include_derived_candidate_rows: false,
                },
            )
            .await
            .unwrap();
        let current = fresh
            .rows
            .iter()
            .find(|row| row.object_id.as_deref() == Some(repository_id.to_string().as_str()))
            .unwrap();
        let JournalPayload::RepositoryInstanceRecorded(current) =
            serde_json::from_str(current.payload_json.as_deref().unwrap()).unwrap()
        else {
            panic!("repository candidate expected");
        };

        assert!(fresh.frontier > initial.frontier);
        assert_eq!(fresh.frontier, appended.last_seq);
        assert!(current.user_disabled);
        assert_eq!(current.repository_revision, 2);
    }

    #[tokio::test]
    async fn consecutive_commits_keep_projections_atomic() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let mut last_seq = writer.sync_frontier().await.unwrap();
        let initial_epoch = commit_epoch(&writer).unwrap();
        for ordinal in 1..=3 {
            let command = JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    1,
                    [1; 32],
                    "objects-v1",
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::ObjectsProjection,
                        target_id: format!("consecutive-{ordinal}"),
                        algorithm_revision: "objects-v1".into(),
                        source_watermark: last_seq,
                    }),
                )],
            )
            .unwrap();
            let committed = writer.commit(&command, 2).await.unwrap();
            last_seq = committed.last_seq;
            assert_eq!(commit_epoch(&writer).unwrap(), initial_epoch + ordinal);
            assert!(writer.commit(&command, 3).await.unwrap().replayed);
            if ordinal == 1 {
                reserve_range(&mut writer.next_seq, 2).unwrap();
            }
        }
        let projected = writer.project().await.unwrap();
        assert_eq!(projected.frontier, last_seq);
        assert_eq!(projected, writer.full_projection().await.unwrap());
    }

    #[tokio::test]
    async fn large_committed_batch_is_atomic() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        writer.sync_objects_frontier().await.unwrap();
        let command = JournalCommand::new(
            CommandId::new_v7(),
            (1..=4096)
                .map(|value| {
                    JournalEventDraft::runtime(
                        1,
                        [1; 32],
                        "objects-v1",
                        JournalPayload::DirtyTarget(DirtyTarget {
                            target_kind: DirtyTargetKind::ObjectsProjection,
                            target_id: format!("batch-{value:0>250}"),
                            algorithm_revision: "objects-v1".into(),
                            source_watermark: value,
                        }),
                    )
                })
                .collect(),
        )
        .unwrap();
        let committed = writer.commit(&command, 2).await.unwrap();
        assert_eq!(committed.event_ids.len(), 4096);
        assert_eq!(
            writer.sync_objects_frontier().await.unwrap(),
            committed.last_seq
        );
        assert_eq!(
            writer.project_objects().await.unwrap(),
            writer.full_projection().await.unwrap()
        );
    }

    #[tokio::test]
    async fn capture_transitions_are_validated_before_journal_append() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("store");
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let lane_id = ExecutionLaneId::new_v7();
        let first_receipt_id = CaptureReceiptId::new_v7();
        let (first_lane, first_receipt) = capture_pair(lane_id, first_receipt_id, 1, None);

        let orphan = capture_command(
            "01890f47-6a4a-7cc1-98b9-01890f476a7d",
            first_lane.clone(),
            None,
        );
        assert_eq!(
            writer.commit(&orphan, 1).await,
            Err(StoreError::InvalidInput)
        );
        assert_eq!(writer.journal_rows().await.unwrap().len(), 0);

        let initial = capture_command(
            "01890f47-6a4a-7cc1-98b9-01890f476a7e",
            first_lane.clone(),
            Some(first_receipt.clone()),
        );
        writer.commit(&initial, 1).await.unwrap();
        let after_initial = writer.journal_rows().await.unwrap().len();

        let repeated = capture_command(
            "01890f47-6a4a-7cc1-98b9-01890f476a7f",
            first_lane,
            Some(first_receipt),
        );
        assert_eq!(
            writer.commit(&repeated, 2).await,
            Err(StoreError::InvalidInput)
        );
        assert_eq!(writer.journal_rows().await.unwrap().len(), after_initial);

        let second_receipt_id = CaptureReceiptId::new_v7();
        let (mut successor_lane, successor_receipt) =
            capture_pair(lane_id, second_receipt_id, 2, Some(first_receipt_id));
        successor_lane.active_capture_receipt_revision_id = first_receipt_id;
        let mismatched = capture_command(
            "01890f47-6a4a-7cc1-98b9-01890f476a80",
            successor_lane,
            Some(successor_receipt),
        );
        assert_eq!(
            writer.commit(&mismatched, 2).await,
            Err(StoreError::InvalidInput)
        );
        assert_eq!(writer.journal_rows().await.unwrap().len(), after_initial);

        let third_receipt_id = CaptureReceiptId::new_v7();
        let (successor_lane, mut dangling_receipt) =
            capture_pair(lane_id, third_receipt_id, 2, Some(first_receipt_id));
        dangling_receipt.capture_gap_marker_refs = vec!["missing-gap".into()];
        let dangling = capture_command(
            "01890f47-6a4a-7cc1-98b9-01890f476a81",
            successor_lane,
            Some(dangling_receipt),
        );
        assert_eq!(
            writer.commit(&dangling, 2).await,
            Err(StoreError::InvalidInput)
        );
        assert_eq!(writer.journal_rows().await.unwrap().len(), after_initial);
    }

    #[test]
    fn restart_replay_rejects_cross_command_capture_pairing_and_proof_before_source() {
        let lane_id = ExecutionLaneId::new_v7();
        let receipt_id = CaptureReceiptId::new_v7();
        let (lane, receipt) = capture_pair(lane_id, receipt_id, 1, None);
        let lane_only = capture_command("01890f47-6a4a-7cc1-98b9-01890f476a82", lane.clone(), None);
        let receipt_only = JournalCommand::new(
            CommandId::from_str("01890f47-6a4a-7cc1-98b9-01890f476a83").unwrap(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "capture-v1",
                JournalPayload::CaptureReceiptRecorded(Box::new(receipt.clone())),
            )],
        )
        .unwrap();
        let mut split_rows = rows_for_append(&prepare_command(&lane_only).unwrap(), 1, 0).unwrap();
        split_rows.extend(rows_for_append(&prepare_command(&receipt_only).unwrap(), 2, 0).unwrap());
        assert!(matches!(
            StoreState::from_journal_rows(&split_rows),
            Err(StoreError::StoreCorrupt)
        ));
        assert_eq!(reduce_journal(&split_rows), Err(StoreError::StoreCorrupt));

        let paired = capture_command("01890f47-6a4a-7cc1-98b9-01890f476a84", lane, Some(receipt));
        let proof = SourceCloseReconciliation::new(
            "close-proof-before-source",
            lane_id,
            vec![SourceCloseRange {
                source_instance_id: SourceInstanceId::parse("source-before").unwrap(),
                source_revision: SourceRevision::parse("revision-before").unwrap(),
                eligible_event_manifest_refs: vec!["eligible-before".into()],
                first_sequence: 1,
                close_watermark: 1,
                observed_through_sequence: 1,
                admission_failure_observability: AdmissionFailureObservability::Complete,
                independent_reconciliation: None,
            }],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let proof_command = JournalCommand::new(
            CommandId::from_str("01890f47-6a4a-7cc1-98b9-01890f476a85").unwrap(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "capture-v1",
                JournalPayload::SourceCloseReconciliation(proof),
            )],
        )
        .unwrap();
        let mut proof_rows = rows_for_append(&prepare_command(&paired).unwrap(), 1, 0).unwrap();
        proof_rows
            .extend(rows_for_append(&prepare_command(&proof_command).unwrap(), 3, 0).unwrap());
        assert!(matches!(
            StoreState::from_journal_rows(&proof_rows),
            Err(StoreError::StoreCorrupt)
        ));
        assert_eq!(reduce_journal(&proof_rows), Err(StoreError::StoreCorrupt));
    }
    fn private_store_root(temp: &tempfile::TempDir) -> PathBuf {
        let root = temp.path().join("store");
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        root
    }

    fn chmod_private(path: &std::path::Path) {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    async fn read_frontier(readers: &StoreReadHandle) -> Result<u64, StoreError> {
        readers
            .read(|connection, _| crate::sqlite_state::read_persisted_frontier(connection))
            .await
    }

    #[tokio::test]
    async fn backup_close_and_reopen_publish_a_new_writer_incarnation() {
        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let readers = writer.read_handle();
        let first = readers.incarnation();
        assert_ne!(first, 0);
        read_frontier(&readers).await.unwrap();
        drop(readers.search_lease().await.unwrap());

        let guard = writer
            .quiesce_for_backup()
            .await
            .unwrap()
            .expect("no external reader holds the WAL");
        let closed = writer.close_for_backup(guard).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), read_frontier(&readers))
                .await
                .is_err()
        );

        let reopened = closed.reopen().await.unwrap();
        let second = readers.incarnation();
        assert_ne!(second, first);
        read_frontier(&readers).await.unwrap();
        drop(readers.search_lease().await.unwrap());
        assert_eq!(reopened.frontier(), reopened.frontier());
        drop(reopened);
    }

    #[tokio::test]
    async fn healthy_busy_checkpoint_keeps_the_writer_binding_usable() {
        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let readers = writer.read_handle();
        let incarnation = readers.incarnation();
        let command = JournalCommand::new(
            CommandId::from_str("01890f47-6a4a-7cc1-98b9-01890f476a7b").unwrap(),
            vec![JournalEventDraft::runtime(
                1,
                [1; 32],
                "objects-v1",
                JournalPayload::DirtyTarget(DirtyTarget {
                    target_kind: DirtyTargetKind::ObjectsProjection,
                    target_id: "busy-checkpoint".into(),
                    algorithm_revision: "objects-v1".into(),
                    source_watermark: 1,
                }),
            )],
        )
        .unwrap();
        writer.commit(&command, 1).await.unwrap();

        let path = crate::connection::sqlite_path(&root);
        let reader = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT COUNT(*) FROM journal_events", [], |row| row.get(0))
            .unwrap();
        assert!(writer.quiesce_for_backup().await.unwrap().is_none());
        writer.project().await.unwrap();
        assert_eq!(readers.incarnation(), incarnation);
        readers
            .read(|connection, _| crate::sqlite_state::read_persisted_frontier(connection))
            .await
            .unwrap();
        drop(readers.search_lease().await.unwrap());
        drop(reader);

        let frontier = writer.frontier();
        let guard = writer
            .quiesce_for_backup()
            .await
            .unwrap()
            .expect("the external transaction is gone");
        let writer = writer
            .close_for_backup(guard)
            .unwrap()
            .reopen()
            .await
            .unwrap();
        assert_eq!(writer.frontier(), frontier);
        drop(writer);
    }

    #[tokio::test]
    async fn external_sqlite_commit_prevents_backup_close() {
        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let readers = writer.read_handle();
        let external = rusqlite::Connection::open(crate::connection::sqlite_path(&root)).unwrap();
        external.execute_batch("PRAGMA user_version = 0").unwrap();
        drop(external);
        assert!(matches!(
            writer.quiesce_for_backup().await,
            Err(StoreError::StoreCorrupt)
        ));
        assert!(readers.journal_rows().await.is_err());
    }

    #[tokio::test]
    async fn failed_reopen_refuses_reads_until_a_new_binding_is_published() {
        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let readers = writer.read_handle();
        let guard = writer
            .quiesce_for_backup()
            .await
            .unwrap()
            .expect("nothing holds the WAL");
        let closed = writer.close_for_backup(guard).unwrap();
        fs::write(crate::connection::sqlite_path(&root), b"not a database").unwrap();
        assert!(closed.reopen().await.is_err());
        assert!(
            readers
                .read(|connection, _| crate::sqlite_state::read_persisted_frontier(connection))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn shared_writer_vector_index_supports_concurrent_search_quiesce_and_hard_purge_cleanup()
    {
        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let readers = writer.read_handle();
        let zvec_path =
            crate::connection::native_root(&root).join(crate::vector_index::VECTOR_INDEX_DIR);
        // Lazy open: no Zvec directory or initialization when unused.
        assert!(!zvec_path.exists());
        assert!(
            readers
                .search_vectors("embed-a".into(), vec![1.0, 0.0, 0.0, 0.0], None, 4)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(!zvec_path.exists());

        let frontier = writer.frontier();
        let mk = |row_id: &str, hash: &str, repo: &str, vec: Vec<f32>| {
            crate::vector_index::VectorUpsertEntry {
                row_id: row_id.into(),
                content_hash: hash.into(),
                object_kind: "work_episode".into(),
                repository_id: repo.into(),
                worktree_id: String::new(),
                task_id: String::new(),
                vector: vec,
            }
        };
        // Stale frontier rejects upsert atomically before touching Zvec.
        assert_eq!(
            writer.upsert_vectors(
                frontier + 1,
                "embed-a",
                4,
                &[mk("row:stale", "hs", "repo:1", vec![1.0, 0.0, 0.0, 0.0])],
            ),
            Err(StoreError::StaleFrontier)
        );
        assert!(!zvec_path.exists());

        assert_eq!(
            writer
                .upsert_vectors(
                    frontier,
                    "embed-a",
                    4,
                    &[
                        mk("row:keep", "h1", "repo:1", vec![1.0, 0.0, 0.0, 0.0]),
                        mk("row:purge", "h2", "repo:2", vec![0.0, 1.0, 0.0, 0.0]),
                    ],
                )
                .unwrap(),
            2
        );
        assert!(zvec_path.exists());

        // Live reads through StoreReadHandle and SearchIndex share the writer's Zvec handle (no LOCK conflict).
        let hits = readers
            .search_vectors("embed-a".into(), vec![1.0, 0.0, 0.0, 0.0], None, 2)
            .await
            .unwrap();
        assert_eq!(hits[0].row_id, "row:keep");
        let index = crate::SearchIndex::open_with_read_handle(&root, readers.clone())
            .await
            .unwrap();
        let snap = index.snapshot().await.unwrap();
        let snap_hits = snap
            .search_vectors(
                "embed-a",
                vec![0.0, 1.0, 0.0, 0.0],
                &crate::SearchHardFilter::default(),
                2,
            )
            .await
            .unwrap();
        assert_eq!(snap_hits[0].row_id, "row:purge");
        drop(snap);

        // Quiesce + close_for_backup cleanly flushes and releases the Zvec LOCK for offline inspection.
        let guard = writer
            .quiesce_for_backup()
            .await
            .unwrap()
            .expect("quiesce should succeed");
        let closed = writer.close_for_backup(guard).unwrap();
        let offline = crate::vector_index::ZvecVectorIndex::open_read_only(&zvec_path).unwrap();
        assert_eq!(offline.stats().unwrap().doc_count, 2);
        offline.try_close().unwrap();

        // Reopen stays lazy, then lazy shared search reads persisted vectors.
        let writer = closed.reopen().await.unwrap();
        assert!(writer.vector_index.read().unwrap().is_none());
        let after_reopen = readers
            .existing_vector_hashes(vec!["row:keep".into(), "row:purge".into()])
            .await
            .unwrap();
        assert_eq!(after_reopen.get("row:keep").map(String::as_str), Some("h1"));
        assert_eq!(
            after_reopen.get("row:purge").map(String::as_str),
            Some("h2")
        );

        // Hard-purge deletion + optimize verifies zero residuals for purged IDs and removes orphans outside live search_rows.
        writer
            .sync_vector_deletions_after_commit(&["row:purge".into()], &[], &[], true)
            .unwrap();
        assert!(
            readers
                .existing_vector_hashes(vec!["row:purge".into(), "row:keep".into()])
                .await
                .unwrap()
                .is_empty()
        );
        writer.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn vector_deletion_crash_recovery_reconciles_pending_cleanup_on_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let zvec_path =
            crate::connection::native_root(&root).join(crate::vector_index::VECTOR_INDEX_DIR);

        // Commit a real searchable Task so SQLite search_rows contains a live row_id.
        let task_id = evertrace_domain::ids::TaskId::new_v7();
        let rev_id = evertrace_domain::revision::RevisionId::new_v7();
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                1_000,
                [1u8; 32],
                "zvec-crash-recovery-test",
                JournalPayload::TaskRecorded(Box::new(evertrace_domain::work::Task {
                    task_id,
                    revision_id: rev_id,
                    predecessor_revision_id: None,
                    request_root_refs: vec!["req:zvec-recovery".into()],
                    canonical_goal: "Live task survives vector cleanup crash recovery".into(),
                    scope_memberships: Vec::new(),
                    identity_confidence: evertrace_domain::work::TaskIdentityConfidence::Explicit,
                    lifecycle: evertrace_domain::work::TaskLifecycle::Active,
                    continuation_of_task_id: None,
                    split_from_task_id: None,
                    split_into_task_ids: Vec::new(),
                    merged_from_task_ids: Vec::new(),
                    merged_into_task_id: None,
                    created_at_us: 1_000,
                    closed_at_us: None,
                    source_watermark: 1,
                })),
            )],
        )
        .unwrap();
        writer.commit(&command, 1_000).await.unwrap();
        let frontier = writer.frontier();
        let live_row_id = writer
            .search_rows()
            .await
            .unwrap()
            .into_iter()
            .next()
            .expect("committed task should materialize at least one live search_row")
            .row_id;
        let mk = |row_id: &str, hash: &str, vec: Vec<f32>| crate::vector_index::VectorUpsertEntry {
            row_id: row_id.into(),
            content_hash: hash.into(),
            object_kind: "task".into(),
            repository_id: String::new(),
            worktree_id: String::new(),
            task_id: task_id.to_string(),
            vector: vec,
        };
        assert_eq!(
            writer
                .upsert_vectors(
                    frontier,
                    "embed-a",
                    4,
                    &[
                        mk(&live_row_id, "h-live", vec![1.0, 0.0, 0.0, 0.0]),
                        mk(
                            "row:deleted-before-crash",
                            "h-del",
                            vec![0.0, 1.0, 0.0, 0.0]
                        ),
                    ],
                )
                .unwrap(),
            2
        );
        // Simulate a crash after pre-commit pending_cleanup marker + SQLite commit, before Zvec delete ran.
        crate::vector_index::mark_pending_cleanup(
            &zvec_path,
            &["row:deleted-before-crash".into()],
            &[],
            true,
        )
        .unwrap();
        assert!(crate::vector_index::has_pending_cleanup(&zvec_path));
        writer.shutdown().await.unwrap();

        // Standalone read-only handle skips dirty Zvec until writer recovery completes.
        let standalone = crate::StoreReadHandle::open_read_only(&root).await.unwrap();
        assert!(
            standalone
                .search_vectors("embed-a".into(), vec![0.0, 1.0, 0.0, 0.0], None, 4)
                .await
                .unwrap()
                .is_empty()
        );

        // Reopen reconciles pending_cleanup, keeps startup lazy, removes deleted vector, and preserves live vector.
        let reopened = JournalWriter::open(&root).await.unwrap();
        assert!(reopened.vector_index.read().unwrap().is_none());
        assert!(!crate::vector_index::has_pending_cleanup(&zvec_path));
        let readers = reopened.read_handle();
        let hashes = readers
            .existing_vector_hashes(vec![live_row_id.clone(), "row:deleted-before-crash".into()])
            .await
            .unwrap();
        assert_eq!(hashes.get(&live_row_id).map(String::as_str), Some("h-live"));
        assert!(!hashes.contains_key("row:deleted-before-crash"));
        reopened.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn incremental_and_batch_commits_match_full_projection_and_l0002() {
        use crate::{
            DirtyTarget, DirtyTargetKind, DurableJob, JobBudget, JobLease, JobStatus,
            JobTerminalAudit, JobTerminalOutcome, JobTerminalReason, NormalizationWatermark,
            OutboxEntry, SourceIngestWatermark,
        };
        use evertrace_domain::{
            evidence::{
                CaptureCompleteness, ContentTrust, CorrelationStrength, EvidenceByteRange,
                EvidenceSourceKind, HostCorrelationEvidence, HostOccurrence, IdentityStrength,
                NormalizationState, ObservationRole, PairingState, SourceArchiveMode,
                SourceInstanceId, SourceObservation, SourceReceipt, SourceRecordIdentity,
                SourceRevision, SourceRevisionMode, SourceRole, hex, payload_fingerprint,
                source_observation_id, source_receipt_id,
            },
            ids::JobId,
        };

        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let instance = SourceInstanceId::parse("inc-test-01").unwrap();
        let revision = SourceRevision::parse("rev-01").unwrap();
        let mut batch = Vec::new();
        let mut obs_ids = Vec::new();
        for idx in 1..=4_u64 {
            let record = SourceRecordIdentity::parse(format!("line:{idx}")).unwrap();
            let obs_id = source_observation_id(&instance, &revision, &record).unwrap();
            let rec_id = source_receipt_id(&instance, &revision, &record).unwrap();
            let text = format!("batch message {idx}");
            let digest = hex(&payload_fingerprint(1, text.as_bytes(), None).unwrap());
            let receipt = SourceReceipt {
                source_receipt_id: rec_id,
                source_observation_id: obs_id,
                source_kind: EvidenceSourceKind::PiSessionJsonl,
                identity_domain: "pi-session-jsonl-v1".into(),
                source_instance_id: instance.clone(),
                source_revision: revision.clone(),
                source_revision_mode: SourceRevisionMode::Append,
                previous_source_revision: None,
                source_ref: "session:inc-test-01".into(),
                source_session_ref: "inc-test-01".into(),
                source_sequence: idx,
                source_sequence_origin: Some(1),
                close_watermark: None,
                source_record_identity: record.clone(),
                event_time_us: 1_000 + idx as i64,
                event_time_provenance: None,
                recorded_at_us: 2_000 + idx as i64,
                identity_strength: IdentityStrength::StableSourceSequence,
                capture_completeness: CaptureCompleteness::Complete,
                observation_role: ObservationRole::Other,
                cas_ref: digest.clone(),
                protected_length: text.len() as u64,
                original_length: text.len() as u64,
                protected_secret_digest: None,
                redaction_spans: Vec::new(),
                protected_presentation: None,
                archive_mode: SourceArchiveMode::Exact,
                source_byte_range: None,
                spool_byte_range: EvidenceByteRange { start: 0, end: 64 },
                adapter_manifest_ref: "pi-session-import-v1".into(),
                eligible_event_manifest_ref: "pi-session-import-events-v1".into(),
                adapter_revision: 1,
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
                protection_key_generation: 1,
                repository_instance_id: None,
                worktree_instance_id: None,
                task_id: None,
                lifecycle: None,
                unsupported_record_classification: None,
            };
            let observation = SourceObservation {
                source_observation_id: obs_id,
                source_receipt_ref: rec_id,
                source_instance_id: instance.clone(),
                source_revision: revision.clone(),
                source_record_identity: record,
                source_role: SourceRole::Imported,
                content_trust: ContentTrust::ImportedClaim,
                identity_strength: IdentityStrength::StableSourceSequence,
                capture_completeness: CaptureCompleteness::Complete,
                observation_role: ObservationRole::Other,
                payload_fingerprint: digest,
                correlation: HostCorrelationEvidence {
                    occurrence_schema_version: 1,
                    adapter_revision: 1,
                    adapter_manifest_ref: "pi-session-import-v1".into(),
                    pairing_role: ObservationRole::Other,
                    admission: evertrace_domain::evidence::CorrelationAdmission::Unavailable,
                    host_instance_id: None,
                    host_trace_lineage_id: None,
                    host_lane_key: None,
                    canonical_event_family: None,
                    native_request_id: None,
                    physical_execution_ordinal: None,
                    partial_correlation_ref: None,
                    possible_duplicate_group_id: None,
                    field_provenance: Vec::new(),
                    strong_gate_receipt_ref: None,
                },
                source_local_evidence: None,
                scope_effect_claims: Vec::new(),
                adapter_revision: 1,
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
            };
            receipt.validate().expect("receipt invalid");
            observation.validate().expect("observation invalid");
            let surface = crate::search::build_evidence_surface(
                &receipt,
                &observation,
                text.as_bytes(),
                true,
            )
            .unwrap()
            .expect("surface expected");
            surface.validate().expect("surface invalid");
            let surface_dirty = DirtyTarget {
                target_kind: DirtyTargetKind::EvidenceSurface,
                target_id: obs_id.to_string(),
                algorithm_revision: "capture-v1".into(),
                source_watermark: idx,
            };
            let dirty = DirtyTarget {
                target_kind: DirtyTargetKind::PhysicalNormalization,
                target_id: obs_id.to_string(),
                algorithm_revision: "capture-v1".into(),
                source_watermark: idx,
            };
            let watermark = SourceIngestWatermark {
                source_instance_id: instance.clone(),
                source_revision: revision.clone(),
                source_sequence: idx,
                confirmed_prefix_digest: None,
                earlier_prefix: None,
            };
            let outbox = OutboxEntry {
                outbox_id: format!("outbox:{idx}"),
                dirty: dirty.clone(),
            };
            let cmd = JournalCommand::new(
                CommandId::new_v7(),
                vec![
                    JournalEventDraft::runtime(
                        2_000 + idx as i64,
                        [1u8; 32],
                        "capture-v1",
                        JournalPayload::SourceReceiptRecorded(Box::new(receipt)),
                    ),
                    JournalEventDraft::runtime(
                        2_000 + idx as i64,
                        [1u8; 32],
                        "capture-v1",
                        JournalPayload::SourceObservationRecorded(Box::new(observation)),
                    ),
                    JournalEventDraft::runtime(
                        2_000 + idx as i64,
                        [1u8; 32],
                        "capture-v1",
                        JournalPayload::SourceIngestWatermark(watermark),
                    ),
                    JournalEventDraft::runtime(
                        2_000 + idx as i64,
                        [1u8; 32],
                        "capture-v1",
                        JournalPayload::EvidenceSurfaceRecorded(Box::new(surface)),
                    ),
                    JournalEventDraft::runtime(
                        2_000 + idx as i64,
                        [1u8; 32],
                        "capture-v1",
                        JournalPayload::DirtyTarget(surface_dirty),
                    ),
                    JournalEventDraft::runtime(
                        2_000 + idx as i64,
                        [1u8; 32],
                        "capture-v1",
                        JournalPayload::DirtyTarget(dirty),
                    ),
                    JournalEventDraft::runtime(
                        2_000 + idx as i64,
                        [1u8; 32],
                        "capture-v1",
                        JournalPayload::OutboxEnqueued(outbox),
                    ),
                ],
            )
            .unwrap();
            obs_ids.push(obs_id);
            batch.push((cmd, 2_000 + idx as i64));
        }
        let outcomes = writer.commit_batch(&batch).await.unwrap();
        assert_eq!(outcomes.len(), 4);
        assert!(outcomes.iter().all(|o| !o.replayed));

        // Verify O(1) direct reads for watermark + reconciliation frontier.
        let readers = writer.read_handle();
        let wm = readers
            .source_ingest_watermark(instance.clone(), revision.clone())
            .await
            .unwrap()
            .expect("watermark should exist");
        assert_eq!(wm.source_sequence, 4);
        let direct_frontier = readers
            .reconciliation_frontier_for_observations(vec![obs_ids[0]])
            .await
            .unwrap();
        assert_eq!(direct_frontier.items.len(), 1);
        assert_eq!(direct_frontier.items[0].target_id, obs_ids[0].to_string());

        // Exercise incremental JobState -> JobLease -> HostOccurrence + NormalizationWatermark -> JobState(Succeeded).
        let job_id = JobId::new_v7();
        let dirty_seq = direct_frontier.items[0].source_event_seq;
        let mut job = DurableJob {
            job_id,
            idempotency_key: format!("physical_normalization:{}", obs_ids[0]),
            target_revision: obs_ids[0].to_string(),
            target_watermark: dirty_seq,
            target_generation: dirty_seq.max(1),
            kind: "physical_normalization".into(),
            algorithm_revision: "capture-v1".into(),
            model_id: None,
            priority: 0,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1u8; 32],
            budget: JobBudget {
                max_items: 1,
                max_bytes: None,
                max_wall_time_ms: 5_000,
                max_input_tokens: None,
                max_output_tokens: None,
                max_calls: None,
            },
            terminal: None,
            lease_until_us: None,
        };
        let queue_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                3_000,
                [1u8; 32],
                "capture-v1",
                JournalPayload::JobState(job.clone()),
            )],
        )
        .unwrap();
        writer.commit(&queue_cmd, 3_000).await.unwrap();
        let phys_state = readers
            .physical_normalization_state(job_id, obs_ids[0])
            .await
            .unwrap()
            .expect("direct physical state should resolve");
        assert_eq!(phys_state.job.as_ref().map(|j| j.job_id), Some(job_id));
        assert_eq!(phys_state.reconciliation.items.len(), 1);

        let lease_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                3_100,
                [1u8; 32],
                "capture-v1",
                JournalPayload::JobLease(JobLease {
                    job_id,
                    target_generation: job.target_generation,
                    attempt: 2,
                    lease_until_us: 8_100,
                }),
            )],
        )
        .unwrap();
        writer.commit(&lease_cmd, 3_100).await.unwrap();

        let norm_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![
                JournalEventDraft::runtime(
                    3_200,
                    [1u8; 32],
                    "capture-v1",
                    JournalPayload::HostOccurrenceNormalized(Box::new(HostOccurrence {
                        host_occurrence_id:
                            evertrace_domain::evidence::host_occurrence_id_for_nonexact(
                                obs_ids[0],
                                CorrelationStrength::Unavailable,
                            )
                            .unwrap(),
                        exact_key: None,
                        host_instance_id: None,
                        host_trace_lineage_id: None,
                        host_lane_key: None,
                        canonical_event_family: None,
                        native_request_id: None,
                        physical_execution_ordinal: None,
                        correlation_strength: CorrelationStrength::Unavailable,
                        source_observation_refs: vec![obs_ids[0]],
                        field_provenance: Vec::new(),
                        normalization_state: NormalizationState::SingleSource,
                        pairing_state: PairingState::NotApplicable,
                        possible_duplicate_group_id: None,
                        correlation_resolver_version: 1,
                        normalization_revision: 1,
                        previous_normalization_revision: None,
                    })),
                ),
                JournalEventDraft::runtime(
                    3_200,
                    [1u8; 32],
                    "capture-v1",
                    JournalPayload::NormalizationWatermark(NormalizationWatermark {
                        source_observation_id: obs_ids[0],
                        resolver_version: 1,
                    }),
                ),
            ],
        )
        .unwrap();
        writer.commit(&norm_cmd, 3_200).await.unwrap();

        job.state = JobStatus::Succeeded;
        job.attempt = 2;
        job.lease_until_us = None;
        job.terminal = Some(Box::new(JobTerminalAudit {
            outcome: JobTerminalOutcome::Succeeded,
            reason: JobTerminalReason::Completed,
            result_ref: Some(obs_ids[0].to_string()),
        }));
        let finish_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                3_300,
                [1u8; 32],
                "capture-v1",
                JournalPayload::JobState(job),
            )],
        )
        .unwrap();
        writer.commit(&finish_cmd, 3_300).await.unwrap();

        // Differential equivalence: persisted SQLite rows MUST match full journal replay byte-for-byte.
        let persisted_objects = writer.project().await.unwrap();
        let replayed_objects = writer.full_projection().await.unwrap();
        assert_eq!(persisted_objects, replayed_objects);
        let expected_l0002 = crate::query::derive_l0002_projections(&replayed_objects).unwrap();
        assert_eq!(
            writer.relation_rows().await.unwrap(),
            expected_l0002.relations
        );
        assert_eq!(writer.search_rows().await.unwrap(), expected_l0002.search);
        let current_facts = writer.project_current(true).await.unwrap();
        assert_eq!(
            current_facts.into_full_snapshot().unwrap(),
            replayed_objects
        );
        // Satisfied PhysicalNormalization dirty row for obs_ids[0] was pruned from object_rows,
        // while its raw audit event remains in journal_events.
        let pruned_prefix = format!(
            "runtime:dirty:{}:physical_normalization{}:{}",
            "physical_normalization".len(),
            obs_ids[0].to_string().len(),
            obs_ids[0]
        );
        assert!(
            !persisted_objects
                .rows
                .iter()
                .any(|row| row.row_id.starts_with(&pruned_prefix))
        );
        writer.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn metadata_observed_commits_incrementally_with_validation_and_parity() {
        use crate::{
            MetadataState, ProspectiveSourceOrigin, SessionImportEvent, SessionImportEventKind,
            SessionMetadata, SourceIngestWatermark, WorkspaceResolutionKind,
        };
        use evertrace_domain::{
            evidence::{SourceInstanceId, SourceRevision},
            ids::{RepositoryId, WorktreeId, WorktreeSnapshotId},
            repository::{
                FilesystemIdentity, GitObjectFormat, GitOperation, GitRegistrationState,
                PathObservation, RepositoryInstance, SnapshotCaptureStatus, WorktreeInstance,
                WorktreeKind, WorktreeLifecycle, WorktreeSnapshot,
            },
        };

        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let repository_id = RepositoryId::new_v7();
        let worktree_id = WorktreeId::new_v7();
        let snapshot_id = WorktreeSnapshotId::new_v7();
        let obs_path = |path: &str| PathObservation {
            path: path.into(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["ref:meta-inc".into()],
        };
        let setup_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![
                JournalEventDraft::runtime(
                    1_000,
                    [1u8; 32],
                    "repo-v1",
                    JournalPayload::RepositoryInstanceRecorded(Box::new(RepositoryInstance {
                        repository_id,
                        repository_revision: 1,
                        predecessor_revision: None,
                        current_path: "/repo".into(),
                        path_history: vec![obs_path("/repo")],
                        git_common_dir_path: Some("/repo/.git".into()),
                        common_dir_filesystem: Some(FilesystemIdentity {
                            device: 1,
                            inode: 2,
                        }),
                        object_format: Some(GitObjectFormat::Sha1),
                        remote_fingerprints: Vec::new(),
                        derived_from: None,
                        identity_evidence_refs: vec!["ref:meta-inc".into()],
                        recorded_at_us: 1_000,
                        user_disabled: false,
                        capability_state: None,
                    })),
                ),
                JournalEventDraft::runtime(
                    1_000,
                    [1u8; 32],
                    "repo-v1",
                    JournalPayload::WorktreeInstanceRecorded(Box::new(WorktreeInstance {
                        worktree_instance_id: worktree_id,
                        worktree_revision: 1,
                        predecessor_revision: None,
                        repository_instance_id: repository_id,
                        kind: WorktreeKind::Main,
                        lifecycle: WorktreeLifecycle::Active,
                        current_path: Some("/repo".into()),
                        path_history: vec![obs_path("/repo")],
                        git_admin_path_history: vec![obs_path("/repo/.git")],
                        git_registration_state: GitRegistrationState::Registered,
                        current_snapshot_id: Some(snapshot_id),
                        created_event_ref: "ref:meta-inc".into(),
                        terminal_event_ref: None,
                        recreated_from_worktree_instance_id: None,
                        recorded_at_us: 1_000,
                    })),
                ),
                JournalEventDraft::runtime(
                    1_000,
                    [1u8; 32],
                    "repo-v1",
                    JournalPayload::WorktreeSnapshotRecorded(Box::new(WorktreeSnapshot {
                        worktree_snapshot_id: snapshot_id,
                        worktree_instance_id: worktree_id,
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
                        git_operation: GitOperation::None,
                        captured_at_us: 1_000,
                        evidence_refs: vec!["ref:meta-inc".into()],
                        capture_status: SnapshotCaptureStatus::Complete,
                        omission_reasons: Vec::new(),
                    })),
                ),
            ],
        )
        .unwrap();
        assert!(
            writer
                .state_read()
                .unwrap()
                .can_commit_incrementally(&setup_cmd, &[], true)
        );
        writer.commit(&setup_cmd, 1_000).await.unwrap();

        let readers = writer.read_handle();
        let _ = readers.project_current().await.unwrap();
        assert!(
            readers
                .try_cached_project_current()
                .await
                .unwrap()
                .is_some()
        );

        let make_metadata = |rev: &str,
                             size: u64,
                             repo_ids: Vec<RepositoryId>,
                             origin: Option<ProspectiveSourceOrigin>| {
            SessionMetadata {
                source_path: "/sessions/meta-inc.jsonl".into(),
                source_format: "agy_transcript_jsonl_v1".into(),
                started_at_us: Some(1_000),
                ended_at_us: None,
                host: None,
                model_profile: None,
                title: None,
                is_subagent: false,
                source_missing: false,
                workspace_hint: Some("/repo".into()),
                repository_hint: None,
                worktree_hint: None,
                workspace_resolution_kind: WorkspaceResolutionKind::Repository,
                resolved_repository_instance_id: Some(repository_id),
                resolved_worktree_instance_id: Some(worktree_id),
                repository_read_restrictions: Some(repo_ids),
                prospective_origin: origin,
                file_size: size,
                file_mtime_us: 2_000,
                source_fingerprint: evertrace_capture::CasDigest::for_protected_bytes(
                    format!("fp-{rev}-{size}").as_bytes(),
                )
                .to_string(),
                source_revision: SourceRevision::parse(rev).unwrap(),
                parser_version: 1,
                metadata_state: MetadataState::Indexed,
            }
        };
        let make_meta_cmd = |session: &str,
                             source: &str,
                             revision: u64,
                             predecessor: Option<u64>,
                             occurred: i64,
                             metadata: SessionMetadata| {
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    occurred,
                    [1u8; 32],
                    "session_import_admin_v1",
                    JournalPayload::SessionImportEventRecorded(Box::new(SessionImportEvent {
                        session_id: session.into(),
                        source_instance_id: Some(source.into()),
                        revision,
                        predecessor_revision: predecessor,
                        occurred_at_us: occurred,
                        event: SessionImportEventKind::MetadataObserved {
                            metadata: Box::new(metadata),
                        },
                    })),
                )],
            )
            .unwrap()
        };

        let source_1 = SourceInstanceId::parse("session-agy:meta-inc-1").unwrap();
        let cmd_1 = make_meta_cmd(
            "meta-inc-1",
            source_1.as_str(),
            1,
            None,
            2_000,
            make_metadata("rev-1", 100, vec![repository_id], None),
        );
        assert!(
            writer
                .state_read()
                .unwrap()
                .can_commit_incrementally(&cmd_1, &[], true)
        );
        writer.commit(&cmd_1, 2_000).await.unwrap();
        // Hot-boot cache stays populated on the incremental path (full rebuild would clear it).
        let cached_1 = readers
            .try_cached_project_current()
            .await
            .unwrap()
            .expect("incremental MetadataObserved must preserve hot_boot_cache");
        assert!(
            cached_1
                .other_row(&format!("runtime:session_import:{}", source_1.as_str()))
                .is_some()
        );

        let valid_origin = ProspectiveSourceOrigin {
            snapshot_ref: Some(snapshot_id),
            observed_end: 250,
            record_start: Some(250),
            closed: false,
        };
        let cmd_2 = make_meta_cmd(
            "meta-inc-1",
            source_1.as_str(),
            2,
            Some(1),
            2_100,
            make_metadata(
                "rev-1",
                250,
                vec![repository_id],
                Some(valid_origin.clone()),
            ),
        );
        writer.commit(&cmd_2, 2_100).await.unwrap();
        assert!(
            readers
                .try_cached_project_current()
                .await
                .unwrap()
                .is_some()
        );

        // Negative checks: incremental path must still enforce all MetadataObserved invariants.
        let bad_repo_cmd = make_meta_cmd(
            "meta-inc-1",
            source_1.as_str(),
            3,
            Some(2),
            2_200,
            make_metadata("rev-1", 300, vec![RepositoryId::new_v7()], None),
        );
        assert_eq!(
            writer.commit(&bad_repo_cmd, 2_200).await.unwrap_err(),
            StoreError::InvalidInput
        );

        let bad_snapshot_cmd = make_meta_cmd(
            "meta-inc-1",
            source_1.as_str(),
            3,
            Some(2),
            2_200,
            make_metadata(
                "rev-1",
                300,
                vec![repository_id],
                Some(ProspectiveSourceOrigin {
                    snapshot_ref: Some(WorktreeSnapshotId::new_v7()),
                    observed_end: 300,
                    record_start: Some(300),
                    closed: false,
                }),
            ),
        );
        assert_eq!(
            writer.commit(&bad_snapshot_cmd, 2_200).await.unwrap_err(),
            StoreError::InvalidInput
        );

        let build_ingest_cmd =
            |source: &SourceInstanceId,
             rev: &str,
             start: u64,
             end: u64,
             earlier_prefix: Option<crate::SourceImportEarlierPrefix>,
             repo_wt: Option<(RepositoryId, WorktreeId)>| {
                use evertrace_domain::evidence::{
                    CaptureCompleteness, ContentTrust, EvidenceByteRange, EvidenceSourceKind,
                    HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceArchiveMode,
                    SourceObservation, SourceReceipt, SourceRecordIdentity, SourceRevisionMode,
                    SourceRole, hex, payload_fingerprint, source_observation_id, source_receipt_id,
                };
                let revision = SourceRevision::parse(rev).unwrap();
                let record = SourceRecordIdentity::parse(format!("byte:{start}-{end}")).unwrap();
                let obs_id = source_observation_id(source, &revision, &record).unwrap();
                let rec_id = source_receipt_id(source, &revision, &record).unwrap();
                let text = format!("msg-{rev}-{start}-{end}");
                let cas_ref = hex(&payload_fingerprint(1, text.as_bytes(), None).unwrap());
                let range = EvidenceByteRange { start, end };
                let receipt = SourceReceipt {
                    source_receipt_id: rec_id,
                    source_observation_id: obs_id,
                    source_kind: EvidenceSourceKind::AgySessionJsonl,
                    identity_domain: "agy-transcript-jsonl-v1".into(),
                    source_instance_id: source.clone(),
                    source_revision: revision.clone(),
                    source_revision_mode: SourceRevisionMode::Append,
                    previous_source_revision: None,
                    source_ref: format!("session:{}", source.as_str()),
                    source_session_ref: source.as_str().into(),
                    source_sequence: end,
                    source_sequence_origin: Some(0),
                    close_watermark: None,
                    source_record_identity: record.clone(),
                    event_time_us: 2_300,
                    event_time_provenance: None,
                    recorded_at_us: 2_300,
                    identity_strength: IdentityStrength::StableSourceSequence,
                    capture_completeness: CaptureCompleteness::Complete,
                    observation_role: ObservationRole::Message,
                    cas_ref: cas_ref.clone(),
                    protected_length: text.len() as u64,
                    original_length: text.len() as u64,
                    protected_secret_digest: None,
                    redaction_spans: Vec::new(),
                    protected_presentation: None,
                    archive_mode: SourceArchiveMode::ExternalIndexed,
                    source_byte_range: Some(range.clone()),
                    spool_byte_range: range.clone(),
                    adapter_manifest_ref: "agy-session-import-v1".into(),
                    eligible_event_manifest_ref: "agy-session-import-events-v1".into(),
                    adapter_revision: 1,
                    parser_revision: 2,
                    canonicalization_revision: 1,
                    detector_revision: 1,
                    redaction_revision: 1,
                    protection_key_generation: 1,
                    repository_instance_id: repo_wt.map(|(r, _)| r),
                    worktree_instance_id: repo_wt.map(|(_, w)| w),
                    task_id: None,
                    lifecycle: None,
                    unsupported_record_classification: None,
                };
                let obs = SourceObservation {
                    source_observation_id: obs_id,
                    source_receipt_ref: rec_id,
                    source_instance_id: source.clone(),
                    source_revision: revision.clone(),
                    source_record_identity: record,
                    source_role: SourceRole::Imported,
                    content_trust: ContentTrust::ImportedClaim,
                    identity_strength: IdentityStrength::StableSourceSequence,
                    capture_completeness: CaptureCompleteness::Complete,
                    observation_role: ObservationRole::Message,
                    payload_fingerprint: cas_ref.clone(),
                    correlation: HostCorrelationEvidence {
                        occurrence_schema_version: 1,
                        adapter_revision: 1,
                        adapter_manifest_ref: "agy-session-import-v1".into(),
                        pairing_role: ObservationRole::Message,
                        admission: evertrace_domain::evidence::CorrelationAdmission::Unavailable,
                        host_instance_id: None,
                        host_trace_lineage_id: None,
                        host_lane_key: None,
                        canonical_event_family: None,
                        native_request_id: None,
                        physical_execution_ordinal: None,
                        partial_correlation_ref: None,
                        possible_duplicate_group_id: None,
                        field_provenance: Vec::new(),
                        strong_gate_receipt_ref: None,
                    },
                    source_local_evidence: None,
                    scope_effect_claims: Vec::new(),
                    adapter_revision: 1,
                    parser_revision: 2,
                    canonicalization_revision: 1,
                    detector_revision: 1,
                    redaction_revision: 1,
                };
                receipt.validate().unwrap();
                obs.validate().unwrap();
                let surface =
                    crate::search::build_evidence_surface(&receipt, &obs, text.as_bytes(), true)
                        .unwrap()
                        .unwrap();
                let mut wm = SourceIngestWatermark {
                    source_instance_id: source.clone(),
                    source_revision: revision,
                    source_sequence: end,
                    confirmed_prefix_digest: None,
                    earlier_prefix,
                };
                wm.confirmed_prefix_digest = Some(
                    crate::projections::session_import_prefix_digest(&wm, &range, None, &cas_ref)
                        .unwrap(),
                );
                JournalCommand::new(
                    CommandId::new_v7(),
                    vec![
                        JournalEventDraft::runtime(
                            2_300,
                            [1u8; 32],
                            "session_import_v1",
                            JournalPayload::SourceReceiptRecorded(Box::new(receipt)),
                        ),
                        JournalEventDraft::runtime(
                            2_300,
                            [1u8; 32],
                            "session_import_v1",
                            JournalPayload::SourceObservationRecorded(Box::new(obs)),
                        ),
                        JournalEventDraft::runtime(
                            2_300,
                            [1u8; 32],
                            "session_import_v1",
                            JournalPayload::EvidenceSurfaceRecorded(Box::new(surface)),
                        ),
                        JournalEventDraft::runtime(
                            2_300,
                            [1u8; 32],
                            "session_import_v1",
                            JournalPayload::SourceIngestWatermark(wm),
                        ),
                    ],
                )
                .unwrap()
            };

        // In-batch ordering: valid ingest before new prospective_origin on the same revision must fail.
        let source_2 = SourceInstanceId::parse("session-agy:meta-inc-2").unwrap();
        let wm_cmd = build_ingest_cmd(&source_2, "rev-2", 0, 64, None, None);
        let late_origin_cmd = make_meta_cmd(
            "meta-inc-2",
            source_2.as_str(),
            1,
            None,
            2_300,
            make_metadata("rev-2", 64, vec![repository_id], Some(valid_origin.clone())),
        );
        assert_eq!(
            writer
                .commit_batch(&[(wm_cmd.clone(), 2_300), (late_origin_cmd.clone(), 2_300)])
                .await
                .unwrap_err(),
            StoreError::InvalidInput
        );

        // Pre-existing ingest commits cleanly on its own; subsequent new prospective_origin must fail.
        writer.commit(&wm_cmd, 2_300).await.unwrap();
        assert_eq!(
            writer.commit(&late_origin_cmd, 2_350).await.unwrap_err(),
            StoreError::InvalidInput
        );

        // Valid in-batch MetadataObserved (with prospective_origin) -> split-scope SourceIngestWatermark
        // requires the watermark validator to observe batch_session_imports.
        let source_3 = SourceInstanceId::parse("session-agy:meta-inc-3").unwrap();
        let meta_3 = make_meta_cmd(
            "meta-inc-3",
            source_3.as_str(),
            1,
            None,
            2_400,
            make_metadata("rev-3", 500, vec![repository_id], Some(valid_origin)),
        );
        let wm_3 = build_ingest_cmd(
            &source_3,
            "rev-3",
            250,
            300,
            Some(crate::SourceImportEarlierPrefix {
                fence_byte: 250,
                through_byte: 0,
                digest: None,
            }),
            Some((repository_id, worktree_id)),
        );
        writer
            .commit_batch(&[(meta_3, 2_400), (wm_3, 2_400)])
            .await
            .unwrap();
        assert!(
            readers
                .try_cached_project_current()
                .await
                .unwrap()
                .is_some()
        );

        // Worktree snapshot + worktree rev 2 must also commit incrementally and preserve hot_boot_cache.
        let snapshot_2_id = WorktreeSnapshotId::new_v7();
        let wt_update_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![
                JournalEventDraft::runtime(
                    2_500,
                    [1u8; 32],
                    "repo-v1",
                    JournalPayload::WorktreeSnapshotRecorded(Box::new(WorktreeSnapshot {
                        worktree_snapshot_id: snapshot_2_id,
                        worktree_instance_id: worktree_id,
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
                        git_operation: GitOperation::None,
                        captured_at_us: 2_500,
                        evidence_refs: vec!["ref:meta-inc-2".into()],
                        capture_status: SnapshotCaptureStatus::Complete,
                        omission_reasons: Vec::new(),
                    })),
                ),
                JournalEventDraft::runtime(
                    2_500,
                    [1u8; 32],
                    "repo-v1",
                    JournalPayload::WorktreeInstanceRecorded(Box::new(WorktreeInstance {
                        worktree_instance_id: worktree_id,
                        worktree_revision: 2,
                        predecessor_revision: Some(1),
                        repository_instance_id: repository_id,
                        kind: WorktreeKind::Main,
                        lifecycle: WorktreeLifecycle::Active,
                        current_path: Some("/repo".into()),
                        path_history: vec![obs_path("/repo")],
                        git_admin_path_history: vec![obs_path("/repo/.git")],
                        git_registration_state: GitRegistrationState::Registered,
                        current_snapshot_id: Some(snapshot_2_id),
                        created_event_ref: "ref:meta-inc".into(),
                        terminal_event_ref: None,
                        recreated_from_worktree_instance_id: None,
                        recorded_at_us: 2_500,
                    })),
                ),
            ],
        )
        .unwrap();
        assert!(
            writer
                .state_read()
                .unwrap()
                .can_commit_incrementally(&wt_update_cmd, &[], true)
        );
        writer.commit(&wt_update_cmd, 2_500).await.unwrap();
        assert!(
            readers
                .try_cached_project_current()
                .await
                .unwrap()
                .is_some(),
            "incremental WorktreeSnapshot/WorktreeInstance must preserve hot_boot_cache"
        );
        let bad_wt_snapshot_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                2_600,
                [1u8; 32],
                "repo-v1",
                JournalPayload::WorktreeSnapshotRecorded(Box::new(WorktreeSnapshot {
                    worktree_snapshot_id: WorktreeSnapshotId::new_v7(),
                    worktree_instance_id: WorktreeId::new_v7(),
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
                    git_operation: GitOperation::None,
                    captured_at_us: 2_600,
                    evidence_refs: vec!["ref:bad-wt".into()],
                    capture_status: SnapshotCaptureStatus::Complete,
                    omission_reasons: Vec::new(),
                })),
            )],
        )
        .unwrap();
        assert_eq!(
            writer
                .commit(&bad_wt_snapshot_cmd, 2_600)
                .await
                .unwrap_err(),
            StoreError::InvalidInput
        );

        let persisted_objects = writer.project().await.unwrap();
        let replayed_objects = writer.full_projection().await.unwrap();
        assert_eq!(persisted_objects, replayed_objects);
        let expected_l0002 = crate::query::derive_l0002_projections(&replayed_objects).unwrap();
        assert_eq!(
            writer.relation_rows().await.unwrap(),
            expected_l0002.relations
        );
        assert_eq!(writer.search_rows().await.unwrap(), expected_l0002.search);
        writer.shutdown().await.unwrap();

        let reopened = JournalWriter::open(&root).await.unwrap();
        assert_eq!(reopened.project().await.unwrap(), replayed_objects);
        reopened.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn job_state_and_lease_target_revision_keep_l0002_relation_hash_parity() {
        use crate::{DurableJob, JobBudget, JobLease, JobStatus};
        use evertrace_domain::{
            ids::{JobId, TaskId, WorkEpisodeId, WorkstreamId},
            revision::RevisionId,
            work::{
                PhaseContract, PhaseKind, Task, TaskIdentityConfidence, TaskLifecycle, WorkEpisode,
                Workstream, WorkstreamStatus,
            },
        };

        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();

        let task_id = TaskId::new_v7();
        let ws_id = WorkstreamId::new_v7();
        let ep_id = WorkEpisodeId::new_v7();
        let task = Task {
            task_id,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            request_root_refs: vec!["req:1".into()],
            canonical_goal: "verify episode job endpoint parity".into(),
            scope_memberships: Vec::new(),
            identity_confidence: TaskIdentityConfidence::Explicit,
            lifecycle: TaskLifecycle::Active,
            continuation_of_task_id: None,
            split_from_task_id: None,
            split_into_task_ids: Vec::new(),
            merged_from_task_ids: Vec::new(),
            merged_into_task_id: None,
            created_at_us: 1_000,
            closed_at_us: None,
            source_watermark: 1,
        };
        let phase = PhaseContract {
            local_goal: "segment session".into(),
            phase_kind: PhaseKind::Implement,
            phase_label: "implement".into(),
            primary_targets: vec!["store".into()],
            entry_conditions: Vec::new(),
            acceptance_boundary: "relation hash parity".into(),
            expected_state_transition: "queued -> leased".into(),
        };
        let ws_rev1 = RevisionId::new_v7();
        let workstream = Workstream {
            workstream_id: ws_id,
            revision_id: ws_rev1,
            predecessor_revision_id: None,
            task_id,
            repository_instance_id: None,
            worktree_instance_ids: Vec::new(),
            active_worktree_instance_id: None,
            worktree_lineage_refs: Vec::new(),
            parent_workstream_id: None,
            dependency_workstream_ids: Vec::new(),
            status: WorkstreamStatus::Active,
            root_goal: task.canonical_goal.clone(),
            workstream_goal: "check incremental bumps".into(),
            target_family: "store".into(),
            hypothesis_or_failure_family: "endpoint seq".into(),
            acceptance_boundary: "verify native store".into(),
            phase_contract: phase,
            active_episode_id: None,
            execution_lane_ids: Vec::new(),
            source_watermark: 1,
        };
        let episode = WorkEpisode::start(ep_id, RevisionId::new_v7(), &workstream, None, 2)
            .expect("episode start");
        let mut workstream_v2 = workstream.clone();
        workstream_v2.predecessor_revision_id = Some(ws_rev1);
        workstream_v2.revision_id = RevisionId::new_v7();
        workstream_v2.active_episode_id = Some(ep_id);
        workstream_v2.source_watermark = 2;

        let setup_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![
                JournalEventDraft::runtime(
                    2_000,
                    [1u8; 32],
                    "seg-v1",
                    JournalPayload::TaskRecorded(Box::new(task)),
                ),
                JournalEventDraft::runtime(
                    2_000,
                    [1u8; 32],
                    "seg-v1",
                    JournalPayload::WorkstreamRecorded(Box::new(workstream)),
                ),
            ],
        )
        .unwrap();
        writer.commit(&setup_cmd, 2_000).await.unwrap();

        let work_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![
                JournalEventDraft::runtime(
                    2_100,
                    [1u8; 32],
                    "seg-v1",
                    JournalPayload::WorkstreamRecorded(Box::new(workstream_v2)),
                ),
                JournalEventDraft::runtime(
                    2_100,
                    [1u8; 32],
                    "seg-v1",
                    JournalPayload::WorkEpisodeRecorded(Box::new(episode)),
                ),
            ],
        )
        .unwrap();
        writer.commit(&work_cmd, 2_100).await.unwrap();

        let job_id = JobId::new_v7();
        let job = DurableJob {
            job_id,
            idempotency_key: format!("semantic_synthesis_v1:{ep_id}"),
            target_revision: ep_id.to_string(),
            target_watermark: 1,
            target_generation: 1,
            kind: "semantic_synthesis_v1".into(),
            algorithm_revision: "sem-v1".into(),
            model_id: Some("test-model".into()),
            priority: 0,
            state: JobStatus::Queued,
            attempt: 1,
            backoff_until_us: None,
            config_hash: [1u8; 32],
            budget: JobBudget {
                max_items: 1,
                max_bytes: Some(4_096),
                max_wall_time_ms: 5_000,
                max_input_tokens: Some(1_000),
                max_output_tokens: Some(500),
                max_calls: Some(2),
            },
            terminal: None,
            lease_until_us: None,
        };
        let queue_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                3_000,
                [1u8; 32],
                "sem-v1",
                JournalPayload::JobState(job.clone()),
            )],
        )
        .unwrap();
        writer.commit(&queue_cmd, 3_000).await.unwrap();

        let lease_cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                3_100,
                [1u8; 32],
                "sem-v1",
                JournalPayload::JobLease(JobLease {
                    job_id,
                    target_generation: job.target_generation,
                    attempt: 2,
                    lease_until_us: 9_000,
                }),
            )],
        )
        .unwrap();
        writer.commit(&lease_cmd, 3_100).await.unwrap();

        let persisted_objects = writer.project().await.unwrap();
        let replayed_objects = writer.full_projection().await.unwrap();
        assert_eq!(persisted_objects, replayed_objects);
        let expected_l0002 = crate::query::derive_l0002_projections(&replayed_objects).unwrap();
        let actual_relations = writer.relation_rows().await.unwrap();
        assert_eq!(actual_relations, expected_l0002.relations);
        let actual_l0002 = crate::query::L0002ProjectionSnapshot {
            frontier: expected_l0002.frontier,
            relations: actual_relations,
            search: writer.search_rows().await.unwrap(),
        };
        assert_eq!(
            actual_l0002.relation_hash().unwrap(),
            expected_l0002.relation_hash().unwrap()
        );
        writer.shutdown().await.unwrap();

        crate::restore::verify_native_store_tables(&crate::connection::native_root(&root))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn v4_and_v5_to_v6_auto_migration_fast_boot_and_tampered_digest_fallback() {
        use crate::command::{
            DirtyTarget, DirtyTargetKind, JournalEventDraft, JournalPayload, OutboxEntry,
            SourceIngestWatermark,
        };
        use evertrace_domain::{
            evidence::{
                CaptureCompleteness, ContentTrust, EvidenceByteRange, EvidenceSourceKind,
                HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceArchiveMode,
                SourceInstanceId, SourceObservation, SourceReceipt, SourceRecordIdentity,
                SourceRevision, SourceRevisionMode, SourceRole, hex, payload_fingerprint,
                source_observation_id, source_receipt_id,
            },
            ids::CommandId,
        };

        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let instance = SourceInstanceId::parse("mig-test-01").unwrap();
        let revision = SourceRevision::parse("rev-1").unwrap();
        let record = SourceRecordIdentity::parse("line:1").unwrap();
        let obs_id = source_observation_id(&instance, &revision, &record).unwrap();
        let rec_id = source_receipt_id(&instance, &revision, &record).unwrap();
        let text = "hello migration message";
        let digest = hex(&payload_fingerprint(1, text.as_bytes(), None).unwrap());
        let receipt = SourceReceipt {
            source_receipt_id: rec_id,
            source_observation_id: obs_id,
            source_kind: EvidenceSourceKind::PiSessionJsonl,
            identity_domain: "pi-session-jsonl-v1".into(),
            source_instance_id: instance.clone(),
            source_revision: revision.clone(),
            source_revision_mode: SourceRevisionMode::Append,
            previous_source_revision: None,
            source_ref: "session:mig-session-1".into(),
            source_session_ref: "mig-session-1".into(),
            source_sequence: 1,
            source_sequence_origin: Some(1),
            close_watermark: None,
            source_record_identity: record.clone(),
            event_time_us: 1000,
            event_time_provenance: None,
            recorded_at_us: 1000,
            identity_strength: IdentityStrength::StableSourceSequence,
            capture_completeness: CaptureCompleteness::Complete,
            observation_role: ObservationRole::Message,
            cas_ref: digest.clone(),
            protected_length: text.len() as u64,
            original_length: text.len() as u64,
            protected_secret_digest: None,
            redaction_spans: Vec::new(),
            protected_presentation: None,
            archive_mode: SourceArchiveMode::Exact,
            source_byte_range: None,
            spool_byte_range: EvidenceByteRange { start: 0, end: 64 },
            adapter_manifest_ref: "pi-session-import-v1".into(),
            eligible_event_manifest_ref: "pi-session-import-events-v1".into(),
            adapter_revision: 1,
            parser_revision: 2,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
            protection_key_generation: 1,
            repository_instance_id: None,
            worktree_instance_id: None,
            task_id: None,
            lifecycle: None,
            unsupported_record_classification: None,
        };
        let observation = SourceObservation {
            source_observation_id: obs_id,
            source_receipt_ref: rec_id,
            source_instance_id: instance.clone(),
            source_revision: revision.clone(),
            source_record_identity: record,
            source_role: SourceRole::Imported,
            content_trust: ContentTrust::ImportedClaim,
            identity_strength: IdentityStrength::StableSourceSequence,
            capture_completeness: CaptureCompleteness::Complete,
            observation_role: ObservationRole::Message,
            payload_fingerprint: digest,
            correlation: HostCorrelationEvidence {
                occurrence_schema_version: 1,
                adapter_revision: 1,
                adapter_manifest_ref: "pi-session-import-v1".into(),
                pairing_role: ObservationRole::Message,
                admission: evertrace_domain::evidence::CorrelationAdmission::Unavailable,
                host_instance_id: None,
                host_trace_lineage_id: None,
                host_lane_key: None,
                canonical_event_family: None,
                native_request_id: None,
                physical_execution_ordinal: None,
                partial_correlation_ref: None,
                possible_duplicate_group_id: None,
                field_provenance: Vec::new(),
                strong_gate_receipt_ref: None,
            },
            source_local_evidence: None,
            scope_effect_claims: Vec::new(),
            adapter_revision: 1,
            parser_revision: 2,
            canonicalization_revision: 1,
            detector_revision: 1,
            redaction_revision: 1,
        };
        let surface =
            crate::search::build_evidence_surface(&receipt, &observation, text.as_bytes(), true)
                .unwrap()
                .expect("surface expected");
        let watermark = SourceIngestWatermark {
            source_instance_id: instance.clone(),
            source_revision: revision.clone(),
            source_sequence: 1,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        };
        let physical_dirty = DirtyTarget {
            target_kind: DirtyTargetKind::PhysicalNormalization,
            target_id: obs_id.to_string(),
            algorithm_revision: "capture-v1".into(),
            source_watermark: 1,
        };
        let outbox = OutboxEntry {
            outbox_id: "outbox:mig-1".into(),
            dirty: physical_dirty.clone(),
        };
        let cmd = JournalCommand::new(
            CommandId::new_v7(),
            vec![
                JournalEventDraft::runtime(
                    1000,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::SourceReceiptRecorded(Box::new(receipt)),
                ),
                JournalEventDraft::runtime(
                    1000,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::SourceObservationRecorded(Box::new(observation)),
                ),
                JournalEventDraft::runtime(
                    1000,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::SourceIngestWatermark(watermark),
                ),
                JournalEventDraft::runtime(
                    1000,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(surface)),
                ),
                JournalEventDraft::runtime(
                    1000,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: obs_id.to_string(),
                        algorithm_revision: "surface-v1".into(),
                        source_watermark: 1,
                    }),
                ),
                JournalEventDraft::runtime(
                    1000,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::DirtyTarget(physical_dirty),
                ),
                JournalEventDraft::runtime(
                    1000,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::OutboxEnqueued(outbox),
                ),
            ],
        )
        .unwrap();
        writer.commit(&cmd, 1000).await.unwrap();
        let expected_objects = writer.full_projection().await.unwrap();
        let frontier = writer.frontier();
        writer.shutdown().await.unwrap();

        // 1. Fast-boot matches --verify-journal byte-for-byte.
        let fast = JournalWriter::open(&root).await.unwrap();
        let fast_objects = fast.project().await.unwrap();
        let fast_facts = fast.project_current(true).await.unwrap();
        assert_eq!(fast_objects, expected_objects);
        assert_eq!(fast_facts.into_full_snapshot().unwrap(), expected_objects);
        assert_eq!(fast.frontier(), frontier);
        fast.shutdown().await.unwrap();

        let verified = JournalWriter::open_with_options(
            &root,
            StoreOpenOptions {
                verify_journal: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(verified.project().await.unwrap(), expected_objects);

        // 2. Tamper projection_digest and verify fail-closed auto-fallback repairs & reseals.
        verified
            .projection_handle()
            .lock()
            .unwrap()
            .tamper_projection_digest_for_test([0xAB; 32])
            .unwrap();
        verified.shutdown().await.unwrap();

        let repaired = JournalWriter::open(&root).await.unwrap();
        assert_eq!(repaired.project().await.unwrap(), expected_objects);
        repaired.shutdown().await.unwrap();

        // 3. Verify newly written v6 payloads are stored as zstd BLOBs on ROWID tables.
        {
            let db_path = crate::connection::sqlite_path(&root);
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            let blob_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM object_rows WHERE typeof(payload_json) = 'blob'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(
                blob_count > 0,
                "expected zstd-compressed BLOB payloads in v6"
            );
        }

        // 3b. Downgrade USER_VERSION = 8 -> 7 (revert v8 indexes) and verify atomic v7 -> v8.
        {
            let db_path = crate::connection::sqlite_path(&root);
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(concat!(
                "BEGIN IMMEDIATE;\n",
                "DROP INDEX object_rows_kind_session_idx;\n",
                "DROP INDEX object_rows_kind_task_seq_idx;\n",
                "DROP INDEX object_rows_receipt_seq_idx;\n",
                "CREATE INDEX object_rows_kind_session_idx ON object_rows (object_kind, session_id) \
                 WHERE session_id IS NOT NULL;\n",
                "UPDATE store_meta SET schema_version = 7 WHERE id = 1;\n",
                "COMMIT;",
            ))
            .unwrap();
            conn.pragma_update(None, "user_version", 7_i64).unwrap();
        }
        let migrated_v7 = JournalWriter::open(&root).await.unwrap();
        assert_eq!(migrated_v7.project().await.unwrap(), expected_objects);
        migrated_v7.shutdown().await.unwrap();

        // 3c. Downgrade USER_VERSION = 8 -> 6 (also drop journal_events_event_type_idx)
        //     and verify automatic atomic in-place v6 -> v8 migration preserves state & fast-boot.
        {
            let db_path = crate::connection::sqlite_path(&root);
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(concat!(
                "BEGIN IMMEDIATE;\n",
                "DROP INDEX journal_events_event_type_idx;\n",
                "DROP INDEX object_rows_kind_session_idx;\n",
                "DROP INDEX object_rows_kind_task_seq_idx;\n",
                "DROP INDEX object_rows_receipt_seq_idx;\n",
                "CREATE INDEX object_rows_kind_session_idx ON object_rows (object_kind, session_id) \
                 WHERE session_id IS NOT NULL;\n",
                "UPDATE store_meta SET schema_version = 6 WHERE id = 1;\n",
                "COMMIT;",
            ))
            .unwrap();
            conn.pragma_update(None, "user_version", 6_i64).unwrap();
        }
        let migrated_v6 = JournalWriter::open(&root).await.unwrap();
        assert_eq!(migrated_v6.project().await.unwrap(), expected_objects);
        migrated_v6.shutdown().await.unwrap();

        // 4. Downgrade physical schema to USER_VERSION = 5 (WITHOUT ROWID + plain TEXT payloads)
        //    and verify automatic atomic in-place v5 -> v6 migration preserves sealed fast-boot.
        {
            let db_path = crate::connection::sqlite_path(&root);
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            crate::payload_codec::register_payload_functions(&conn).unwrap();
            conn.execute_batch(concat!(
                "BEGIN IMMEDIATE;\n",
                "ALTER TABLE journal_events RENAME TO journal_events_v6;\n",
                "CREATE TABLE journal_events (\n",
                "  seq BLOB NOT NULL PRIMARY KEY CHECK (length(seq) = 8),\n",
                "  event_id TEXT NOT NULL UNIQUE,\n",
                "  command_id TEXT NOT NULL,\n",
                "  command_hash BLOB NOT NULL CHECK (length(command_hash) = 32),\n",
                "  ordinal INTEGER NOT NULL,\n",
                "  command_event_count INTEGER NOT NULL,\n",
                "  event_type TEXT NOT NULL,\n",
                "  record_class TEXT NOT NULL,\n",
                "  project_id TEXT,\n",
                "  repository_id TEXT,\n",
                "  worktree_id TEXT,\n",
                "  task_id TEXT,\n",
                "  workstream_id TEXT,\n",
                "  session_id TEXT,\n",
                "  execution_lane_id TEXT,\n",
                "  occurred_at_us INTEGER NOT NULL,\n",
                "  ingested_at_us INTEGER NOT NULL,\n",
                "  source_kind TEXT NOT NULL,\n",
                "  payload_schema INTEGER NOT NULL,\n",
                "  payload_json TEXT NOT NULL,\n",
                "  content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),\n",
                "  causation_id TEXT,\n",
                "  correlation_id TEXT,\n",
                "  effective_config_hash BLOB NOT NULL CHECK (length(effective_config_hash) = 32),\n",
                "  algorithm_revision TEXT NOT NULL,\n",
                "  UNIQUE (command_id, ordinal)\n",
                ") WITHOUT ROWID;\n",
                "INSERT INTO journal_events SELECT seq, event_id, command_id, command_hash, ordinal, ",
                "command_event_count, event_type, record_class, project_id, repository_id, worktree_id, ",
                "task_id, workstream_id, session_id, execution_lane_id, occurred_at_us, ingested_at_us, ",
                "source_kind, payload_schema, ev_json(payload_json), content_hash, causation_id, ",
                "correlation_id, effective_config_hash, algorithm_revision FROM journal_events_v6;\n",
                "DROP TABLE journal_events_v6;\n",
                "ALTER TABLE object_rows RENAME TO object_rows_v6;\n",
                "CREATE TABLE object_rows (\n",
                "  row_id TEXT NOT NULL PRIMARY KEY,\n",
                "  row_class TEXT NOT NULL CHECK (row_class IN ('object', 'runtime', 'projection')),\n",
                "  object_family TEXT,\n",
                "  object_kind TEXT,\n",
                "  object_id TEXT,\n",
                "  current_revision_id TEXT,\n",
                "  lifecycle TEXT,\n",
                "  epistemic TEXT,\n",
                "  authority TEXT,\n",
                "  publication_state TEXT,\n",
                "  support_state TEXT,\n",
                "  project_id TEXT,\n",
                "  repository_id TEXT,\n",
                "  worktree_id TEXT,\n",
                "  task_id TEXT,\n",
                "  workstream_id TEXT,\n",
                "  session_id TEXT,\n",
                "  payload_json TEXT NOT NULL,\n",
                "  source_event_seq BLOB NOT NULL CHECK (length(source_event_seq) = 8),\n",
                "  projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8),\n",
                "  CHECK (row_class <> 'object' OR (object_family IS NOT NULL AND object_id IS NOT NULL)),\n",
                "  CHECK (row_class = 'object' OR (object_family IS NULL AND object_id IS NULL))\n",
                ") WITHOUT ROWID;\n",
                "INSERT INTO object_rows SELECT row_id, row_class, object_family, object_kind, object_id, ",
                "current_revision_id, lifecycle, epistemic, authority, publication_state, support_state, ",
                "project_id, repository_id, worktree_id, task_id, workstream_id, session_id, ",
                "ev_json(payload_json), source_event_seq, projection_generation FROM object_rows_v6;\n",
                "DROP TABLE object_rows_v6;\n",
                "CREATE INDEX object_rows_kind_session_idx ON object_rows (object_kind, session_id) ",
                "WHERE session_id IS NOT NULL;\n",
                "CREATE INDEX object_rows_kind_repo_idx ON object_rows (object_kind, repository_id) ",
                "WHERE object_kind IN ('source_receipt', 'evidence_surface');\n",
                "UPDATE store_meta SET schema_version = 5 WHERE id = 1;\n",
                "COMMIT;",
            ))
            .unwrap();
            conn.pragma_update(None, "user_version", 5_i64).unwrap();
        }
        let migrated_v5 = JournalWriter::open(&root).await.unwrap();
        assert_eq!(migrated_v5.project().await.unwrap(), expected_objects);
        migrated_v5.shutdown().await.unwrap();

        // 5. Downgrade physical schema all the way to USER_VERSION = 4 (WITHOUT ROWID, NULL
        //    session_id, v4 store_meta, no partial indexes, plain TEXT) and verify v4 -> v6.
        {
            let db_path = crate::connection::sqlite_path(&root);
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            crate::payload_codec::register_payload_functions(&conn).unwrap();
            conn.execute_batch(concat!(
                "BEGIN IMMEDIATE;\n",
                "ALTER TABLE journal_events RENAME TO journal_events_v6;\n",
                "CREATE TABLE journal_events (\n",
                "  seq BLOB NOT NULL PRIMARY KEY CHECK (length(seq) = 8),\n",
                "  event_id TEXT NOT NULL UNIQUE,\n",
                "  command_id TEXT NOT NULL,\n",
                "  command_hash BLOB NOT NULL CHECK (length(command_hash) = 32),\n",
                "  ordinal INTEGER NOT NULL,\n",
                "  command_event_count INTEGER NOT NULL,\n",
                "  event_type TEXT NOT NULL,\n",
                "  record_class TEXT NOT NULL,\n",
                "  project_id TEXT,\n",
                "  repository_id TEXT,\n",
                "  worktree_id TEXT,\n",
                "  task_id TEXT,\n",
                "  workstream_id TEXT,\n",
                "  session_id TEXT,\n",
                "  execution_lane_id TEXT,\n",
                "  occurred_at_us INTEGER NOT NULL,\n",
                "  ingested_at_us INTEGER NOT NULL,\n",
                "  source_kind TEXT NOT NULL,\n",
                "  payload_schema INTEGER NOT NULL,\n",
                "  payload_json TEXT NOT NULL,\n",
                "  content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),\n",
                "  causation_id TEXT,\n",
                "  correlation_id TEXT,\n",
                "  effective_config_hash BLOB NOT NULL CHECK (length(effective_config_hash) = 32),\n",
                "  algorithm_revision TEXT NOT NULL,\n",
                "  UNIQUE (command_id, ordinal)\n",
                ") WITHOUT ROWID;\n",
                "INSERT INTO journal_events SELECT seq, event_id, command_id, command_hash, ordinal, ",
                "command_event_count, event_type, record_class, project_id, repository_id, worktree_id, ",
                "task_id, workstream_id, session_id, execution_lane_id, occurred_at_us, ingested_at_us, ",
                "source_kind, payload_schema, ev_json(payload_json), content_hash, causation_id, ",
                "correlation_id, effective_config_hash, algorithm_revision FROM journal_events_v6;\n",
                "DROP TABLE journal_events_v6;\n",
                "ALTER TABLE object_rows RENAME TO object_rows_v6;\n",
                "CREATE TABLE object_rows (\n",
                "  row_id TEXT NOT NULL PRIMARY KEY,\n",
                "  row_class TEXT NOT NULL CHECK (row_class IN ('object', 'runtime', 'projection')),\n",
                "  object_family TEXT,\n",
                "  object_kind TEXT,\n",
                "  object_id TEXT,\n",
                "  current_revision_id TEXT,\n",
                "  lifecycle TEXT,\n",
                "  epistemic TEXT,\n",
                "  authority TEXT,\n",
                "  publication_state TEXT,\n",
                "  support_state TEXT,\n",
                "  project_id TEXT,\n",
                "  repository_id TEXT,\n",
                "  worktree_id TEXT,\n",
                "  task_id TEXT,\n",
                "  workstream_id TEXT,\n",
                "  session_id TEXT,\n",
                "  payload_json TEXT NOT NULL,\n",
                "  source_event_seq BLOB NOT NULL CHECK (length(source_event_seq) = 8),\n",
                "  projection_generation BLOB NOT NULL CHECK (length(projection_generation) = 8),\n",
                "  CHECK (row_class <> 'object' OR (object_family IS NOT NULL AND object_id IS NOT NULL)),\n",
                "  CHECK (row_class = 'object' OR (object_family IS NULL AND object_id IS NULL))\n",
                ") WITHOUT ROWID;\n",
                "INSERT INTO object_rows SELECT row_id, row_class, object_family, object_kind, object_id, ",
                "current_revision_id, lifecycle, epistemic, authority, publication_state, support_state, ",
                "project_id, repository_id, worktree_id, task_id, workstream_id, ",
                "CASE WHEN object_kind = 'source_receipt' THEN NULL ELSE session_id END, ",
                "ev_json(payload_json), source_event_seq, projection_generation FROM object_rows_v6;\n",
                "DROP TABLE object_rows_v6;\n",
                "DROP TABLE store_meta;\n",
                "CREATE TABLE store_meta (\n",
                "  id INTEGER PRIMARY KEY CHECK (id = 1),\n",
                "  frontier BLOB NOT NULL CHECK (length(frontier) = 8),\n",
                "  schema_version INTEGER NOT NULL\n",
                ") WITHOUT ROWID;\n",
                "COMMIT;",
            ))
            .unwrap();
            conn.execute(
                "INSERT INTO store_meta (id, frontier, schema_version) VALUES (1, ?1, 4)",
                rusqlite::params![frontier.to_be_bytes().as_slice()],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 4_i64).unwrap();
        }
        let migrated = JournalWriter::open(&root).await.unwrap();
        assert_eq!(migrated.project().await.unwrap(), expected_objects);
        let receipt_row = migrated
            .projection_handle()
            .lock()
            .unwrap()
            .object_row(&format!("object:evidence:source_receipt:{rec_id}"))
            .unwrap()
            .expect("source_receipt row");
        assert_eq!(receipt_row.session_id.as_deref(), Some("mig-session-1"));
        migrated.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn coalesced_multi_receipt_batch_commits_replays_and_rejects_bad_watermark() {
        use crate::SourceIngestWatermark;
        use evertrace_domain::evidence::{
            CaptureCompleteness, ContentTrust, EvidenceByteRange, EvidenceSourceKind,
            HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceArchiveMode,
            SourceInstanceId, SourceObservation, SourceReceipt, SourceRecordIdentity,
            SourceRevision, SourceRevisionMode, SourceRole, hex, payload_fingerprint,
            source_observation_id, source_receipt_id,
        };

        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();

        let instance = SourceInstanceId::parse("session-rollout:s-coalesce:s-coalesce").unwrap();
        let revision = SourceRevision::parse("rev-1").unwrap();
        let build_item = |start: u64, end: u64| {
            let record = SourceRecordIdentity::parse(format!("bytes:{start}-{end}")).unwrap();
            let obs_id = source_observation_id(&instance, &revision, &record).unwrap();
            let rec_id = source_receipt_id(&instance, &revision, &record).unwrap();
            let text = format!(
                r#"{{"type":"event_msg","payload":{{"type":"user_message","message":"msg {start}"}}}}"#
            );
            let cas_ref = hex(&payload_fingerprint(1, text.as_bytes(), None).unwrap());
            let receipt = SourceReceipt {
                source_receipt_id: rec_id,
                source_observation_id: obs_id,
                source_kind: EvidenceSourceKind::CodexSessionJsonl,
                identity_domain: "codex-session-jsonl-v1".into(),
                source_instance_id: instance.clone(),
                source_revision: revision.clone(),
                source_revision_mode: SourceRevisionMode::Append,
                previous_source_revision: None,
                source_ref: "session:s-coalesce".into(),
                source_session_ref: "s-coalesce".into(),
                source_sequence: end,
                source_sequence_origin: Some(0),
                close_watermark: None,
                source_record_identity: record.clone(),
                event_time_us: 1_000 + end as i64,
                event_time_provenance: None,
                recorded_at_us: 2_000 + end as i64,
                identity_strength: IdentityStrength::StableSourceSequence,
                capture_completeness: CaptureCompleteness::Complete,
                observation_role: ObservationRole::Message,
                cas_ref: cas_ref.clone(),
                protected_length: text.len() as u64,
                original_length: text.len() as u64,
                protected_secret_digest: None,
                redaction_spans: Vec::new(),
                protected_presentation: None,
                archive_mode: SourceArchiveMode::ExternalIndexed,
                source_byte_range: Some(EvidenceByteRange { start, end }),
                spool_byte_range: EvidenceByteRange { start, end },
                adapter_manifest_ref: "codex-session-import-v1".into(),
                eligible_event_manifest_ref: "codex-session-import-events-v1".into(),
                adapter_revision: 1,
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
                protection_key_generation: 1,
                repository_instance_id: None,
                worktree_instance_id: None,
                task_id: None,
                lifecycle: None,
                unsupported_record_classification: None,
            };
            let obs = SourceObservation {
                source_observation_id: obs_id,
                source_receipt_ref: rec_id,
                source_instance_id: instance.clone(),
                source_revision: revision.clone(),
                source_record_identity: record,
                source_role: SourceRole::Imported,
                content_trust: ContentTrust::ImportedClaim,
                identity_strength: IdentityStrength::StableSourceSequence,
                capture_completeness: CaptureCompleteness::Complete,
                observation_role: ObservationRole::Message,
                payload_fingerprint: cas_ref.clone(),
                correlation: HostCorrelationEvidence {
                    occurrence_schema_version: 1,
                    host_instance_id: None,
                    host_trace_lineage_id: None,
                    host_lane_key: None,
                    canonical_event_family: None,
                    native_request_id: None,
                    physical_execution_ordinal: None,
                    pairing_role: ObservationRole::Message,
                    field_provenance: Vec::new(),
                    adapter_manifest_ref: "codex-session-import-v1".into(),
                    adapter_revision: 1,
                    strong_gate_receipt_ref: None,
                    admission: evertrace_domain::evidence::CorrelationAdmission::Unavailable,
                    partial_correlation_ref: None,
                    possible_duplicate_group_id: None,
                },
                source_local_evidence: None,
                scope_effect_claims: Vec::new(),
                adapter_revision: 1,
                parser_revision: 2,
                canonicalization_revision: 1,
                detector_revision: 1,
                redaction_revision: 1,
            };
            let surface =
                crate::search::build_evidence_surface(&receipt, &obs, text.as_bytes(), true)
                    .unwrap()
                    .unwrap();
            let drafts = vec![
                JournalEventDraft::runtime(
                    1_000,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::SourceReceiptRecorded(Box::new(receipt)),
                ),
                JournalEventDraft::runtime(
                    1_000,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::SourceObservationRecorded(Box::new(obs)),
                ),
                JournalEventDraft::runtime(
                    1_000,
                    [1; 32],
                    "capture-v1",
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(surface)),
                ),
            ];
            (drafts, EvidenceByteRange { start, end }, cas_ref)
        };

        let (d0, r0, c0) = build_item(0, 10);
        let (d1, r1, c1) = build_item(10, 22);
        let mut wm = SourceIngestWatermark {
            source_instance_id: instance.clone(),
            source_revision: revision.clone(),
            source_sequence: 22,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        };
        let p0 = crate::projections::session_import_prefix_digest(&wm, &r0, None, &c0).unwrap();
        let p1 = crate::projections::session_import_prefix_digest(&wm, &r1, Some(p0), &c1).unwrap();
        wm.confirmed_prefix_digest = Some(p1.clone());

        let mut bad_wm = wm.clone();
        bad_wm.confirmed_prefix_digest = Some("f".repeat(64));
        let mut bad_drafts = d0.clone();
        bad_drafts.extend(d1.clone());
        bad_drafts.push(JournalEventDraft::runtime(
            1_000,
            [1; 32],
            "capture-v1",
            JournalPayload::SourceIngestWatermark(bad_wm),
        ));
        let bad_cmd = JournalCommand::new(CommandId::new_v7(), bad_drafts).unwrap();
        assert_eq!(
            writer.commit(&bad_cmd, 1_000).await,
            Err(StoreError::InvalidInput)
        );

        let mut good_drafts = d0;
        good_drafts.extend(d1);
        good_drafts.push(JournalEventDraft::runtime(
            1_000,
            [1; 32],
            "capture-v1",
            JournalPayload::SourceIngestWatermark(wm),
        ));
        let good_cmd = JournalCommand::new(CommandId::new_v7(), good_drafts).unwrap();
        let outcome = writer.commit(&good_cmd, 1_000).await.unwrap();
        assert!(!outcome.replayed);

        let rows = writer.journal_rows().await.unwrap();
        let projected = writer.project_objects().await.unwrap();
        let replayed = reduce_journal(&rows).unwrap();
        assert_eq!(projected, replayed);
        writer.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_read_live_wal_snapshot_validated_and_deletion_view_smoke() {
        let temp = tempfile::tempdir().unwrap();
        let root = private_store_root(&temp);
        chmod_private(temp.path());
        let mut writer = JournalWriter::open(&root).await.unwrap();
        let readers = writer.read_handle();
        let index = crate::SearchIndex::open_with_read_handle(&root, readers.clone())
            .await
            .unwrap();

        let make_cmd = |label: &str| {
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    1,
                    [1; 32],
                    "objects-v1",
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::ObjectsProjection,
                        target_id: label.to_owned(),
                        algorithm_revision: "objects-v1".into(),
                        source_watermark: 1,
                    }),
                )],
            )
            .unwrap()
        };

        let first = writer.commit(&make_cmd("seed-1"), 1).await.unwrap();
        let second_cmd = make_cmd("seed-2");
        let r_wal = readers.clone();
        let r_del = readers.clone();
        let (wal_res, del_res, snap_res, second_res) = tokio::join!(
            r_wal.project(),
            r_del.deletion_current_view(),
            index.snapshot_after_validated_frontier(first.last_seq),
            writer.commit(&second_cmd, 2),
        );
        let wal_snap = wal_res.unwrap();
        let (del_frontier, del_view) = del_res.unwrap();
        let search_snap = snap_res.unwrap();
        let second = second_res.unwrap();

        assert!(wal_snap.frontier >= first.last_seq);
        assert!(del_frontier >= first.last_seq);
        assert!(del_view.events.is_empty());
        assert!(search_snap.frontier() >= first.last_seq);
        assert!(second.last_seq > first.last_seq);
        drop(search_snap);
        writer.shutdown().await.unwrap();
    }
}
