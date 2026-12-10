use serde::{Deserialize, Serialize};

use crate::ProjectionSnapshot;
use crate::{ObjectRow, ObjectRowClass, StoreError};
use evertrace_capture::CasDigest;
use evertrace_domain::{
    evidence::{SourceInstanceId, SourceRevision},
    ids::{CommandId, RepositoryId, RequestId, WorktreeId, WorktreeSnapshotId},
    repository::{FilesystemIdentity, RepositoryInstance, WorktreeInstance, WorktreeSnapshot},
};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

pub const SESSION_IMPORT_ROW_PREFIX: &str = "runtime:session_import:";
pub const MAX_REPOSITORY_READ_RESTRICTIONS: usize = 16;

/// A source-local read from the writer's committed admission state, not a
/// projection barrier or a partial ProjectionSnapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionImportContext {
    pub frontier: u64,
    pub current: SessionImportCurrent,
    pub job: Option<crate::DurableJob>,
    pub watermark: Option<crate::SourceIngestWatermark>,
    pub previous_revision: Option<SourceRevision>,
    pub recorded_prefix_end: Option<u64>,
    pub repository: Option<evertrace_domain::repository::RepositoryInstance>,
    pub worktree: Option<evertrace_domain::repository::WorktreeInstance>,
    pub repository_purged: bool,
    pub read_repositories: Vec<evertrace_domain::repository::RepositoryInstance>,
    pub read_worktrees: Vec<evertrace_domain::repository::WorktreeInstance>,
    pub read_snapshots: Vec<evertrace_domain::repository::WorktreeSnapshot>,
    /// Repository HEAD history not fully represented by read_snapshots. This
    /// transient query result must never be interpreted as complete negative
    /// continuity evidence; it is not a journal field or projected state.
    pub incomplete_repository_history: Vec<RepositoryId>,
}

/// The bounded repository inputs used to select source-observation authority
/// and resolver preimages. This is request-local and never serialized.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceObservationRepositorySelector {
    pub identity: FilesystemIdentity,
    pub root_path: String,
    pub workspace_hints: BTreeSet<String>,
    pub retained_repository_ids: BTreeSet<RepositoryId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceObservationS11Selector {
    pub repository: SourceObservationRepositorySelector,
    pub source_reference: String,
    pub worktree_entry_paths: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceObservationGuardSelector {
    pub session_id: String,
    pub source_instance_id: SourceInstanceId,
    pub source_revision: SourceRevision,
    pub command_id: CommandId,
    pub s11: SourceObservationS11Selector,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceObservationProgress {
    pub source_instance_id: SourceInstanceId,
    pub source_revision: SourceRevision,
    pub watermark: Option<crate::SourceIngestWatermark>,
    pub recorded_prefix_end: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SourceObservationS11Facts {
    pub repositories: BTreeMap<RepositoryId, RepositoryInstance>,
    pub worktrees: BTreeMap<WorktreeId, WorktreeInstance>,
    pub snapshots: BTreeMap<WorktreeSnapshotId, WorktreeSnapshot>,
}

/// Inputs taken from the actual source/catalog reads before resolver upserts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceObservationGuardInput {
    pub selector: SourceObservationGuardSelector,
    pub source_slots: BTreeMap<String, Option<SessionImportCurrent>>,
    pub source_progress: Vec<SourceObservationProgress>,
    pub target_revision_has_facts: bool,
    pub raw_repositories: crate::RepositoryReadContext,
}

/// Closed, non-serialized compare set for one native source observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceObservationGuard {
    pub(crate) selector: SourceObservationGuardSelector,
    pub(crate) source_slots: BTreeMap<String, Option<SessionImportCurrent>>,
    pub(crate) source_progress: Vec<SourceObservationProgress>,
    pub(crate) raw_repositories: BTreeMap<RepositoryId, RepositoryInstance>,
    pub(crate) raw_purged: BTreeSet<RepositoryId>,
    pub(crate) s11_facts: SourceObservationS11Facts,
}

impl SourceObservationGuard {
    pub fn from_preparation(
        input: SourceObservationGuardInput,
        s11_facts: SourceObservationS11Facts,
    ) -> Result<Self, StoreError> {
        let source_keys = BTreeSet::from([
            input.selector.session_id.clone(),
            input.selector.source_instance_id.as_str().to_owned(),
        ]);
        if input.target_revision_has_facts
            || input.source_slots.keys().cloned().collect::<BTreeSet<_>>() != source_keys
        {
            return Err(StoreError::InvalidInput);
        }
        Ok(Self {
            selector: input.selector,
            source_slots: input.source_slots,
            source_progress: input.source_progress,
            raw_repositories: input.raw_repositories.repositories,
            raw_purged: input.raw_repositories.purged,
            s11_facts,
        })
    }
}

#[derive(Clone, Debug)]
pub struct SessionImportSelection {
    pub contexts: Vec<SessionImportContext>,
    pub has_more: bool,
}

#[derive(Clone, Debug)]
pub struct SessionImportPrefixRecord {
    pub start: u64,
    pub end: u64,
    pub cas_ref: String,
}

#[derive(Clone, Debug)]
pub struct SessionImportPrefixRequest {
    pub source: String,
    pub revision: SourceRevision,
    pub after: u64,
    pub end: u64,
    pub max_records: usize,
    pub max_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct SessionImportPrefixPage {
    pub frontier: u64,
    pub records: Vec<SessionImportPrefixRecord>,
    pub has_more: bool,
}

pub fn is_session_import_source(instance: &str) -> bool {
    instance.starts_with("session-rollout:")
        || instance.starts_with("session-pi:")
        || instance.starts_with("session-agy:")
}

/// Returns `true` when `(observation, receipt)` is a verified weak session-transcript
/// import that carries no host correlation, local native evidence, scope-effect claims,
/// or lifecycle state, and therefore never needs `physical_normalization`.
pub fn is_weak_session_import_observation(
    observation: &evertrace_domain::evidence::SourceObservation,
    receipt: &evertrace_domain::evidence::SourceReceipt,
) -> bool {
    if observation.validate().is_err() || receipt.validate().is_err() {
        return false;
    }
    let correlation = &observation.correlation;
    observation.source_role == evertrace_domain::evidence::SourceRole::Imported
        && observation.content_trust == evertrace_domain::evidence::ContentTrust::ImportedClaim
        && observation.source_instance_id == receipt.source_instance_id
        && observation.source_revision == receipt.source_revision
        && observation.source_record_identity == receipt.source_record_identity
        && observation.source_receipt_ref == receipt.source_receipt_id
        && receipt.source_observation_id == observation.source_observation_id
        && is_session_import_source(receipt.source_instance_id.as_str())
        && matches!(
            (
                receipt.source_kind,
                receipt.identity_domain.as_str(),
                receipt.adapter_manifest_ref.as_str(),
                receipt.eligible_event_manifest_ref.as_str(),
            ),
            (
                evertrace_domain::evidence::EvidenceSourceKind::CodexSessionJsonl,
                "codex-session-jsonl-v1",
                "codex-session-import-v1",
                "codex-session-import-events-v1",
            ) | (
                evertrace_domain::evidence::EvidenceSourceKind::PiSessionJsonl,
                "pi-session-jsonl-v1",
                "pi-session-import-v1",
                "pi-session-import-events-v1",
            ) | (
                evertrace_domain::evidence::EvidenceSourceKind::AgySessionJsonl,
                "agy-transcript-jsonl-v1",
                "agy-session-import-v1",
                "agy-session-import-events-v1",
            )
        )
        && receipt.source_ref.strip_prefix("session:") == Some(receipt.source_session_ref.as_str())
        && receipt.adapter_revision == 1
        && matches!(receipt.parser_revision, 1 | 2)
        && receipt.canonicalization_revision == 1
        && observation.adapter_revision == receipt.adapter_revision
        && correlation.occurrence_schema_version == 1
        && correlation.adapter_revision == receipt.adapter_revision
        && correlation.adapter_manifest_ref == receipt.adapter_manifest_ref
        && observation.parser_revision == receipt.parser_revision
        && observation.canonicalization_revision == receipt.canonicalization_revision
        && observation.detector_revision == receipt.detector_revision
        && observation.redaction_revision == receipt.redaction_revision
        && observation.identity_strength == receipt.identity_strength
        && observation.capture_completeness == receipt.capture_completeness
        && observation.observation_role == receipt.observation_role
        && correlation.pairing_role == receipt.observation_role
        && correlation.admission == evertrace_domain::evidence::CorrelationAdmission::Unavailable
        && correlation.host_instance_id.is_none()
        && correlation.host_trace_lineage_id.is_none()
        && correlation.host_lane_key.is_none()
        && correlation.canonical_event_family.is_none()
        && correlation.native_request_id.is_none()
        && correlation.physical_execution_ordinal.is_none()
        && correlation.field_provenance.is_empty()
        && correlation.strong_gate_receipt_ref.is_none()
        && correlation.partial_correlation_ref.is_none()
        && correlation.possible_duplicate_group_id.is_none()
        && observation.source_local_evidence.is_none()
        && observation.scope_effect_claims.is_empty()
        && receipt.lifecycle.is_none()
}

pub use evertrace_domain::source::{
    MetadataState, SessionAccessDecision, SessionBodyState, WorkspaceResolutionKind,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyStateReason {
    Requested,
    Started,
    Completed,
    TrustUnavailable,
    ApprovalUnavailable,
    ScopeUnresolved,
    BudgetExhausted,
    ImportFailed,
    SourceReplaced,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProspectiveSourceOrigin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_ref: Option<WorktreeSnapshotId>,
    pub observed_end: u64,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub record_start: Option<u64>,
    pub closed: bool,
}

impl ProspectiveSourceOrigin {
    fn validate(&self, file_size: u64) -> Result<(), StoreError> {
        if self.observed_end > file_size
            || self
                .record_start
                .is_some_and(|start| start < self.observed_end || start > file_size)
        {
            return Err(StoreError::InvalidInput);
        }
        Ok(())
    }
}

pub const SESSION_METADATA_PARSER_VERSION: u32 = 2;

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMetadata {
    pub source_path: String,
    pub source_format: String,
    pub started_at_us: Option<i64>,
    pub ended_at_us: Option<i64>,
    pub host: Option<String>,
    pub model_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_subagent: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub source_missing: bool,
    pub workspace_hint: Option<String>,
    pub repository_hint: Option<String>,
    pub worktree_hint: Option<String>,
    pub workspace_resolution_kind: WorkspaceResolutionKind,
    pub resolved_repository_instance_id: Option<RepositoryId>,
    pub resolved_worktree_instance_id: Option<WorktreeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_read_restrictions: Option<Vec<RepositoryId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prospective_origin: Option<ProspectiveSourceOrigin>,
    pub file_size: u64,
    pub file_mtime_us: i64,
    pub source_fingerprint: String,
    pub source_revision: SourceRevision,
    pub parser_version: u32,
    pub metadata_state: MetadataState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionImportEventKind {
    MetadataObserved {
        metadata: Box<SessionMetadata>,
    },
    AccessDecision {
        decision: SessionAccessDecision,
        local_request_ref: RequestId,
        provenance_refs: Vec<String>,
    },
    BodyStateAdvanced {
        body_state: SessionBodyState,
        reason: BodyStateReason,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionImportEvent {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_instance_id: Option<String>,
    pub revision: u64,
    pub predecessor_revision: Option<u64>,
    pub occurred_at_us: i64,
    pub event: SessionImportEventKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionImportCurrent {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_instance_id: Option<String>,
    pub revision: u64,
    pub metadata: SessionMetadata,
    pub access_decision: Option<SessionAccessDecision>,
    pub body_state: SessionBodyState,
    pub source_event_seq: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionImportCurrentView {
    pub frontier: u64,
    pub sessions: BTreeMap<String, SessionImportCurrent>,
}

impl SessionImportCurrentView {
    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        Self::from_rows(snapshot.frontier, &snapshot.rows)
    }

    /// Decode current import state from a caller-owned, already filtered row
    /// selection. The supplied frontier remains an explicit freshness input;
    /// this does not present the selection as a complete projection snapshot.
    pub fn from_rows(frontier: u64, rows: &[ObjectRow]) -> Result<Self, StoreError> {
        let mut sessions = BTreeMap::new();
        for row in rows {
            let Some(value) = restore_current(row)? else {
                continue;
            };
            if value.source_event_seq > frontier
                || sessions.insert(value.source_key(), value).is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Ok(Self { frontier, sessions })
    }
}

impl SessionImportEvent {
    pub fn source_key(&self) -> String {
        self.source_instance_id
            .clone()
            .unwrap_or_else(|| self.session_id.clone())
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if !valid_text(&self.session_id, 512)
            || !valid_source_instance(&self.session_id, self.source_instance_id.as_deref())
            || self.revision == 0
            || self.occurred_at_us < 0
            || self.predecessor_revision != self.revision.checked_sub(1).filter(|v| *v != 0)
        {
            return Err(StoreError::InvalidInput);
        }
        match &self.event {
            SessionImportEventKind::MetadataObserved { metadata } => metadata.validate(),
            SessionImportEventKind::AccessDecision {
                provenance_refs, ..
            } => {
                if !valid_refs(provenance_refs) {
                    return Err(StoreError::InvalidInput);
                }
                Ok(())
            }
            SessionImportEventKind::BodyStateAdvanced { body_state, reason }
                if reason_matches(*body_state, *reason) =>
            {
                Ok(())
            }
            SessionImportEventKind::BodyStateAdvanced { .. } => Err(StoreError::InvalidInput),
        }
    }
}

impl SessionImportCurrent {
    pub fn source_key(&self) -> String {
        self.source_instance_id
            .clone()
            .unwrap_or_else(|| self.session_id.clone())
    }

    pub fn source_instance(&self) -> String {
        self.source_key()
    }

    /// Resolve one newly imported record's scope. File safety and current trust
    /// remain the caller's checks; a prospective origin never grants its prefix.
    pub fn import_scope(
        &self,
        range: &evertrace_domain::evidence::EvidenceByteRange,
        origin_snapshot: Option<&evertrace_domain::repository::WorktreeSnapshot>,
        origin_worktree: Option<&evertrace_domain::repository::WorktreeInstance>,
    ) -> Result<(Option<RepositoryId>, Option<WorktreeId>), StoreError> {
        if range.end <= range.start || self.access_decision == Some(SessionAccessDecision::Revoked)
        {
            return Err(StoreError::InvalidInput);
        }
        if let Some(origin) = &self.metadata.prospective_origin {
            let fence = origin.record_start.ok_or(StoreError::InvalidInput)?;
            if range.start < fence && range.end > fence {
                return Err(StoreError::InvalidInput);
            }
            if range.start >= fence && !origin.closed {
                if let Some(snapshot_ref) = origin.snapshot_ref {
                    let snapshot = origin_snapshot.ok_or(StoreError::InvalidInput)?;
                    let worktree = origin_worktree.ok_or(StoreError::InvalidInput)?;
                    if snapshot.worktree_snapshot_id != snapshot_ref
                        || snapshot.worktree_instance_id != worktree.worktree_instance_id
                        || !self
                            .metadata
                            .repository_read_restrictions
                            .as_ref()
                            .is_some_and(|ids| {
                                ids.binary_search(&worktree.repository_instance_id).is_ok()
                            })
                    {
                        return Err(StoreError::InvalidInput);
                    }
                    return Ok((
                        Some(worktree.repository_instance_id),
                        Some(worktree.worktree_instance_id),
                    ));
                }
                return if self.metadata.workspace_resolution_kind
                    == WorkspaceResolutionKind::NonRepository
                {
                    Ok((None, None))
                } else {
                    Err(StoreError::InvalidInput)
                };
            }
        }
        if self.metadata.workspace_resolution_kind == WorkspaceResolutionKind::Repository {
            Ok((
                self.metadata.resolved_repository_instance_id,
                self.metadata.resolved_worktree_instance_id,
            ))
        } else if self.access_decision == Some(SessionAccessDecision::Approved)
            || (self.metadata.workspace_resolution_kind == WorkspaceResolutionKind::NonRepository
                && self
                    .metadata
                    .prospective_origin
                    .as_ref()
                    .is_some_and(|origin| origin.snapshot_ref.is_none() && !origin.closed))
        {
            Ok((None, None))
        } else {
            Err(StoreError::InvalidInput)
        }
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if !valid_text(&self.session_id, 512)
            || !valid_source_instance(&self.session_id, self.source_instance_id.as_deref())
            || self.revision == 0
            || self.source_event_seq == 0
        {
            return Err(StoreError::InvalidInput);
        }
        self.metadata.validate()?;
        if matches!(
            self.body_state,
            SessionBodyState::Queued | SessionBodyState::Importing
        ) && self.access_decision == Some(SessionAccessDecision::Revoked)
            && self.metadata.prospective_origin.is_some()
        {
            return Err(StoreError::InvalidInput);
        }
        if self.metadata.repository_read_restrictions.is_some() {
            if self.metadata.workspace_resolution_kind != WorkspaceResolutionKind::Repository
                && matches!(
                    self.body_state,
                    SessionBodyState::Queued
                        | SessionBodyState::Importing
                        | SessionBodyState::Partial
                        | SessionBodyState::Imported
                )
            {
                let has_prospective_route = self
                    .metadata
                    .prospective_origin
                    .as_ref()
                    .is_some_and(|origin| !origin.closed && origin.record_start.is_some());
                let archived_prospective_progress = self.metadata.prospective_origin.is_some()
                    && matches!(
                        self.body_state,
                        SessionBodyState::Partial | SessionBodyState::Imported
                    );
                if !archived_prospective_progress
                    && (self.access_decision == Some(SessionAccessDecision::Revoked)
                        || (self.access_decision != Some(SessionAccessDecision::Approved)
                            && !has_prospective_route))
                {
                    return Err(StoreError::InvalidInput);
                }
            }
            return Ok(());
        }
        match self.metadata.workspace_resolution_kind {
            WorkspaceResolutionKind::Repository => {
                if self.access_decision.is_some() {
                    return Err(StoreError::InvalidInput);
                }
            }
            WorkspaceResolutionKind::NonRepository => {
                let has_prospective_route = self
                    .metadata
                    .prospective_origin
                    .as_ref()
                    .is_some_and(|origin| !origin.closed && origin.record_start.is_some());
                if matches!(
                    self.body_state,
                    SessionBodyState::Queued
                        | SessionBodyState::Importing
                        | SessionBodyState::Partial
                        | SessionBodyState::Imported
                ) && self.access_decision != Some(SessionAccessDecision::Approved)
                    && !has_prospective_route
                {
                    return Err(StoreError::InvalidInput);
                }
            }
            WorkspaceResolutionKind::Ambiguous | WorkspaceResolutionKind::Unavailable => {
                if self.access_decision.is_some()
                    || !matches!(
                        self.body_state,
                        SessionBodyState::NotImported
                            | SessionBodyState::BlockedScopeUnresolved
                            | SessionBodyState::Failed
                            | SessionBodyState::SourceReplaced
                    )
                {
                    return Err(StoreError::InvalidInput);
                }
            }
        }
        Ok(())
    }
}

impl SessionMetadata {
    pub fn workspace_matches_path(&self, path: &str) -> bool {
        Self::workspace_hint_matches_path(self.workspace_hint.as_deref(), path)
    }

    pub fn workspace_hint_matches_path(workspace_hint: Option<&str>, path: &str) -> bool {
        workspace_hint.is_some_and(|workspace| {
            std::path::Path::new(workspace).is_absolute()
                && std::path::Path::new(path).is_absolute()
                && std::path::Path::new(workspace).starts_with(path)
        })
    }

    pub fn repository_candidate(
        &self,
        repository: &evertrace_domain::repository::RepositoryInstance,
    ) -> bool {
        self.workspace_matches_path(&repository.current_path)
            || repository
                .path_history
                .iter()
                .any(|path| self.workspace_matches_path(&path.path))
    }

    pub fn read_restrictions(&self) -> impl Iterator<Item = RepositoryId> + '_ {
        self.repository_read_restrictions
            .iter()
            .flatten()
            .copied()
            .chain(self.resolved_repository_instance_id)
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if let Some(origin) = &self.prospective_origin {
            origin.validate(self.file_size)?;
            if self.repository_read_restrictions.is_none() {
                return Err(StoreError::InvalidInput);
            }
        }
        if let Some(restrictions) = &self.repository_read_restrictions
            && (restrictions.len() > MAX_REPOSITORY_READ_RESTRICTIONS
                || restrictions.windows(2).any(|pair| pair[0] >= pair[1])
                || self
                    .resolved_repository_instance_id
                    .is_some_and(|id| restrictions.binary_search(&id).is_err()))
        {
            return Err(StoreError::InvalidInput);
        }
        if !valid_text(&self.source_path, 4096)
            || !valid_text(&self.source_format, 64)
            || self.file_mtime_us < 0
            || self.parser_version == 0
            || !valid_text(&self.source_fingerprint, 256)
            || CasDigest::from_str(&self.source_fingerprint).is_err()
            || self.started_at_us.is_some_and(|v| v < 0)
            || self.ended_at_us.is_some_and(|v| v < 0)
            || self
                .started_at_us
                .zip(self.ended_at_us)
                .is_some_and(|(a, b)| a > b)
            || self.title.as_deref().is_some_and(|v| !valid_text(v, 256))
            || [
                self.host.as_deref(),
                self.model_profile.as_deref(),
                self.workspace_hint.as_deref(),
                self.repository_hint.as_deref(),
                self.worktree_hint.as_deref(),
            ]
            .into_iter()
            .flatten()
            .any(|v| !valid_text(v, 4096))
        {
            return Err(StoreError::InvalidInput);
        }
        SourceRevision::parse(self.source_revision.as_str().to_owned())
            .map_err(|_| StoreError::InvalidInput)?;
        let ids = (
            self.resolved_repository_instance_id.is_some(),
            self.resolved_worktree_instance_id.is_some(),
        );
        if matches!(
            self.workspace_resolution_kind,
            WorkspaceResolutionKind::Repository
        ) != (ids.0 && ids.1)
            || (!matches!(
                self.workspace_resolution_kind,
                WorkspaceResolutionKind::Repository
            ) && (ids.0 || ids.1))
        {
            return Err(StoreError::InvalidInput);
        }
        Ok(())
    }
}

fn prospective_origin_transition_is_valid(
    old: &SessionMetadata,
    next: &SessionMetadata,
    source_revision_changed: bool,
    body_state: SessionBodyState,
) -> bool {
    if source_revision_changed {
        return true;
    }
    match (&old.prospective_origin, &next.prospective_origin) {
        (None, None) => true,
        (None, Some(_)) => matches!(
            body_state,
            SessionBodyState::NotImported | SessionBodyState::SourceReplaced
        ),
        (Some(_), None) => false,
        (Some(previous), Some(current)) => {
            previous.snapshot_ref == current.snapshot_ref
                && previous.observed_end == current.observed_end
                && match (previous.record_start, current.record_start) {
                    (None, None) => true,
                    (None, Some(start)) => start >= previous.observed_end,
                    (Some(old_start), Some(new_start)) => old_start == new_start,
                    (Some(_), None) => false,
                }
                && (!previous.closed || current.closed)
        }
    }
}

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

pub fn apply_session_event(
    current: Option<&SessionImportCurrent>,
    event: &SessionImportEvent,
    seq: u64,
) -> Result<SessionImportCurrent, StoreError> {
    event.validate()?;
    match (current, &event.event) {
        (None, SessionImportEventKind::MetadataObserved { metadata }) if event.revision == 1 => {
            let next = SessionImportCurrent {
                session_id: event.session_id.clone(),
                source_instance_id: event.source_instance_id.clone(),
                revision: 1,
                metadata: metadata.as_ref().clone(),
                access_decision: None,
                body_state: SessionBodyState::NotImported,
                source_event_seq: seq,
            };
            next.validate()?;
            Ok(next)
        }
        (None, _) => Err(StoreError::InvalidInput),
        (Some(old), _)
            if old.session_id != event.session_id
                || old.source_instance_id != event.source_instance_id
                || event.predecessor_revision != Some(old.revision) =>
        {
            Err(StoreError::InvalidInput)
        }
        (Some(old), SessionImportEventKind::MetadataObserved { metadata }) => {
            match &metadata.repository_read_restrictions {
                None if old.metadata.repository_read_restrictions.is_some() => {
                    return Err(StoreError::InvalidInput);
                }
                Some(restrictions)
                    if old
                        .metadata
                        .read_restrictions()
                        .any(|id| restrictions.binary_search(&id).is_err()) =>
                {
                    return Err(StoreError::InvalidInput);
                }
                _ => {}
            }
            if &old.metadata == metadata.as_ref() {
                return Err(StoreError::InvalidInput);
            }
            let source_changed = old.metadata.source_revision != metadata.source_revision
                || metadata.file_size < old.metadata.file_size
                || (metadata.source_path == old.metadata.source_path
                    && metadata.file_size == old.metadata.file_size
                    && old.metadata.file_mtime_us != metadata.file_mtime_us);
            let source_revision_changed = old.metadata.source_revision != metadata.source_revision;
            if !prospective_origin_transition_is_valid(
                &old.metadata,
                metadata,
                source_revision_changed,
                old.body_state,
            ) {
                return Err(StoreError::InvalidInput);
            }
            if source_changed
                && !matches!(
                    old.body_state,
                    SessionBodyState::NotImported | SessionBodyState::SourceReplaced
                )
            {
                return Err(StoreError::InvalidInput);
            }
            let mut next = old.clone();
            next.revision = event.revision;
            next.metadata = metadata.as_ref().clone();
            next.source_event_seq = seq;
            if (source_changed
                || (metadata.repository_read_restrictions.is_none()
                    && metadata.workspace_resolution_kind
                        != WorkspaceResolutionKind::NonRepository))
                && !(metadata.repository_read_restrictions.is_some()
                    && old.access_decision == Some(SessionAccessDecision::Revoked))
            {
                next.access_decision = None;
            }
            next.validate()?;
            Ok(next)
        }
        (Some(old), SessionImportEventKind::AccessDecision { decision, .. }) => {
            if old.metadata.repository_read_restrictions.is_none()
                && old.metadata.workspace_resolution_kind != WorkspaceResolutionKind::NonRepository
            {
                return Err(StoreError::InvalidInput);
            }
            if old.access_decision == Some(*decision) {
                return Err(StoreError::InvalidInput);
            }
            let mut next = old.clone();
            next.revision = event.revision;
            next.access_decision = Some(*decision);
            next.source_event_seq = seq;
            next.validate()?;
            Ok(next)
        }
        (Some(old), SessionImportEventKind::BodyStateAdvanced { body_state, .. }) => {
            if !body_transition(old.body_state, *body_state) {
                return Err(StoreError::InvalidInput);
            }
            if *body_state == SessionBodyState::Queued {
                let has_prospective_route = old
                    .metadata
                    .prospective_origin
                    .as_ref()
                    .is_some_and(|origin| !origin.closed && origin.record_start.is_some());
                if (old.metadata.prospective_origin.is_some()
                    && old.access_decision == Some(SessionAccessDecision::Revoked))
                    || (old.metadata.workspace_resolution_kind
                        != WorkspaceResolutionKind::Repository
                        && old.access_decision != Some(SessionAccessDecision::Approved)
                        && !has_prospective_route)
                {
                    return Err(StoreError::InvalidInput);
                }
            }
            let mut next = old.clone();
            next.revision = event.revision;
            next.body_state = *body_state;
            next.source_event_seq = seq;
            next.validate()?;
            Ok(next)
        }
    }
}

pub fn session_import_row_id(session_id: &str) -> String {
    format!("{SESSION_IMPORT_ROW_PREFIX}{session_id}")
}

pub fn current_row(value: &SessionImportCurrent, generation: u64) -> Result<ObjectRow, StoreError> {
    value.validate()?;
    Ok(ObjectRow {
        row_id: session_import_row_id(&value.source_key()),
        row_class: Some(ObjectRowClass::Runtime),
        object_family: None,
        object_kind: Some("session_import_current".into()),
        object_id: None,
        current_revision_id: Some(value.revision.to_string()),
        lifecycle: None,
        epistemic: None,
        authority: None,
        publication_state: None,
        support_state: None,
        project_id: None,
        repository_id: value
            .metadata
            .resolved_repository_instance_id
            .map(|id| id.to_string()),
        worktree_id: value
            .metadata
            .resolved_worktree_instance_id
            .map(|id| id.to_string()),
        task_id: None,
        workstream_id: None,
        session_id: Some(value.session_id.clone()),
        payload_json: Some(
            serde_json::to_string(value)
                .map_err(|_| StoreError::Serialization)?
                .into(),
        ),
        source_event_seq: value.source_event_seq,
        projection_generation: generation,
    })
}

pub fn restore_current(row: &ObjectRow) -> Result<Option<SessionImportCurrent>, StoreError> {
    if row.object_kind.as_deref() != Some("session_import_current") {
        return Ok(None);
    }
    let json = row
        .payload_json
        .as_deref()
        .ok_or(StoreError::StoreCorrupt)?;
    let value: SessionImportCurrent =
        serde_json::from_str(json).map_err(|_| StoreError::StoreCorrupt)?;
    if row.row_id != session_import_row_id(&value.source_key())
        || row.row_class != Some(ObjectRowClass::Runtime)
        || row.object_id.is_some()
        || row.current_revision_id.as_deref() != Some(&value.revision.to_string())
        || row.session_id.as_deref() != Some(&value.session_id)
        || row.source_event_seq != value.source_event_seq
        || row.object_family.is_some()
        || row.repository_id
            != value
                .metadata
                .resolved_repository_instance_id
                .map(|id| id.to_string())
        || row.worktree_id
            != value
                .metadata
                .resolved_worktree_instance_id
                .map(|id| id.to_string())
        || row.task_id.is_some()
        || row.workstream_id.is_some()
        || row.lifecycle.is_some()
        || row.epistemic.is_some()
        || row.authority.is_some()
        || row.publication_state.is_some()
        || row.support_state.is_some()
        || row.project_id.is_some()
        || serde_json::to_string(&value).map_err(|_| StoreError::StoreCorrupt)? != json
    {
        return Err(StoreError::StoreCorrupt);
    }
    value.validate().map_err(|_| StoreError::StoreCorrupt)?;
    Ok(Some(value))
}

fn body_transition(from: SessionBodyState, to: SessionBodyState) -> bool {
    use SessionBodyState::*;
    matches!(
        (from, to),
        (
            NotImported,
            Queued | BlockedUntrusted | BlockedUnapproved | BlockedScopeUnresolved
        ) | (
            Queued,
            Importing
                | BlockedUntrusted
                | BlockedUnapproved
                | BlockedScopeUnresolved
                | Failed
                | SourceReplaced
        ) | (
            Importing,
            Imported | Partial | Failed | BlockedUntrusted | BlockedUnapproved | SourceReplaced
        ) | (
            Partial,
            Queued
                | Importing
                | BlockedUntrusted
                | BlockedUnapproved
                | BlockedScopeUnresolved
                | SourceReplaced
        ) | (Failed, Queued)
            | (SourceReplaced, Queued)
            | (BlockedUntrusted, Queued)
            | (BlockedUnapproved, Queued)
            | (BlockedScopeUnresolved, Queued)
            | (
                Imported,
                Queued
                    | BlockedUntrusted
                    | BlockedUnapproved
                    | BlockedScopeUnresolved
                    | SourceReplaced
            )
    )
}

fn reason_matches(state: SessionBodyState, reason: BodyStateReason) -> bool {
    matches!(
        (state, reason),
        (SessionBodyState::Queued, BodyStateReason::Requested)
            | (SessionBodyState::Importing, BodyStateReason::Started)
            | (SessionBodyState::Imported, BodyStateReason::Completed)
            | (
                SessionBodyState::BlockedUntrusted,
                BodyStateReason::TrustUnavailable
            )
            | (
                SessionBodyState::BlockedUnapproved,
                BodyStateReason::ApprovalUnavailable
            )
            | (
                SessionBodyState::BlockedScopeUnresolved,
                BodyStateReason::ScopeUnresolved
            )
            | (SessionBodyState::Partial, BodyStateReason::BudgetExhausted)
            | (
                SessionBodyState::Partial,
                BodyStateReason::ApprovalUnavailable
            )
            | (SessionBodyState::Failed, BodyStateReason::ImportFailed)
            | (
                SessionBodyState::SourceReplaced,
                BodyStateReason::SourceReplaced
            )
    )
}

fn valid_source_instance(session: &str, source: Option<&str>) -> bool {
    source.is_some_and(|source| {
        source
            .strip_prefix(&format!("session-rollout:{session}:"))
            .is_some_and(|rollout| {
                rollout.len() == 36
                    && rollout.bytes().enumerate().all(|(i, b)| {
                        if [8, 13, 18, 23].contains(&i) {
                            b == b'-'
                        } else {
                            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                        }
                    })
            })
            || source
                .strip_prefix("session-pi:")
                .or_else(|| source.strip_prefix("session-agy:"))
                .is_some_and(|id| id == session && valid_native_session_id(id))
    })
}

fn valid_native_session_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}
fn valid_refs(values: &[String]) -> bool {
    !values.is_empty()
        && values.len() <= 32
        && values.windows(2).all(|p| p[0] < p[1])
        && values.iter().all(|v| valid_text(v, 512))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(revision: &str, fingerprint: &str) -> SessionMetadata {
        SessionMetadata {
            source_path: "2026/08/30/rollout-2026-08-30T00-00-00-session-a.jsonl".into(),
            source_format: "codex_rollout_jsonl_v1".into(),
            started_at_us: None,
            ended_at_us: None,
            host: None,
            model_profile: None,
            title: None,
            is_subagent: false,
            source_missing: false,
            workspace_hint: None,
            repository_hint: None,
            worktree_hint: None,
            workspace_resolution_kind: WorkspaceResolutionKind::NonRepository,
            resolved_repository_instance_id: None,
            resolved_worktree_instance_id: None,
            repository_read_restrictions: None,
            prospective_origin: None,
            file_size: 10,
            file_mtime_us: 1,
            source_fingerprint: fingerprint.into(),
            source_revision: SourceRevision::parse(revision).unwrap(),
            parser_version: 1,
            metadata_state: MetadataState::Indexed,
        }
    }

    const TEST_SOURCE_INSTANCE: &str =
        "session-rollout:session-a:019d0000-0000-7000-8000-000000000001";

    fn event(revision: u64, event: SessionImportEventKind) -> SessionImportEvent {
        SessionImportEvent {
            source_instance_id: Some(TEST_SOURCE_INSTANCE.into()),
            session_id: "session-a".into(),
            revision,
            predecessor_revision: revision.checked_sub(1).filter(|value| *value != 0),
            occurred_at_us: i64::try_from(revision).unwrap(),
            event,
        }
    }

    #[test]
    fn canonical_rollout_source_is_required_and_separates_rows() {
        let digest = "1".repeat(64);
        let mut missing = event(
            1,
            SessionImportEventKind::MetadataObserved {
                metadata: Box::new(metadata(&digest, &digest)),
            },
        );
        missing.source_instance_id = None;
        assert!(apply_session_event(None, &missing, 1).is_err());

        let first = event(
            1,
            SessionImportEventKind::MetadataObserved {
                metadata: Box::new(metadata(&digest, &digest)),
            },
        );
        let current = apply_session_event(None, &first, 1).unwrap();
        let row = current_row(&current, 1).unwrap();
        assert_eq!(row.row_id, session_import_row_id(TEST_SOURCE_INSTANCE));
        assert_eq!(current.source_instance(), TEST_SOURCE_INSTANCE);
        let mut next = first;
        next.source_instance_id =
            Some("session-rollout:session-a:019d0000-0000-7000-8000-000000000002".into());
        let separate = apply_session_event(None, &next, 2).unwrap();
        assert_ne!(current_row(&separate, 1).unwrap().row_id, row.row_id);
        assert_eq!(restore_current(&row).unwrap(), Some(current));
        next.revision = 2;
        next.predecessor_revision = Some(1);
        assert!(apply_session_event(restore_current(&row).unwrap().as_ref(), &next, 3).is_err());
    }

    #[test]
    fn prospective_origin_is_monotone_and_queues_only_a_live_resolved_route() {
        let digest = "1".repeat(64);
        let initial = apply_session_event(
            None,
            &event(
                1,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata(&digest, &digest)),
                },
            ),
            1,
        )
        .unwrap();
        let mut observed_metadata = initial.metadata.clone();
        observed_metadata.repository_read_restrictions = Some(Vec::new());
        observed_metadata.prospective_origin = Some(ProspectiveSourceOrigin {
            snapshot_ref: Some(WorktreeSnapshotId::new_v7()),
            observed_end: 4,
            record_start: None,
            closed: false,
        });
        let observed = apply_session_event(
            Some(&initial),
            &event(
                2,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(observed_metadata.clone()),
                },
            ),
            2,
        )
        .unwrap();
        let mut missing_record_start = serde_json::to_value(&observed_metadata).unwrap();
        missing_record_start["prospective_origin"]
            .as_object_mut()
            .unwrap()
            .remove("record_start");
        assert!(serde_json::from_value::<SessionMetadata>(missing_record_start).is_err());
        let mut unknown_origin_field = serde_json::to_value(&observed_metadata).unwrap();
        unknown_origin_field["prospective_origin"]["unexpected"] = true.into();
        assert!(serde_json::from_value::<SessionMetadata>(unknown_origin_field).is_err());

        observed_metadata
            .prospective_origin
            .as_mut()
            .unwrap()
            .record_start = Some(6);
        let resolved = apply_session_event(
            Some(&observed),
            &event(
                3,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(observed_metadata.clone()),
                },
            ),
            3,
        )
        .unwrap();
        let queued = apply_session_event(
            Some(&resolved),
            &event(
                4,
                SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Queued,
                    reason: BodyStateReason::Requested,
                },
            ),
            4,
        )
        .unwrap();
        assert_eq!(queued.access_decision, None);
        assert_eq!(queued.metadata.resolved_repository_instance_id, None);
        assert_eq!(queued.metadata.resolved_worktree_instance_id, None);
        queued.validate().unwrap();

        let importing = apply_session_event(
            Some(&queued),
            &event(
                5,
                SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Importing,
                    reason: BodyStateReason::Started,
                },
            ),
            5,
        )
        .unwrap();
        let suffix_only = apply_session_event(
            Some(&importing),
            &event(
                6,
                SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::Partial,
                    reason: BodyStateReason::ApprovalUnavailable,
                },
            ),
            6,
        )
        .unwrap();
        assert_eq!(suffix_only.access_decision, None);
        assert_eq!(suffix_only.body_state, SessionBodyState::Partial);
        suffix_only.validate().unwrap();

        let earlier = evertrace_domain::evidence::EvidenceByteRange { start: 0, end: 2 };
        assert!(resolved.import_scope(&earlier, None, None).is_err());
        let mut approved = resolved.clone();
        approved.access_decision = Some(SessionAccessDecision::Approved);
        assert_eq!(
            approved.import_scope(&earlier, None, None).unwrap(),
            (None, None)
        );
        let mut archived = resolved.clone();
        archived.body_state = SessionBodyState::Partial;
        archived
            .metadata
            .prospective_origin
            .as_mut()
            .unwrap()
            .closed = true;
        archived.validate().unwrap();
        let later = evertrace_domain::evidence::EvidenceByteRange { start: 6, end: 8 };
        assert!(archived.import_scope(&later, None, None).is_err());
        archived.access_decision = Some(SessionAccessDecision::Approved);
        assert_eq!(
            archived.import_scope(&later, None, None).unwrap(),
            (None, None)
        );

        let mut invalid = observed_metadata.clone();
        invalid.prospective_origin.as_mut().unwrap().observed_end = 5;
        assert!(
            apply_session_event(
                Some(&resolved),
                &event(
                    4,
                    SessionImportEventKind::MetadataObserved {
                        metadata: Box::new(invalid),
                    },
                ),
                4,
            )
            .is_err()
        );
        let mut invalid = observed_metadata.clone();
        invalid.prospective_origin.as_mut().unwrap().record_start = Some(7);
        assert!(
            apply_session_event(
                Some(&resolved),
                &event(
                    4,
                    SessionImportEventKind::MetadataObserved {
                        metadata: Box::new(invalid),
                    },
                ),
                4,
            )
            .is_err()
        );
        let mut invalid = observed_metadata.clone();
        invalid.prospective_origin = None;
        assert!(
            apply_session_event(
                Some(&resolved),
                &event(
                    4,
                    SessionImportEventKind::MetadataObserved {
                        metadata: Box::new(invalid),
                    },
                ),
                4,
            )
            .is_err()
        );
        let mut invalid = observed_metadata.clone();
        invalid.prospective_origin.as_mut().unwrap().snapshot_ref =
            Some(WorktreeSnapshotId::new_v7());
        assert!(
            apply_session_event(
                Some(&resolved),
                &event(
                    4,
                    SessionImportEventKind::MetadataObserved {
                        metadata: Box::new(invalid),
                    },
                ),
                4,
            )
            .is_err()
        );
        let mut invalid = observed_metadata.clone();
        invalid.prospective_origin.as_mut().unwrap().record_start = Some(11);
        assert!(invalid.validate().is_err());

        assert!(
            apply_session_event(
                Some(&observed),
                &event(
                    3,
                    SessionImportEventKind::BodyStateAdvanced {
                        body_state: SessionBodyState::Queued,
                        reason: BodyStateReason::Requested,
                    },
                ),
                3,
            )
            .is_err()
        );
        let mut closed_metadata = observed_metadata.clone();
        closed_metadata.prospective_origin.as_mut().unwrap().closed = true;
        let closed = apply_session_event(
            Some(&resolved),
            &event(
                4,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(closed_metadata.clone()),
                },
            ),
            4,
        )
        .unwrap();
        assert!(
            apply_session_event(
                Some(&closed),
                &event(
                    5,
                    SessionImportEventKind::BodyStateAdvanced {
                        body_state: SessionBodyState::Queued,
                        reason: BodyStateReason::Requested,
                    },
                ),
                5,
            )
            .is_err()
        );
        closed_metadata.prospective_origin.as_mut().unwrap().closed = false;
        assert!(
            apply_session_event(
                Some(&closed),
                &event(
                    5,
                    SessionImportEventKind::MetadataObserved {
                        metadata: Box::new(closed_metadata),
                    },
                ),
                5,
            )
            .is_err()
        );

        let revoked = apply_session_event(
            Some(&resolved),
            &event(
                4,
                SessionImportEventKind::AccessDecision {
                    decision: SessionAccessDecision::Revoked,
                    local_request_ref: RequestId::new_v7(),
                    provenance_refs: vec!["local_cli:revoke".into()],
                },
            ),
            4,
        )
        .unwrap();
        assert!(
            apply_session_event(
                Some(&revoked),
                &event(
                    5,
                    SessionImportEventKind::BodyStateAdvanced {
                        body_state: SessionBodyState::Queued,
                        reason: BodyStateReason::Requested,
                    },
                ),
                5,
            )
            .is_err()
        );
        let mut corrupted = queued;
        corrupted.access_decision = Some(SessionAccessDecision::Revoked);
        assert!(corrupted.validate().is_err());
    }

    #[test]
    fn read_restrictions_are_monotone_without_granting_approval() {
        let digest = "1".repeat(64);
        let mut metadata = metadata(&digest, &digest);
        metadata.workspace_resolution_kind = WorkspaceResolutionKind::Ambiguous;
        let old = apply_session_event(
            None,
            &event(
                1,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata.clone()),
                },
            ),
            1,
        )
        .unwrap();
        metadata.repository_read_restrictions = Some(Vec::new());
        let observed = apply_session_event(
            Some(&old),
            &event(
                2,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata.clone()),
                },
            ),
            2,
        )
        .unwrap();
        assert_eq!(observed.access_decision, None);
        assert_eq!(
            restore_current(&current_row(&observed, 1).unwrap()).unwrap(),
            Some(observed.clone())
        );
        let approved = apply_session_event(
            Some(&observed),
            &event(
                3,
                SessionImportEventKind::AccessDecision {
                    decision: SessionAccessDecision::Approved,
                    local_request_ref: RequestId::new_v7(),
                    provenance_refs: vec!["local_cli:request".into()],
                },
            ),
            3,
        )
        .unwrap();
        let repository = RepositoryId::new_v7();
        metadata.repository_read_restrictions = Some(vec![repository]);
        let restricted_event = event(
            4,
            SessionImportEventKind::MetadataObserved {
                metadata: Box::new(metadata.clone()),
            },
        );
        let restricted = apply_session_event(Some(&approved), &restricted_event, 4).unwrap();
        assert_eq!(
            restricted.access_decision,
            Some(SessionAccessDecision::Approved)
        );
        assert_eq!(restricted.metadata.resolved_repository_instance_id, None);
        assert!(
            apply_session_event(
                Some(&restricted),
                &event(5, restricted_event.event.clone()),
                5
            )
            .is_err()
        );
        for dropped in [None, Some(Vec::new())] {
            let mut invalid = metadata.clone();
            invalid.repository_read_restrictions = dropped;
            assert!(
                apply_session_event(
                    Some(&restricted),
                    &event(
                        5,
                        SessionImportEventKind::MetadataObserved {
                            metadata: Box::new(invalid),
                        }
                    ),
                    5
                )
                .is_err()
            );
        }
        let mut invalid = metadata.clone();
        invalid.repository_read_restrictions = Some(vec![repository, repository]);
        assert!(invalid.validate().is_err());
        let mut reversed = vec![repository, RepositoryId::new_v7()];
        reversed.sort_unstable_by(|a, b| b.cmp(a));
        invalid.repository_read_restrictions = Some(reversed);
        assert!(invalid.validate().is_err());
        metadata.source_revision = SourceRevision::parse("2".repeat(64)).unwrap();
        let replaced = apply_session_event(
            Some(&restricted),
            &event(
                5,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata),
                },
            ),
            5,
        )
        .unwrap();
        assert_eq!(replaced.access_decision, None);
        assert_eq!(
            replaced.metadata.repository_read_restrictions,
            Some(vec![repository])
        );
        let revoked = apply_session_event(
            Some(&replaced),
            &event(
                6,
                SessionImportEventKind::AccessDecision {
                    decision: SessionAccessDecision::Revoked,
                    local_request_ref: RequestId::new_v7(),
                    provenance_refs: vec!["local_cli:revoke".into()],
                },
            ),
            6,
        )
        .unwrap();
        let mut replacement = revoked.metadata.clone();
        replacement.source_revision = SourceRevision::parse("3".repeat(64)).unwrap();
        let still_revoked = apply_session_event(
            Some(&revoked),
            &event(
                7,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(replacement),
                },
            ),
            7,
        )
        .unwrap();
        assert_eq!(
            still_revoked.access_decision,
            Some(SessionAccessDecision::Revoked)
        );
    }

    #[test]
    fn imported_source_rewrite_requires_explicit_replacement_transition() {
        let first = "1111111111111111111111111111111111111111111111111111111111111111";
        let second = "2222222222222222222222222222222222222222222222222222222222222222";
        let mut current = apply_session_event(
            None,
            &event(
                1,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata(first, first)),
                },
            ),
            1,
        )
        .unwrap();
        current.access_decision = Some(SessionAccessDecision::Approved);
        current.body_state = SessionBodyState::Imported;
        current.revision = 3;
        current.source_event_seq = 3;
        current.validate().unwrap();
        let changed = event(
            4,
            SessionImportEventKind::MetadataObserved {
                metadata: Box::new(metadata(second, second)),
            },
        );
        assert_eq!(
            apply_session_event(Some(&current), &changed, 4),
            Err(StoreError::InvalidInput)
        );
        let replaced = apply_session_event(
            Some(&current),
            &event(
                4,
                SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::SourceReplaced,
                    reason: BodyStateReason::SourceReplaced,
                },
            ),
            4,
        )
        .unwrap();
        let changed = event(
            5,
            SessionImportEventKind::MetadataObserved {
                metadata: Box::new(metadata(second, second)),
            },
        );
        let next = apply_session_event(Some(&replaced), &changed, 5).unwrap();
        assert_eq!(next.body_state, SessionBodyState::SourceReplaced);
        assert_eq!(next.metadata.source_revision.as_str(), second);
    }

    #[test]
    fn non_repository_partial_requires_approval_and_revoke_blocks_first() {
        let fingerprint = "1111111111111111111111111111111111111111111111111111111111111111";
        let mut current = apply_session_event(
            None,
            &event(
                1,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata(fingerprint, fingerprint)),
                },
            ),
            1,
        )
        .unwrap();
        current.body_state = SessionBodyState::Partial;
        assert_eq!(current.validate(), Err(StoreError::InvalidInput));
        current.access_decision = Some(SessionAccessDecision::Approved);
        current.validate().unwrap();
        let blocked = apply_session_event(
            Some(&current),
            &event(
                2,
                SessionImportEventKind::BodyStateAdvanced {
                    body_state: SessionBodyState::BlockedUnapproved,
                    reason: BodyStateReason::ApprovalUnavailable,
                },
            ),
            2,
        )
        .unwrap();
        let revoked = apply_session_event(
            Some(&blocked),
            &event(
                3,
                SessionImportEventKind::AccessDecision {
                    decision: SessionAccessDecision::Revoked,
                    local_request_ref: RequestId::new_v7(),
                    provenance_refs: vec!["local-cli".into()],
                },
            ),
            3,
        )
        .unwrap();
        assert_eq!(
            revoked.access_decision,
            Some(SessionAccessDecision::Revoked)
        );
    }

    #[test]
    fn restore_rejects_unused_object_columns() {
        let fingerprint = "1111111111111111111111111111111111111111111111111111111111111111";
        let current = apply_session_event(
            None,
            &event(
                1,
                SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata(fingerprint, fingerprint)),
                },
            ),
            1,
        )
        .unwrap();
        let mut row = current_row(&current, 1).unwrap();
        assert_eq!(restore_current(&row).unwrap(), Some(current));
        row.authority = Some("forged".into());
        assert_eq!(restore_current(&row), Err(StoreError::StoreCorrupt));
    }

    #[test]
    fn pi_session_source_instance_prefix_is_recognized_and_validated() {
        let digest = "1".repeat(64);
        assert!(is_session_import_source(
            "session-pi:019d0000-0000-7000-8000-000000000001"
        ));
        assert!(is_session_import_source(
            "session-agy:019d0000-0000-7000-8000-000000000001"
        ));
        assert!(is_session_import_source(TEST_SOURCE_INSTANCE));
        assert!(!is_session_import_source("other:session-a"));

        let agy_id = "019d0000-0000-7000-8000-00000000a001";
        let agy_source = format!("session-agy:{agy_id}");
        let mut agy_meta = metadata(&digest, &digest);
        agy_meta.source_format = "agy_transcript_jsonl_v1".into();
        agy_meta.source_path = format!("{agy_id}/.system_generated/logs/transcript.jsonl");
        let agy_observed = SessionImportEvent {
            source_instance_id: Some(agy_source.clone()),
            session_id: agy_id.into(),
            revision: 1,
            predecessor_revision: None,
            occurred_at_us: 1,
            event: SessionImportEventKind::MetadataObserved {
                metadata: Box::new(agy_meta),
            },
        };
        let agy_current = apply_session_event(None, &agy_observed, 1).unwrap();
        assert_eq!(agy_current.source_instance(), agy_source);
        let agy_row = current_row(&agy_current, 1).unwrap();
        assert_eq!(restore_current(&agy_row).unwrap(), Some(agy_current));

        for session_id in [
            "019d0000-0000-7000-8000-000000000001",
            "custom_pi.session-1",
        ] {
            let source = format!("session-pi:{session_id}");
            let mut pi_meta = metadata(&digest, &digest);
            pi_meta.source_format = "pi_session_jsonl_v1".into();
            pi_meta.source_path =
                format!("--workspace-project--/2026-12-04T08-00-00-000Z_{session_id}.jsonl");
            let observed = SessionImportEvent {
                source_instance_id: Some(source.clone()),
                session_id: session_id.into(),
                revision: 1,
                predecessor_revision: None,
                occurred_at_us: 1,
                event: SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(pi_meta),
                },
            };
            let current = apply_session_event(None, &observed, 1).unwrap();
            assert_eq!(current.source_instance(), source);
            let row = current_row(&current, 1).unwrap();
            assert_eq!(restore_current(&row).unwrap(), Some(current));
        }

        for (session_id, source) in [
            ("session-a", "session-pi:session-b"),
            ("session-a", "session-agy:session-b"),
            ("../bad", "session-pi:../bad"),
            ("../bad", "session-agy:../bad"),
            ("-leading", "session-pi:-leading"),
            ("trailing-", "session-pi:trailing-"),
        ] {
            let invalid = SessionImportEvent {
                source_instance_id: Some(source.into()),
                session_id: session_id.into(),
                revision: 1,
                predecessor_revision: None,
                occurred_at_us: 1,
                event: SessionImportEventKind::MetadataObserved {
                    metadata: Box::new(metadata(&digest, &digest)),
                },
            };
            assert!(apply_session_event(None, &invalid, 1).is_err());
        }
    }
}
