use serde::{Deserialize, Serialize};

use crate::{
    ids::{
        CasId, OperationId, RepositoryId, SourceObservationId, TaskId, WorkArtifactId,
        WorkEpisodeId, WorktreeId,
    },
    revision::RevisionId,
    work::WorkError,
};

const MAX_REFS: usize = 64;
const MAX_TEXT: usize = 512;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkArtifactKind {
    File,
    Log,
    Checkpoint,
    DatasetManifest,
    ExperimentOutput,
    Manuscript,
    Review,
    Other,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactPayloadStatus {
    Available,
    MetadataOnly,
    Unavailable,
    SourcePurged,
    Degraded,
}

impl ArtifactPayloadStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::MetadataOnly => "metadata_only",
            Self::Unavailable => "unavailable",
            Self::SourcePurged => "source_purged",
            Self::Degraded => "degraded",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactDerivability {
    Original,
    Reproducible,
    PartiallyReproducible,
    Irreplaceable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactRetention {
    Ephemeral,
    Task,
    Repository,
    Retained,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArtifactScope {
    Task {
        task_id: TaskId,
    },
    Worktree {
        repository_instance_id: RepositoryId,
        worktree_instance_id: WorktreeId,
    },
    Repository {
        repository_instance_id: RepositoryId,
    },
    Global,
}

impl ArtifactScope {
    pub const fn task_id(self) -> Option<TaskId> {
        match self {
            Self::Task { task_id } => Some(task_id),
            _ => None,
        }
    }

    pub const fn repository_id(self) -> Option<RepositoryId> {
        match self {
            Self::Worktree {
                repository_instance_id,
                ..
            }
            | Self::Repository {
                repository_instance_id,
            } => Some(repository_instance_id),
            Self::Task { .. } | Self::Global => None,
        }
    }

    pub const fn worktree_id(self) -> Option<WorktreeId> {
        match self {
            Self::Worktree {
                worktree_instance_id,
                ..
            } => Some(worktree_instance_id),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(
    tag = "kind",
    content = "id",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ArtifactActor {
    Operation(OperationId),
    WorkEpisode(WorkEpisodeId),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRevision {
    pub revision_id: RevisionId,
    pub parent_revision_id: Option<RevisionId>,
    pub kind: WorkArtifactKind,
    pub logical_name: String,
    pub scope: ArtifactScope,
    pub media_type: String,
    pub content_blob_ref: Option<CasId>,
    pub external_reference: Option<String>,
    pub content_fingerprint: Option<CasId>,
    pub payload_status: ArtifactPayloadStatus,
    pub produced_by_refs: Vec<ArtifactActor>,
    pub consumed_by_refs: Vec<ArtifactActor>,
    pub source_observation_refs: Vec<SourceObservationId>,
    pub derivability: ArtifactDerivability,
    pub retention: ArtifactRetention,
    pub created_at_us: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkArtifact {
    pub work_artifact_id: WorkArtifactId,
    pub revision: ArtifactRevision,
}

impl WorkArtifact {
    pub fn validate(&self) -> Result<(), WorkError> {
        let value = &self.revision;
        let content_shape = match value.payload_status {
            ArtifactPayloadStatus::Available => {
                value.content_blob_ref.is_some()
                    && value.content_fingerprint == value.content_blob_ref
            }
            ArtifactPayloadStatus::Degraded => value.content_fingerprint == value.content_blob_ref,
            ArtifactPayloadStatus::MetadataOnly
            | ArtifactPayloadStatus::Unavailable
            | ArtifactPayloadStatus::SourcePurged => {
                value.content_blob_ref.is_none() && value.content_fingerprint.is_none()
            }
        };
        if value.created_at_us < 0
            || !valid_text(&value.logical_name)
            || !valid_text(&value.media_type)
            || !optional_text(&value.external_reference)
            || !canonical_unique(&value.produced_by_refs, MAX_REFS)
            || !canonical_unique(&value.consumed_by_refs, MAX_REFS)
            || !canonical_unique(&value.source_observation_refs, MAX_REFS)
            || value.produced_by_refs.is_empty() && value.source_observation_refs.is_empty()
            || value.payload_status == ArtifactPayloadStatus::SourcePurged
                && (value.parent_revision_id.is_none() || value.source_observation_refs.is_empty())
            || !content_shape
        {
            return Err(WorkError::InvalidArtifact);
        }
        Ok(())
    }

    pub fn validate_successor(&self, next: &Self) -> Result<(), WorkError> {
        next.validate()?;
        let current = &self.revision;
        let successor = &next.revision;
        let progress = current.content_blob_ref != successor.content_blob_ref
            || current.external_reference != successor.external_reference
            || current.content_fingerprint != successor.content_fingerprint
            || current.payload_status != successor.payload_status
            || current.consumed_by_refs != successor.consumed_by_refs
            || current.source_observation_refs != successor.source_observation_refs;
        if self.work_artifact_id != next.work_artifact_id
            || successor.parent_revision_id != Some(current.revision_id)
            || current.kind != successor.kind
            || current.logical_name != successor.logical_name
            || current.scope != successor.scope
            || current.media_type != successor.media_type
            || current.produced_by_refs != successor.produced_by_refs
            || current.derivability != successor.derivability
            || current.retention != successor.retention
            || successor.created_at_us < current.created_at_us
            || !contains_all(&successor.consumed_by_refs, &current.consumed_by_refs)
            || !contains_all(
                &successor.source_observation_refs,
                &current.source_observation_refs,
            )
            || matches!(current.payload_status, ArtifactPayloadStatus::SourcePurged)
                && successor.payload_status != ArtifactPayloadStatus::SourcePurged
            || !progress
        {
            return Err(WorkError::InvalidArtifactSuccessor);
        }
        Ok(())
    }
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_TEXT && !value.chars().any(char::is_control)
}

fn optional_text(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(valid_text)
}

fn canonical_unique<T: Ord>(values: &[T], limit: usize) -> bool {
    values.len() <= limit && values.windows(2).all(|pair| pair[0] < pair[1])
}

fn contains_all<T: Eq>(values: &[T], required: &[T]) -> bool {
    required.iter().all(|value| values.contains(value))
}
