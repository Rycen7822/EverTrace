use std::collections::BTreeMap;

use evertrace_domain::{
    evidence::{Operation, SourceReceipt, hex},
    ids::{
        AttemptId, OperationId, RepositoryId, ResultEvidenceId, SourceObservationId, TaskId,
        WorkArtifactId, WorkEpisodeId, WorktreeId,
    },
    repository::{RepositoryInstance, WorktreeInstance},
    revision::RevisionId,
    semantic::ResultEvidence,
    work::{
        ArtifactActor, ArtifactPayloadStatus, ArtifactScope, Attempt, Task, WorkArtifact,
        WorkEpisode,
    },
};

use crate::{
    command::{JournalPayload, ObjectFamily, StoreError},
    objects::ObjectRow,
    projections::{ProjectionSnapshot, SourceObservationFacts, SourceReceiptFacts},
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ArtifactCurrentView {
    pub frontier: u64,
    pub results: BTreeMap<ResultEvidenceId, ResultEvidence>,
    pub artifacts: BTreeMap<WorkArtifactId, WorkArtifact>,
}

pub(crate) struct ArtifactRelationInputs<'a> {
    pub results: &'a BTreeMap<ResultEvidenceId, (ResultEvidence, u64)>,
    pub artifacts: &'a BTreeMap<WorkArtifactId, (WorkArtifact, u64)>,
    pub attempts: &'a BTreeMap<AttemptId, (Attempt, u64)>,
    pub tasks: &'a BTreeMap<TaskId, (Task, u64)>,
    pub operations: &'a BTreeMap<OperationId, (Operation, u64)>,
    pub episodes: &'a BTreeMap<WorkEpisodeId, (WorkEpisode, u64)>,
    pub repositories: &'a BTreeMap<RepositoryId, (RepositoryInstance, u64)>,
    pub worktrees: &'a BTreeMap<WorktreeId, (WorktreeInstance, u64)>,
    pub source_receipts: &'a SourceReceiptFacts,
    pub source_observations: &'a SourceObservationFacts,
}

pub(crate) fn validate_relations(input: ArtifactRelationInputs<'_>) -> Result<(), StoreError> {
    for (result, _) in input.results.values() {
        if !input.attempts.contains_key(&result.attempt_id)
            || result.parser_receipt.parser_version != "evertrace.result_metric.v1"
            || result
                .verifier_receipt
                .as_ref()
                .is_some_and(|receipt| receipt.verifier_version != "evertrace.result_reparse.v1")
            || result
                .raw_artifact_refs
                .iter()
                .chain(&result.parser_receipt.input_artifact_refs)
                .any(|id| !input.artifacts.contains_key(id))
        {
            return Err(StoreError::StoreCorrupt);
        }
    }
    for (artifact, _) in input.artifacts.values() {
        let revision = &artifact.revision;
        let observations = revision
            .source_observation_refs
            .iter()
            .map(|id| observation_receipt(&input, *id))
            .collect::<Result<Vec<_>, _>>()?;
        if revision
            .produced_by_refs
            .iter()
            .chain(&revision.consumed_by_refs)
            .any(|actor| {
                !actor_matches_scope(&input, actor, &revision.scope, artifact.work_artifact_id)
            })
            || revision.produced_by_refs.is_empty()
                && revision.payload_status == ArtifactPayloadStatus::Available
                && !revision.content_blob_ref.is_some_and(|content| {
                    let digest = hex(&content.as_digest());
                    observations.iter().any(|receipt| receipt.cas_ref == digest)
                })
        {
            return Err(StoreError::StoreCorrupt);
        }
        match revision.scope {
            ArtifactScope::Task { task_id } => {
                if !input.tasks.contains_key(&task_id) {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            ArtifactScope::Repository {
                repository_instance_id,
            } => {
                if !input.repositories.contains_key(&repository_instance_id) {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            ArtifactScope::Worktree {
                repository_instance_id,
                worktree_instance_id,
            } => {
                let worktree = &input
                    .worktrees
                    .get(&worktree_instance_id)
                    .ok_or(StoreError::StoreCorrupt)?
                    .0;
                if worktree.repository_instance_id != repository_instance_id
                    || !input.repositories.contains_key(&repository_instance_id)
                {
                    return Err(StoreError::StoreCorrupt);
                }
            }
            ArtifactScope::Global => {}
        }
    }
    Ok(())
}

fn observation_receipt(
    input: &ArtifactRelationInputs<'_>,
    id: SourceObservationId,
) -> Result<std::sync::Arc<SourceReceipt>, StoreError> {
    let observation = input
        .source_observations
        .get(&id)
        .ok_or(StoreError::StoreCorrupt)?
        .0;
    let receipt = input
        .source_receipts
        .get(&observation.source_receipt_ref)
        .ok_or(StoreError::StoreCorrupt)?
        .0;
    if receipt.source_observation_id != id {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(receipt)
}

fn actor_matches_scope(
    input: &ArtifactRelationInputs<'_>,
    actor: &ArtifactActor,
    scope: &ArtifactScope,
    artifact_id: WorkArtifactId,
) -> bool {
    match actor {
        ArtifactActor::WorkEpisode(id) => {
            input
                .episodes
                .get(id)
                .is_some_and(|(episode, _)| match scope {
                    ArtifactScope::Task { task_id } => episode.task_id == *task_id,
                    ArtifactScope::Repository {
                        repository_instance_id,
                    } => episode.repository_instance_id == Some(*repository_instance_id),
                    ArtifactScope::Worktree {
                        repository_instance_id,
                        worktree_instance_id,
                    } => {
                        episode.repository_instance_id == Some(*repository_instance_id)
                            && episode.worktree_instance_id == Some(*worktree_instance_id)
                    }
                    ArtifactScope::Global => true,
                })
        }
        ArtifactActor::Operation(id) => input.operations.get(id).is_some_and(|(operation, _)| {
            if !operation.artifact_refs.contains(&artifact_id) {
                return false;
            }
            let Ok(receipts) = operation
                .input_source_observation_refs
                .iter()
                .chain(&operation.result_source_observation_refs)
                .map(|id| observation_receipt(input, *id))
                .collect::<Result<Vec<_>, _>>()
            else {
                return false;
            };
            !receipts.is_empty()
                && match scope {
                    ArtifactScope::Task { task_id } => receipts
                        .iter()
                        .all(|receipt| receipt.task_id == Some(*task_id)),
                    ArtifactScope::Repository {
                        repository_instance_id,
                    } => receipts.iter().all(|receipt| {
                        receipt.repository_instance_id == Some(*repository_instance_id)
                    }),
                    ArtifactScope::Worktree {
                        repository_instance_id,
                        worktree_instance_id,
                    } => receipts.iter().all(|receipt| {
                        receipt.repository_instance_id == Some(*repository_instance_id)
                            && receipt.worktree_instance_id == Some(*worktree_instance_id)
                    }),
                    ArtifactScope::Global => true,
                }
        }),
    }
}

impl ArtifactCurrentView {
    pub fn from_snapshot(snapshot: &ProjectionSnapshot) -> Result<Self, StoreError> {
        let mut result_revisions = BTreeMap::<ResultEvidenceId, Vec<ResultEvidence>>::new();
        let mut artifact_revisions = BTreeMap::<WorkArtifactId, Vec<WorkArtifact>>::new();
        for row in snapshot.data_rows() {
            let Some(kind) = row.object_kind.as_deref() else {
                continue;
            };
            let payload_json = row
                .payload_json
                .as_deref()
                .ok_or(StoreError::StoreCorrupt)?;
            match kind {
                "result_evidence" => {
                    let payload: JournalPayload =
                        serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
                    let JournalPayload::ResultEvidenceRecorded(value) = payload else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    require_row(
                        row,
                        kind,
                        &value.result_evidence_id.to_string(),
                        &value.revision_id.to_string(),
                    )?;
                    result_revisions
                        .entry(value.result_evidence_id)
                        .or_default()
                        .push(*value);
                }
                "work_artifact" => {
                    let payload: JournalPayload =
                        serde_json::from_str(payload_json).map_err(|_| StoreError::StoreCorrupt)?;
                    let JournalPayload::WorkArtifactRecorded(value) = payload else {
                        return Err(StoreError::StoreCorrupt);
                    };
                    require_row(
                        row,
                        kind,
                        &value.work_artifact_id.to_string(),
                        &value.revision.revision_id.to_string(),
                    )?;
                    artifact_revisions
                        .entry(value.work_artifact_id)
                        .or_default()
                        .push(*value);
                }
                _ => {}
            }
        }
        let mut results = BTreeMap::new();
        for (id, revisions) in result_revisions {
            results.insert(
                id,
                fold_result_chain(revisions.into_iter().map(|value| (value, 0)).collect())?.0,
            );
        }
        let mut artifacts = BTreeMap::new();
        for (id, revisions) in artifact_revisions {
            artifacts.insert(
                id,
                fold_artifact_chain(revisions.into_iter().map(|value| (value, 0)).collect())?.0,
            );
        }
        Ok(Self {
            frontier: snapshot.frontier,
            results,
            artifacts,
        })
    }
}

fn require_row(
    row: &ObjectRow,
    kind: &str,
    object_id: &str,
    revision_id: &str,
) -> Result<(), StoreError> {
    if row.object_family != Some(ObjectFamily::Work)
        || row.row_id != format!("object:work:{kind}:{revision_id}")
        || row.object_id.as_deref() != Some(object_id)
        || row.current_revision_id.as_deref() != Some(revision_id)
    {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(())
}

fn fold_result_chain(
    mut values: Vec<(ResultEvidence, u64)>,
) -> Result<(ResultEvidence, u64), StoreError> {
    let roots = values
        .iter()
        .enumerate()
        .filter(|(_, (value, _))| value.parent_revision_id.is_none())
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if roots.len() != 1 {
        return Err(StoreError::StoreCorrupt);
    }
    let (mut current, mut current_seq) = values.remove(roots[0]);
    current.validate().map_err(|_| StoreError::StoreCorrupt)?;
    while !values.is_empty() {
        let matches = values
            .iter()
            .enumerate()
            .filter(|(_, (value, _))| value.parent_revision_id == Some(current.revision_id))
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(StoreError::StoreCorrupt);
        }
        let (next, seq) = values.remove(matches[0]);
        current
            .validate_successor(&next)
            .map_err(|_| StoreError::StoreCorrupt)?;
        current = next;
        current_seq = seq;
    }
    Ok((current, current_seq))
}

fn fold_artifact_chain(
    mut values: Vec<(WorkArtifact, u64)>,
) -> Result<(WorkArtifact, u64), StoreError> {
    let roots = values
        .iter()
        .enumerate()
        .filter(|(_, (value, _))| value.revision.parent_revision_id.is_none())
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    if roots.len() != 1 {
        return Err(StoreError::StoreCorrupt);
    }
    let (mut current, mut current_seq) = values.remove(roots[0]);
    current.validate().map_err(|_| StoreError::StoreCorrupt)?;
    while !values.is_empty() {
        let matches = values
            .iter()
            .enumerate()
            .filter(|(_, (value, _))| {
                value.revision.parent_revision_id == Some(current.revision.revision_id)
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(StoreError::StoreCorrupt);
        }
        let (next, seq) = values.remove(matches[0]);
        current
            .validate_successor(&next)
            .map_err(|_| StoreError::StoreCorrupt)?;
        current = next;
        current_seq = seq;
    }
    Ok((current, current_seq))
}

pub(crate) fn rebuild_results(
    current: &mut BTreeMap<ResultEvidenceId, (ResultEvidence, u64)>,
    revisions: &BTreeMap<RevisionId, (ResultEvidence, u64)>,
) -> Result<(), StoreError> {
    let mut grouped = BTreeMap::<ResultEvidenceId, Vec<(ResultEvidence, u64)>>::new();
    for (value, seq) in revisions.values() {
        grouped
            .entry(value.result_evidence_id)
            .or_default()
            .push((value.clone(), *seq));
    }
    current.clear();
    for (id, values) in grouped {
        current.insert(id, fold_result_chain(values)?);
    }
    Ok(())
}

pub(crate) fn rebuild_artifacts(
    current: &mut BTreeMap<WorkArtifactId, (WorkArtifact, u64)>,
    revisions: &BTreeMap<RevisionId, (WorkArtifact, u64)>,
) -> Result<(), StoreError> {
    let mut grouped = BTreeMap::<WorkArtifactId, Vec<(WorkArtifact, u64)>>::new();
    for (value, seq) in revisions.values() {
        grouped
            .entry(value.work_artifact_id)
            .or_default()
            .push((value.clone(), *seq));
    }
    current.clear();
    for (id, values) in grouped {
        current.insert(id, fold_artifact_chain(values)?);
    }
    Ok(())
}

pub(crate) fn record_result(
    current: &mut BTreeMap<ResultEvidenceId, (ResultEvidence, u64)>,
    revisions: Option<&mut BTreeMap<RevisionId, (ResultEvidence, u64)>>,
    value: ResultEvidence,
    seq: u64,
    error: StoreError,
) -> Result<(), StoreError> {
    if let Some((existing, _)) = current.get(&value.result_evidence_id) {
        if existing == &value {
            return Ok(());
        }
        existing.validate_successor(&value).map_err(|_| error)?;
    } else if value.parent_revision_id.is_some() {
        return Err(error);
    } else {
        value.validate().map_err(|_| error)?;
    }
    if let Some(revisions) = revisions {
        if revisions.contains_key(&value.revision_id) {
            return Err(error);
        }
        revisions.insert(value.revision_id, (value.clone(), seq));
    }
    current.insert(value.result_evidence_id, (value, seq));
    Ok(())
}

pub(crate) fn record_artifact(
    current: &mut BTreeMap<WorkArtifactId, (WorkArtifact, u64)>,
    revisions: Option<&mut BTreeMap<RevisionId, (WorkArtifact, u64)>>,
    value: WorkArtifact,
    seq: u64,
    error: StoreError,
) -> Result<(), StoreError> {
    if let Some((existing, _)) = current.get(&value.work_artifact_id) {
        if existing == &value {
            return Ok(());
        }
        existing.validate_successor(&value).map_err(|_| error)?;
    } else if value.revision.parent_revision_id.is_some() {
        return Err(error);
    } else {
        value.validate().map_err(|_| error)?;
    }
    if let Some(revisions) = revisions {
        if revisions.contains_key(&value.revision.revision_id) {
            return Err(error);
        }
        revisions.insert(value.revision.revision_id, (value.clone(), seq));
    }
    current.insert(value.work_artifact_id, (value, seq));
    Ok(())
}
