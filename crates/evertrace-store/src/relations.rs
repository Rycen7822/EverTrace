use std::collections::{BTreeMap, BTreeSet};

use evertrace_domain::evidence::{Operation, ScopeEffect};
use evertrace_domain::work::{
    AssignmentStatus, Attempt, Task, TaskIdentityConfidence, WorkBindingRevision, WorkEpisode,
    Workstream,
};
use serde::{Deserialize, Serialize};

use crate::StoreError;

pub const RELATIONS_TABLE: &str = "evertrace_relations";
pub const RELATIONS_CHECKPOINT_ID: &str = "checkpoint:evertrace_relations";

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RelationProjectionRow {
    pub row_id: String,
    pub relation_kind: Option<String>,
    pub source_id: Option<String>,
    pub target_id: Option<String>,
    pub source_event_seq: u64,
    pub projection_generation: u64,
}

impl RelationProjectionRow {
    pub fn checkpoint(frontier: u64) -> Self {
        Self {
            row_id: RELATIONS_CHECKPOINT_ID.into(),
            relation_kind: None,
            source_id: None,
            target_id: None,
            source_event_seq: frontier,
            projection_generation: 1,
        }
    }

    pub fn edge(kind: &str, source_event_seq: u64, source: String, target: String) -> Self {
        let row_id = relation_row_id(kind, &source, &target);
        Self {
            row_id,
            relation_kind: Some(kind.into()),
            source_id: Some(source),
            target_id: Some(target),
            source_event_seq,
            projection_generation: 1,
        }
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if self.row_id.is_empty() || self.projection_generation != 1 {
            return Err(StoreError::StoreCorrupt);
        }
        if self.row_id == RELATIONS_CHECKPOINT_ID {
            if self.relation_kind.is_some() || self.source_id.is_some() || self.target_id.is_some()
            {
                return Err(StoreError::StoreCorrupt);
            }
        } else {
            if self.source_event_seq == 0 {
                return Err(StoreError::StoreCorrupt);
            }
            let kind = self
                .relation_kind
                .as_deref()
                .filter(|kind| is_persisted_relation_kind(kind))
                .ok_or(StoreError::StoreCorrupt)?;
            let source = self
                .source_id
                .as_deref()
                .filter(|value| !value.is_empty())
                .ok_or(StoreError::StoreCorrupt)?;
            let target = self
                .target_id
                .as_deref()
                .filter(|value| !value.is_empty())
                .ok_or(StoreError::StoreCorrupt)?;
            if self.row_id != relation_row_id(kind, source, target) {
                return Err(StoreError::StoreCorrupt);
            }
        }
        Ok(())
    }
}

fn relation_row_id(kind: &str, source: &str, target: &str) -> String {
    format!(
        "edge:{}:{kind}{}:{source}{}:{target}",
        kind.len(),
        source.len(),
        target.len()
    )
}

/// Exactly the single relation checkpoint row, if the table carries one.
pub(crate) fn checkpoint_from_rows(rows: &[RelationProjectionRow]) -> Result<u64, StoreError> {
    let mut matches = rows
        .iter()
        .filter(|row| row.row_id == RELATIONS_CHECKPOINT_ID);
    let Some(checkpoint) = matches.next() else {
        return Err(StoreError::StoreCorrupt);
    };
    if matches.next().is_some() {
        return Err(StoreError::StoreCorrupt);
    }
    Ok(checkpoint.source_event_seq)
}

pub fn is_persisted_relation_kind(kind: &str) -> bool {
    matches!(
        kind,
        "procedure_usage_to_revision"
            | "task_contains_workstream"
            | "workstream_parent"
            | "workstream_dependency"
            | "episode_to_task"
            | "episode_to_workstream"
            | "episode_to_attempt"
            | "attempt_to_task"
            | "attempt_to_workstream"
            | "attempt_to_episode"
            | "binding_to_primary_task"
            | "binding_to_primary_workstream"
            | "binding_to_scope_effect"
            | "operation_to_binding_revision"
            | "operation_to_scope_effect"
            | "atom_supersedes"
            | "atom_supports"
            | "atom_contradicts"
            | "atom_from_source_observation"
            | "core_membership_to_atom_revision"
            | "support_contract_supports_revision"
            | "artifact_produced_by_operation"
            | "result_to_raw_artifact"
    )
}

mod artifact;
pub use artifact::*;
mod semantic;
pub use semantic::*;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalRelationKind {
    OperationToScopeEffect,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalRelationRow {
    pub kind: PhysicalRelationKind,
    pub source_id: String,
    pub target_id: String,
}

pub fn build_physical_relation_rows(
    operations: &[Operation],
    scope_effects: &[ScopeEffect],
) -> Result<Vec<PhysicalRelationRow>, StoreError> {
    let operation_ids = operations
        .iter()
        .map(|value| value.operation_id)
        .collect::<BTreeSet<_>>();
    if operation_ids.len() != operations.len() {
        return Err(StoreError::InvalidInput);
    }
    for operation in operations {
        operation.validate().map_err(|_| StoreError::InvalidInput)?;
    }
    let mut rows = BTreeSet::new();
    for effect in scope_effects {
        effect.validate().map_err(|_| StoreError::InvalidInput)?;
        if !operation_ids.contains(&effect.operation_id) {
            return Err(StoreError::InvalidInput);
        }
        rows.insert(PhysicalRelationRow {
            kind: PhysicalRelationKind::OperationToScopeEffect,
            source_id: effect.operation_id.to_string(),
            target_id: effect.scope_effect_id.to_string(),
        });
    }
    Ok(rows.into_iter().collect())
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkIdentityRelationKind {
    TaskContainsWorkstream,
    WorkstreamParent,
    WorkstreamDependency,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkIdentityRelationRow {
    pub kind: WorkIdentityRelationKind,
    pub source_id: String,
    pub target_id: String,
}

pub fn build_work_identity_relation_rows(
    tasks: &[Task],
    workstreams: &[Workstream],
) -> Result<Vec<WorkIdentityRelationRow>, StoreError> {
    let task_ids = tasks
        .iter()
        .map(|task| task.task_id)
        .collect::<BTreeSet<_>>();
    let workstream_ids = workstreams
        .iter()
        .map(|workstream| workstream.workstream_id)
        .collect::<BTreeSet<_>>();
    if task_ids.len() != tasks.len() || workstream_ids.len() != workstreams.len() {
        return Err(StoreError::InvalidInput);
    }
    for task in tasks {
        task.validate().map_err(|_| StoreError::InvalidInput)?;
    }
    let mut rows = BTreeSet::new();
    for workstream in workstreams {
        workstream
            .validate()
            .map_err(|_| StoreError::InvalidInput)?;
        let task = tasks
            .iter()
            .find(|task| task.task_id == workstream.task_id)
            .ok_or(StoreError::InvalidInput)?;
        if let Some(repository_id) = workstream.repository_instance_id {
            let membership = task
                .scope_memberships
                .iter()
                .find(|membership| membership.repository_instance_id == Some(repository_id))
                .ok_or(StoreError::InvalidInput)?;
            if workstream
                .worktree_instance_ids
                .iter()
                .any(|id| !membership.worktree_instance_ids.contains(id))
            {
                return Err(StoreError::InvalidInput);
            }
        }
        rows.insert(WorkIdentityRelationRow {
            kind: WorkIdentityRelationKind::TaskContainsWorkstream,
            source_id: workstream.task_id.to_string(),
            target_id: workstream.workstream_id.to_string(),
        });
        if let Some(parent) = workstream.parent_workstream_id {
            if !workstream_ids.contains(&parent) {
                return Err(StoreError::InvalidInput);
            }
            rows.insert(WorkIdentityRelationRow {
                kind: WorkIdentityRelationKind::WorkstreamParent,
                source_id: workstream.workstream_id.to_string(),
                target_id: parent.to_string(),
            });
        }
        for dependency in &workstream.dependency_workstream_ids {
            if !workstream_ids.contains(dependency) {
                return Err(StoreError::InvalidInput);
            }
            rows.insert(WorkIdentityRelationRow {
                kind: WorkIdentityRelationKind::WorkstreamDependency,
                source_id: workstream.workstream_id.to_string(),
                target_id: dependency.to_string(),
            });
        }
    }
    Ok(rows.into_iter().collect())
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AttemptRelationKind {
    AttemptToTask,
    AttemptToWorkstream,
    AttemptToEpisode,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AttemptRelationRow {
    pub kind: AttemptRelationKind,
    pub source_id: String,
    pub target_id: String,
}

pub fn build_attempt_relation_rows(
    attempts: &[Attempt],
) -> Result<Vec<AttemptRelationRow>, StoreError> {
    let by_id = attempts
        .iter()
        .map(|attempt| (attempt.attempt_id, attempt))
        .collect::<BTreeMap<_, _>>();
    if by_id.len() != attempts.len() {
        return Err(StoreError::InvalidInput);
    }
    let mut rows = BTreeSet::new();
    for attempt in attempts {
        attempt.validate().map_err(|_| StoreError::InvalidInput)?;
        let source = attempt.attempt_id.to_string();
        rows.insert(AttemptRelationRow {
            kind: AttemptRelationKind::AttemptToTask,
            source_id: source.clone(),
            target_id: attempt.task_id.to_string(),
        });
        rows.insert(AttemptRelationRow {
            kind: AttemptRelationKind::AttemptToWorkstream,
            source_id: source.clone(),
            target_id: attempt.workstream_id.to_string(),
        });
        if let Some(id) = attempt.episode_id {
            rows.insert(AttemptRelationRow {
                kind: AttemptRelationKind::AttemptToEpisode,
                source_id: source,
                target_id: id.to_string(),
            });
        }
    }
    Ok(rows.into_iter().collect())
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum WorkBindingRelationKind {
    OperationToBindingRevision,
    BindingToScopeEffect,
    BindingToPrimaryTask,
    BindingToPrimaryWorkstream,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct WorkBindingRelationRow {
    pub kind: WorkBindingRelationKind,
    pub source_id: String,
    pub target_id: String,
}

pub fn build_work_binding_relation_rows(
    bindings: &[WorkBindingRevision],
    operations: &[Operation],
    scope_effects: &[ScopeEffect],
    tasks: &[Task],
    workstreams: &[Workstream],
) -> Result<Vec<WorkBindingRelationRow>, StoreError> {
    let operation_by_id = operations
        .iter()
        .map(|value| (value.operation_id, value))
        .collect::<BTreeMap<_, _>>();
    let effects = scope_effects
        .iter()
        .map(|value| (value.scope_effect_id, value))
        .collect::<BTreeMap<_, _>>();
    let tasks_by_id = tasks
        .iter()
        .map(|value| (value.task_id, value))
        .collect::<BTreeMap<_, _>>();
    let streams = workstreams
        .iter()
        .map(|value| (value.workstream_id, value))
        .collect::<BTreeMap<_, _>>();
    if operation_by_id.len() != operations.len()
        || effects.len() != scope_effects.len()
        || tasks_by_id.len() != tasks.len()
        || streams.len() != workstreams.len()
    {
        return Err(StoreError::InvalidInput);
    }
    for task in tasks {
        task.validate().map_err(|_| StoreError::InvalidInput)?;
    }
    for workstream in workstreams {
        workstream
            .validate()
            .map_err(|_| StoreError::InvalidInput)?;
    }
    let mut rows = BTreeSet::new();
    for binding in bindings {
        binding.validate().map_err(|_| StoreError::InvalidInput)?;
        let operation = operation_by_id
            .get(&binding.operation_id)
            .ok_or(StoreError::InvalidInput)?;
        let source = binding.work_binding_revision_id.to_string();
        rows.insert(WorkBindingRelationRow {
            kind: WorkBindingRelationKind::OperationToBindingRevision,
            source_id: binding.operation_id.to_string(),
            target_id: source.clone(),
        });
        for effect_id in &binding.scope_effect_refs {
            if effects.get(effect_id).is_none_or(|effect| {
                effect.operation_id != binding.operation_id
                    || !operation.scope_effect_ids.contains(effect_id)
            }) {
                return Err(StoreError::InvalidInput);
            }
            rows.insert(WorkBindingRelationRow {
                kind: WorkBindingRelationKind::BindingToScopeEffect,
                source_id: source.clone(),
                target_id: effect_id.to_string(),
            });
        }
        match (
            binding.primary_binding.task_id,
            binding.primary_binding.workstream_id,
        ) {
            (Some(task_id), Some(workstream_id)) => {
                let task = tasks_by_id.get(&task_id).ok_or(StoreError::InvalidInput)?;
                let workstream = streams
                    .get(&workstream_id)
                    .ok_or(StoreError::InvalidInput)?;
                if workstream.task_id != task_id {
                    return Err(StoreError::InvalidInput);
                }
                for effect_id in &binding.scope_effect_refs {
                    let effect = effects[effect_id];
                    if effect.repository_instance_id.is_some_and(|repository_id| {
                        workstream.repository_instance_id != Some(repository_id)
                            || !task.scope_memberships.iter().any(|membership| {
                                membership.repository_instance_id == Some(repository_id)
                                    && effect.worktree_instance_id.is_none_or(|worktree_id| {
                                        membership.worktree_instance_ids.contains(&worktree_id)
                                    })
                            })
                    }) || effect.worktree_instance_id.is_some_and(|worktree_id| {
                        !workstream.worktree_instance_ids.contains(&worktree_id)
                    }) {
                        return Err(StoreError::InvalidInput);
                    }
                }
                match binding.assignment_status {
                    AssignmentStatus::Resolved
                        if task.identity_confidence != TaskIdentityConfidence::Provisional =>
                    {
                        rows.insert(WorkBindingRelationRow {
                            kind: WorkBindingRelationKind::BindingToPrimaryTask,
                            source_id: source.clone(),
                            target_id: task_id.to_string(),
                        });
                        rows.insert(WorkBindingRelationRow {
                            kind: WorkBindingRelationKind::BindingToPrimaryWorkstream,
                            source_id: source,
                            target_id: workstream_id.to_string(),
                        });
                    }
                    AssignmentStatus::Provisional => {}
                    _ => return Err(StoreError::InvalidInput),
                }
            }
            (None, None)
                if matches!(
                    binding.assignment_status,
                    AssignmentStatus::Provisional
                        | AssignmentStatus::Conflicted
                        | AssignmentStatus::Unresolved
                ) => {}
            _ => return Err(StoreError::InvalidInput),
        }
    }
    Ok(rows.into_iter().collect())
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EpisodeRelationKind {
    EpisodeToTask,
    EpisodeToWorkstream,
    EpisodeToAttempt,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EpisodeRelationRow {
    pub kind: EpisodeRelationKind,
    pub source_id: String,
    pub target_id: String,
}

pub fn build_episode_relation_rows(
    episodes: &[WorkEpisode],
) -> Result<Vec<EpisodeRelationRow>, StoreError> {
    let episode_ids = episodes
        .iter()
        .map(|value| value.episode_id)
        .collect::<BTreeSet<_>>();
    if episode_ids.len() != episodes.len() {
        return Err(StoreError::InvalidInput);
    }
    let mut rows = BTreeSet::new();
    for episode in episodes {
        episode.validate().map_err(|_| StoreError::InvalidInput)?;
        let source = episode.episode_id.to_string();
        rows.insert(EpisodeRelationRow {
            kind: EpisodeRelationKind::EpisodeToTask,
            source_id: source.clone(),
            target_id: episode.task_id.to_string(),
        });
        rows.insert(EpisodeRelationRow {
            kind: EpisodeRelationKind::EpisodeToWorkstream,
            source_id: source.clone(),
            target_id: episode.workstream_id.to_string(),
        });
        for id in &episode.attempt_ids {
            rows.insert(EpisodeRelationRow {
                kind: EpisodeRelationKind::EpisodeToAttempt,
                source_id: source.clone(),
                target_id: id.to_string(),
            });
        }
    }
    Ok(rows.into_iter().collect())
}
