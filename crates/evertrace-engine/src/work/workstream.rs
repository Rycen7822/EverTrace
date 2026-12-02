use evertrace_domain::work::{Task, Workstream};
use evertrace_store::{
    JournalCommand, JournalEventDraft, JournalPayload, repository::RepositoryCurrentView,
};

use super::{TypedWorkstreamChange, WorkCommandContext, WorkIdentityError};

fn command(
    context: WorkCommandContext,
    workstream: Workstream,
) -> Result<JournalCommand, WorkIdentityError> {
    JournalCommand::new(
        context.command_id,
        vec![JournalEventDraft::runtime(
            context.occurred_at_us,
            context.effective_config_hash,
            context.algorithm_revision,
            JournalPayload::WorkstreamRecorded(Box::new(workstream)),
        )],
    )
    .map_err(Into::into)
}

pub fn create_workstream(
    context: WorkCommandContext,
    task: &Task,
    repository_view: &RepositoryCurrentView,
    workstream: Workstream,
) -> Result<JournalCommand, WorkIdentityError> {
    if workstream.active_episode_id.is_some() {
        return Err(WorkIdentityError::InvalidInput);
    }
    workstream
        .validate()
        .map_err(|_| WorkIdentityError::InvalidInput)?;
    if workstream.predecessor_revision_id.is_some() {
        return Err(WorkIdentityError::InvalidInput);
    }
    validate_workstream_scope(task, &workstream, repository_view)?;
    command(context, workstream)
}

pub fn validate_workstream_scope(
    task: &Task,
    workstream: &Workstream,
    repository_view: &RepositoryCurrentView,
) -> Result<(), WorkIdentityError> {
    if workstream.task_id != task.task_id {
        return Err(WorkIdentityError::ScopeUnresolved);
    }
    match workstream.repository_instance_id {
        None if workstream.worktree_instance_ids.is_empty() => Ok(()),
        Some(repository_id)
            if repository_view.repositories.contains_key(&repository_id)
                && task.scope_memberships.iter().any(|membership| {
                    membership.repository_instance_id == Some(repository_id)
                        && workstream
                            .worktree_instance_ids
                            .iter()
                            .all(|id| membership.worktree_instance_ids.contains(id))
                })
                && workstream.worktree_instance_ids.iter().all(|id| {
                    repository_view
                        .worktrees
                        .get(id)
                        .is_some_and(|worktree| worktree.repository_instance_id == repository_id)
                }) =>
        {
            Ok(())
        }
        _ => Err(WorkIdentityError::ScopeUnresolved),
    }
}

pub fn revise_workstream(
    context: WorkCommandContext,
    task: &Task,
    repository_view: &RepositoryCurrentView,
    current: &Workstream,
    successor: Workstream,
    change: TypedWorkstreamChange,
    evidence_refs: &[String],
) -> Result<JournalCommand, WorkIdentityError> {
    if change == TypedWorkstreamChange::MaterialGoalReplacement
        || evidence_refs.is_empty()
        || successor.workstream_id != current.workstream_id
        || successor.predecessor_revision_id != Some(current.revision_id)
        || successor.revision_id == current.revision_id
        || successor.source_watermark <= current.source_watermark
        || successor.active_episode_id != current.active_episode_id
        || current.status.is_terminal()
    {
        return Err(WorkIdentityError::InvalidInput);
    }
    successor
        .validate()
        .map_err(|_| WorkIdentityError::InvalidInput)?;
    validate_workstream_scope(task, &successor, repository_view)?;
    command(context, successor)
}
