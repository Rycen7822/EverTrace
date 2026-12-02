use evertrace_domain::work::{Task, TaskLifecycle};
use evertrace_store::{JournalCommand, JournalEventDraft, JournalPayload};

use super::{TypedTaskChange, WorkCommandContext, WorkIdentityError};

fn event(context: WorkCommandContext, task: Task) -> JournalEventDraft {
    JournalEventDraft::runtime(
        context.occurred_at_us,
        context.effective_config_hash,
        context.algorithm_revision,
        JournalPayload::TaskRecorded(Box::new(task)),
    )
}

fn command(
    context: WorkCommandContext,
    tasks: impl IntoIterator<Item = Task>,
) -> Result<JournalCommand, WorkIdentityError> {
    JournalCommand::new(
        context.command_id,
        tasks.into_iter().map(|task| event(context, task)).collect(),
    )
    .map_err(Into::into)
}

pub fn create_task(
    context: WorkCommandContext,
    task: Task,
) -> Result<JournalCommand, WorkIdentityError> {
    task.validate()
        .map_err(|_| WorkIdentityError::InvalidInput)?;
    if task.predecessor_revision_id.is_some()
        || task.continuation_of_task_id.is_some()
        || task.split_from_task_id.is_some()
        || !task.split_into_task_ids.is_empty()
        || !task.merged_from_task_ids.is_empty()
        || task.merged_into_task_id.is_some()
    {
        return Err(WorkIdentityError::InvalidInput);
    }
    command(context, [task])
}

pub fn revise_task(
    context: WorkCommandContext,
    current: &Task,
    successor: Task,
    _change: TypedTaskChange,
    evidence_refs: &[String],
) -> Result<JournalCommand, WorkIdentityError> {
    successor
        .validate()
        .map_err(|_| WorkIdentityError::InvalidInput)?;
    if evidence_refs.is_empty()
        || successor.task_id != current.task_id
        || successor.predecessor_revision_id != Some(current.revision_id)
        || successor.revision_id == current.revision_id
        || successor.source_watermark <= current.source_watermark
        || current.lifecycle.is_terminal()
    {
        return Err(WorkIdentityError::InvalidInput);
    }
    command(context, [successor])
}

pub fn continue_task(
    context: WorkCommandContext,
    source: &Task,
    continuation: Task,
    evidence_refs: &[String],
) -> Result<JournalCommand, WorkIdentityError> {
    continuation
        .validate()
        .map_err(|_| WorkIdentityError::InvalidInput)?;
    if evidence_refs.is_empty()
        || !matches!(
            source.lifecycle,
            TaskLifecycle::Completed | TaskLifecycle::Abandoned
        )
        || continuation.predecessor_revision_id.is_some()
        || continuation.task_id == source.task_id
        || continuation.continuation_of_task_id != Some(source.task_id)
        || !continuation.scope_memberships.is_empty()
        || !continuation.split_into_task_ids.is_empty()
        || !continuation.merged_from_task_ids.is_empty()
        || continuation.merged_into_task_id.is_some()
    {
        return Err(WorkIdentityError::InvalidInput);
    }
    command(context, [continuation])
}
