//! One request's canonical Work state, shared with the existing Procedure route.
use evertrace_domain::{
    query::{QueryBindingStrength, SearchContext, TemporalMode},
    semantic::{ConstraintBinding, ConstraintField, ConstraintState, ConstraintValue},
};
use evertrace_store::JournalPayload;

use super::detail::SearchReadAccess;
use crate::semantic::ResolverContext;

/// A read target or human selection never lends its caller a managed Work state.
pub(crate) async fn current_rule_context(
    access: &SearchReadAccess<'_>,
    query: &SearchContext,
    active_workspace: bool,
    now_us: i64,
) -> ResolverContext {
    let bound = active_workspace
        && matches!(
            query.query_anchor.binding_strength,
            QueryBindingStrength::Exact | QueryBindingStrength::ConnectionScoped
        );
    let mut context = ResolverContext {
        task_id: query.task_id.filter(|_| bound),
        repository_instance_id: query.repository_id,
        worktree_instance_id: query.worktree_id,
        now_us,
        ..ResolverContext::default()
    };
    if bound
        && query.query_facets.temporal_mode == TemporalMode::Current
        && query.query_facets.temporal_qualifiers.is_empty()
        && let Some(fields) = Box::pin(checked_phase(access, query)).await
    {
        context.current_fields = fields;
    }
    context
}

async fn checked_phase(
    access: &SearchReadAccess<'_>,
    query: &SearchContext,
) -> Option<ConstraintState> {
    let execution = query.execution.as_deref()?;
    let episode = &execution.episode;
    if execution.frontier != access.frontier
        || episode.repository_instance_id != query.repository_id
        || episode.worktree_instance_id != query.worktree_id
        || execution
            .validate(&query.query_anchor, query.task_id)
            .is_err()
    {
        return None;
    }
    // The exact current declaration proves Phase only. This is not a capture-backed
    // Episode search candidate, and does not need to walk its lane receipts.
    let read = access
        .check_record(
            &episode.episode_id.to_string(),
            &episode.revision_id.to_string(),
            "work_episode",
        )
        .await
        .ok()?;
    let JournalPayload::WorkEpisodeRecorded(current) =
        serde_json::from_str(read.selected.as_ref()?.payload_json.as_deref()?).ok()?
    else {
        return None;
    };
    if &*current != episode
        || current.phase_contract.phase_kind == evertrace_domain::work::PhaseKind::Unknown
    {
        return None;
    }
    // The authorized episode proves its declaration, not that this phase executed successfully.
    let serde_json::Value::String(kind) =
        serde_json::to_value(current.phase_contract.phase_kind).ok()?
    else {
        return None;
    };
    let mut fields = ConstraintState {
        bindings: vec![
            ConstraintBinding {
                field: ConstraintField::PhaseKind,
                value: ConstraintValue::Text(kind),
            },
            ConstraintBinding {
                field: ConstraintField::Phase,
                value: ConstraintValue::Text(current.phase_contract.phase_label),
            },
        ],
    };
    if fields.validate().is_err() {
        fields.bindings.pop(); // An oversized display label does not invalidate the enum.
    }
    Some(fields)
}
