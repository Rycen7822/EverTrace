use std::path::Path;

use evertrace_codex::binding::{BindingAnchor, PublicWorkspace, valid_lexical_absolute_path};
use evertrace_domain::{
    ids::{ExecutionLaneId, RepositoryId, TaskId, WorkEpisodeId, WorkstreamId, WorktreeId},
    repository::{RepositoryInstance, WorktreeInstance, WorktreeLifecycle},
    revision::RevisionId,
    work::{EpisodeLifecycle, LaneStatus, Task, TaskLifecycle, WorkEpisode, WorkstreamStatus},
};
use evertrace_store::{JournalPayload, ProjectionSnapshot};

use super::{McpResolvedScope, McpScopeMechanism};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpQueryAnchor {
    pub mechanism: McpScopeMechanism,
    pub session_id: Option<String>,
    pub turn_id: Option<String>,
    pub execution_lane_id: Option<ExecutionLaneId>,
    pub task_id: Option<TaskId>,
    pub workstream_id: Option<WorkstreamId>,
    pub episode_id: Option<WorkEpisodeId>,
    pub episode_revision_id: Option<RevisionId>,
    pub repository_id: Option<RepositoryId>,
    pub worktree_id: Option<WorktreeId>,
    pub cwd_only: bool,
}

impl McpQueryAnchor {
    pub(crate) fn execution_context(
        &self,
        frontier: u64,
        context: &evertrace_store::projections::ScopeCurrentContext,
    ) -> Option<Box<evertrace_domain::query::QueryExecution>> {
        crate::search::execution::from_facts(
            frontier,
            &context.facts,
            &self.search_anchor(),
            self.task_id,
            context.capture_context.as_deref(),
            &context.related_scope_shards,
            &context.verification_sources,
        )
    }

    pub(crate) fn search_anchor(&self) -> evertrace_domain::query::QueryAnchor {
        use evertrace_domain::query::{QueryAnchor, QueryBindingStrength};
        QueryAnchor {
            runtime_session_id: self.session_id.clone(),
            turn_id: self.turn_id.clone(),
            execution_lane_id: self.execution_lane_id,
            workstream_id: self.workstream_id,
            episode_id: self.episode_id,
            episode_revision_id: self.episode_revision_id,
            binding_strength: if self.cwd_only {
                QueryBindingStrength::CwdOnly
            } else {
                match self.mechanism {
                    McpScopeMechanism::ExactClaim => QueryBindingStrength::Exact,
                    McpScopeMechanism::ConnectionScoped => QueryBindingStrength::ConnectionScoped,
                    McpScopeMechanism::CwdOnly => QueryBindingStrength::CwdOnly,
                    McpScopeMechanism::Explicit => QueryBindingStrength::Unavailable,
                }
            },
        }
    }
}

pub fn resolve_query_anchor(
    snapshot: &ProjectionSnapshot,
    binding: &McpResolvedScope,
    client_cwd: &str,
) -> Option<McpQueryAnchor> {
    resolve_anchor(&ScopeFacts::Snapshot(snapshot), binding, client_cwd, false)
}

pub(super) fn resolve_current_anchor(
    context: &evertrace_store::ScopeCurrentContext,
    binding: &McpResolvedScope,
    client_cwd: &str,
) -> Option<McpQueryAnchor> {
    resolve_anchor(&ScopeFacts::Current(context), binding, client_cwd, false)
}

pub(super) fn resolve_search_anchor(
    context: &evertrace_store::ScopeCurrentContext,
    binding: &McpResolvedScope,
    client_cwd: &str,
) -> Option<McpQueryAnchor> {
    resolve_anchor(&ScopeFacts::Current(context), binding, client_cwd, true)
}

enum ScopeFacts<'a> {
    Snapshot(&'a ProjectionSnapshot),
    Current(&'a evertrace_store::ScopeCurrentContext),
}

fn resolve_anchor(
    snapshot: &ScopeFacts<'_>,
    binding: &McpResolvedScope,
    client_cwd: &str,
    standalone_search: bool,
) -> Option<McpQueryAnchor> {
    if !valid_lexical_absolute_path(client_cwd) {
        return None;
    }
    match (&binding.anchor, binding.mechanism, &binding.workspace) {
        (Some(anchor), McpScopeMechanism::ExactClaim | McpScopeMechanism::ConnectionScoped, _) => {
            anchor.validate().ok()?;
            let effective_cwd = binding.effective_cwd(client_cwd);
            if !valid_lexical_absolute_path(effective_cwd) {
                return None;
            }
            let active = exact_anchor(snapshot, anchor, binding.mechanism).or_else(|| {
                let mut read = cwd_anchor(snapshot, effective_cwd)?;
                read.session_id = Some(anchor.session_id.clone());
                Some(read)
            });
            if let Some(active) = active {
                select_workspace(snapshot, active, &binding.workspace)
            } else if standalone_search || binding.workspace != PublicWorkspace::Active {
                explicit_anchor(snapshot, &binding.workspace)
            } else {
                None
            }
        }
        (None, McpScopeMechanism::CwdOnly, PublicWorkspace::Active) => {
            cwd_anchor(snapshot, client_cwd)
        }
        (None, McpScopeMechanism::Explicit, workspace) => explicit_anchor(snapshot, workspace),
        _ => None,
    }
}

fn explicit_anchor(
    snapshot: &ScopeFacts<'_>,
    workspace: &PublicWorkspace,
) -> Option<McpQueryAnchor> {
    let (repository_id, worktree_id) = match workspace {
        PublicWorkspace::Active => return None,
        PublicWorkspace::PathHint(path) => return cwd_anchor(snapshot, path),
        PublicWorkspace::Repository(id) => (*id, None),
        PublicWorkspace::Worktree(id) => (
            unique_worktree(snapshot, *id)?.repository_instance_id,
            Some(*id),
        ),
    };
    unique_repository(snapshot, repository_id)?;
    Some(McpQueryAnchor {
        mechanism: McpScopeMechanism::Explicit,
        session_id: None,
        turn_id: None,
        execution_lane_id: None,
        task_id: None,
        workstream_id: None,
        episode_id: None,
        episode_revision_id: None,
        repository_id: Some(repository_id),
        worktree_id,
        cwd_only: false,
    })
}

fn select_workspace(
    snapshot: &ScopeFacts<'_>,
    mut active: McpQueryAnchor,
    workspace: &PublicWorkspace,
) -> Option<McpQueryAnchor> {
    if *workspace != PublicWorkspace::Active {
        let shard = explicit_anchor(snapshot, workspace)?;
        active.repository_id = shard.repository_id;
        active.worktree_id = shard.worktree_id;
    }
    Some(active)
}

fn exact_anchor(
    snapshot: &ScopeFacts<'_>,
    anchor: &BindingAnchor,
    mechanism: McpScopeMechanism,
) -> Option<McpQueryAnchor> {
    let lanes = payloads(snapshot, "execution_lane").filter_map(|payload| match payload {
        JournalPayload::ExecutionLaneRecorded(value)
            if value.host_session_id == anchor.session_id
                && anchor
                    .agent_id
                    .as_deref()
                    .is_none_or(|agent| value.agent_id == agent)
                && value.status == LaneStatus::Active =>
        {
            Some(*value)
        }
        _ => None,
    });
    let lane = exactly_one(lanes)?;
    let workstreams = payloads(snapshot, "workstream").filter_map(|payload| match payload {
        JournalPayload::WorkstreamRecorded(value)
            if value.status == WorkstreamStatus::Active
                && value.execution_lane_ids.contains(&lane.execution_lane_id) =>
        {
            Some(*value)
        }
        _ => None,
    });
    let workstream = exactly_one(workstreams)?;
    let task = payloads(snapshot, "task").filter_map(|payload| match payload {
        JournalPayload::TaskRecorded(value)
            if value.task_id == workstream.task_id && value.lifecycle == TaskLifecycle::Active =>
        {
            Some(*value)
        }
        _ => None,
    });
    let _task: Task = exactly_one(task)?;
    let episode_id = workstream.active_episode_id?;
    let episode = current_episode(snapshot, episode_id)?;
    if episode.lifecycle_status != EpisodeLifecycle::Open
        || episode.task_id != workstream.task_id
        || episode.workstream_id != workstream.workstream_id
        || !episode.execution_lane_ids.contains(&lane.execution_lane_id)
        || !episode.session_ids.contains(&anchor.session_id)
        || episode.repository_instance_id != workstream.repository_instance_id
        || episode.worktree_instance_id != workstream.active_worktree_instance_id
    {
        return None;
    }
    if let Some(repository_id) = workstream.repository_instance_id {
        unique_repository(snapshot, repository_id)?;
    }
    if let Some(worktree_id) = workstream.active_worktree_instance_id {
        let worktree = unique_worktree(snapshot, worktree_id)?;
        if Some(worktree.repository_instance_id) != workstream.repository_instance_id {
            return None;
        }
    }
    Some(McpQueryAnchor {
        mechanism,
        session_id: Some(anchor.session_id.clone()),
        turn_id: Some(anchor.turn_id.clone()),
        execution_lane_id: Some(lane.execution_lane_id),
        task_id: Some(workstream.task_id),
        workstream_id: Some(workstream.workstream_id),
        episode_id: Some(episode.episode_id),
        episode_revision_id: Some(episode.revision_id),
        repository_id: workstream.repository_instance_id,
        worktree_id: workstream.active_worktree_instance_id,
        cwd_only: false,
    })
}

fn current_episode(
    snapshot: &ScopeFacts<'_>,
    episode_id: evertrace_domain::ids::WorkEpisodeId,
) -> Option<WorkEpisode> {
    let mut current: Option<WorkEpisode> = None;
    for episode in payloads(snapshot, "work_episode").filter_map(|payload| match payload {
        JournalPayload::WorkEpisodeRecorded(value) if value.episode_id == episode_id => {
            Some(*value)
        }
        _ => None,
    }) {
        match current.as_ref() {
            Some(selected) if selected.revision_generation == episode.revision_generation => {
                return None;
            }
            Some(selected) if selected.revision_generation > episode.revision_generation => {}
            _ => current = Some(episode),
        }
    }
    current
}

fn cwd_anchor(snapshot: &ScopeFacts<'_>, cwd: &str) -> Option<McpQueryAnchor> {
    let cwd = Path::new(cwd);
    let mut worktrees = payloads(snapshot, "worktree").filter_map(|payload| match payload {
        JournalPayload::WorktreeInstanceRecorded(value)
            if value.lifecycle == WorktreeLifecycle::Active
                && value
                    .current_path
                    .as_deref()
                    .is_some_and(|path| cwd.starts_with(path)) =>
        {
            Some(*value)
        }
        _ => None,
    });
    let worktree = worktrees.next();
    if worktrees.next().is_some() {
        return None;
    }
    if let Some(worktree) = worktree {
        unique_repository(snapshot, worktree.repository_instance_id)?;
        return Some(McpQueryAnchor {
            mechanism: McpScopeMechanism::CwdOnly,
            session_id: None,
            turn_id: None,
            execution_lane_id: None,
            task_id: None,
            workstream_id: None,
            episode_id: None,
            episode_revision_id: None,
            repository_id: Some(worktree.repository_instance_id),
            worktree_id: Some(worktree.worktree_instance_id),
            cwd_only: true,
        });
    }
    let repositories = payloads(snapshot, "repository").filter_map(|payload| match payload {
        JournalPayload::RepositoryInstanceRecorded(value)
            if cwd.starts_with(&value.current_path) =>
        {
            Some(*value)
        }
        _ => None,
    });
    let repository = exactly_one(repositories)?;
    Some(McpQueryAnchor {
        mechanism: McpScopeMechanism::CwdOnly,
        session_id: None,
        turn_id: None,
        execution_lane_id: None,
        task_id: None,
        workstream_id: None,
        episode_id: None,
        episode_revision_id: None,
        repository_id: Some(repository.repository_id),
        worktree_id: None,
        cwd_only: true,
    })
}

fn unique_repository(snapshot: &ScopeFacts<'_>, id: RepositoryId) -> Option<RepositoryInstance> {
    exactly_one(
        payloads(snapshot, "repository").filter_map(|payload| match payload {
            JournalPayload::RepositoryInstanceRecorded(value) if value.repository_id == id => {
                Some(*value)
            }
            _ => None,
        }),
    )
}

fn unique_worktree(snapshot: &ScopeFacts<'_>, id: WorktreeId) -> Option<WorktreeInstance> {
    exactly_one(
        payloads(snapshot, "worktree").filter_map(|payload| match payload {
            JournalPayload::WorktreeInstanceRecorded(value)
                if value.worktree_instance_id == id
                    && value.lifecycle == WorktreeLifecycle::Active =>
            {
                Some(*value)
            }
            _ => None,
        }),
    )
}

fn payloads<'a>(
    snapshot: &'a ScopeFacts<'_>,
    object_kind: &'a str,
) -> Box<dyn Iterator<Item = JournalPayload> + 'a> {
    let ScopeFacts::Snapshot(snapshot) = snapshot else {
        let ScopeFacts::Current(context) = snapshot else {
            unreachable!()
        };
        return Box::new(
            context
                .facts
                .iter()
                .filter(move |payload| {
                    matches!(
                        (object_kind, payload),
                        ("execution_lane", JournalPayload::ExecutionLaneRecorded(_))
                            | ("workstream", JournalPayload::WorkstreamRecorded(_))
                            | ("task", JournalPayload::TaskRecorded(_))
                            | ("work_episode", JournalPayload::WorkEpisodeRecorded(_))
                            | ("repository", JournalPayload::RepositoryInstanceRecorded(_))
                            | ("worktree", JournalPayload::WorktreeInstanceRecorded(_))
                    )
                })
                .cloned(),
        );
    };
    Box::new(snapshot.rows.iter().filter_map(|row| {
        (row.row_class == Some(evertrace_store::ObjectRowClass::Object)
            && row.object_kind.as_deref() == Some(object_kind))
        .then_some(row.payload_json.as_deref()?)
        .and_then(|payload| serde_json::from_str(payload).ok())
    }))
}

fn exactly_one<T>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use evertrace_domain::repository::{
        FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation, WorktreeKind,
    };
    use evertrace_domain::{
        ids::{CaptureReceiptId, ExecutionLaneId},
        revision::RevisionId,
        work::{
            CoverageLevel, ExecutionLane, LivenessState, OrderingIntegrity, PairingIntegrity,
            PayloadIntegrity, PhaseContract, PhaseKind, ReasoningVisibility, SourceCoverage,
            TaskIdentityConfidence, TaskScopeMembership, Workstream,
        },
    };
    use evertrace_store::{ObjectFamily, ObjectRow, ObjectRowClass};

    fn repository(id: RepositoryId, path: &str) -> RepositoryInstance {
        RepositoryInstance {
            user_disabled: false,
            capability_state: None,
            repository_id: id,
            repository_revision: 1,
            predecessor_revision: None,
            current_path: path.into(),
            path_history: vec![PathObservation {
                path: path.into(),
                first_observed_at_us: 1,
                last_observed_at_us: 1,
                evidence_refs: vec!["evidence".into()],
            }],
            git_common_dir_path: Some(format!("{path}/.git")),
            common_dir_filesystem: Some(FilesystemIdentity {
                device: 1,
                inode: 1,
            }),
            object_format: Some(GitObjectFormat::Sha1),
            remote_fingerprints: Vec::new(),
            derived_from: None,
            identity_evidence_refs: vec!["evidence".into()],
            recorded_at_us: 1,
        }
    }

    fn worktree(id: WorktreeId, repository: RepositoryId, path: &str) -> WorktreeInstance {
        let observation = PathObservation {
            path: path.into(),
            first_observed_at_us: 1,
            last_observed_at_us: 1,
            evidence_refs: vec!["evidence".into()],
        };
        WorktreeInstance {
            worktree_instance_id: id,
            worktree_revision: 1,
            predecessor_revision: None,
            repository_instance_id: repository,
            kind: WorktreeKind::Main,
            lifecycle: WorktreeLifecycle::Active,
            current_path: Some(path.into()),
            path_history: vec![observation.clone()],
            git_admin_path_history: vec![observation],
            git_registration_state: GitRegistrationState::Registered,
            current_snapshot_id: None,
            created_event_ref: "created".into(),
            terminal_event_ref: None,
            recreated_from_worktree_instance_id: None,
            recorded_at_us: 1,
        }
    }

    fn row(id: &str, kind: &str, payload: JournalPayload) -> ObjectRow {
        ObjectRow {
            row_id: id.into(),
            row_class: Some(ObjectRowClass::Object),
            object_family: Some(ObjectFamily::Work),
            object_kind: Some(kind.into()),
            object_id: Some(id.into()),
            current_revision_id: None,
            lifecycle: Some("active".into()),
            epistemic: None,
            authority: None,
            publication_state: None,
            support_state: None,
            project_id: None,
            repository_id: None,
            worktree_id: None,
            task_id: None,
            workstream_id: None,
            session_id: None,
            payload_json: Some(serde_json::to_string(&payload).unwrap().into()),
            source_event_seq: 1,
            projection_generation: 1,
        }
    }

    fn binding(workspace: PublicWorkspace, mechanism: McpScopeMechanism) -> McpResolvedScope {
        McpResolvedScope {
            workspace,
            anchor: None,
            bound_cwd: None,
            mechanism,
            repository_report: None,
            inventory_host: None,
        }
    }

    fn exact_fixture() -> (
        ProjectionSnapshot,
        BindingAnchor,
        TaskId,
        WorkstreamId,
        WorkEpisodeId,
    ) {
        let task_id = TaskId::new_v7();
        let workstream_id = WorkstreamId::new_v7();
        let lane_id = ExecutionLaneId::new_v7();
        let phase = PhaseContract {
            local_goal: "scope test".into(),
            phase_kind: PhaseKind::Implement,
            phase_label: "implement".into(),
            primary_targets: vec!["scope".into()],
            entry_conditions: vec!["bound".into()],
            acceptance_boundary: "exact".into(),
            expected_state_transition: "resolved".into(),
        };
        let task = Task {
            task_id,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            request_root_refs: vec!["request".into()],
            canonical_goal: "scope test".into(),
            scope_memberships: vec![TaskScopeMembership {
                repository_instance_id: None,
                worktree_instance_ids: Vec::new(),
            }],
            identity_confidence: TaskIdentityConfidence::Explicit,
            lifecycle: TaskLifecycle::Active,
            continuation_of_task_id: None,
            split_from_task_id: None,
            split_into_task_ids: Vec::new(),
            merged_from_task_ids: Vec::new(),
            merged_into_task_id: None,
            created_at_us: 1,
            closed_at_us: None,
            source_watermark: 1,
        };
        let mut workstream = Workstream {
            workstream_id,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            task_id,
            repository_instance_id: None,
            worktree_instance_ids: Vec::new(),
            active_worktree_instance_id: None,
            worktree_lineage_refs: Vec::new(),
            parent_workstream_id: None,
            dependency_workstream_ids: Vec::new(),
            status: WorkstreamStatus::Active,
            root_goal: "scope test".into(),
            workstream_goal: "resolve".into(),
            target_family: "scope".into(),
            hypothesis_or_failure_family: "binding".into(),
            acceptance_boundary: "exact".into(),
            phase_contract: phase,
            active_episode_id: None,
            execution_lane_ids: vec![lane_id],
            source_watermark: 1,
        };
        let mut episode = crate::work::new_episode(&workstream, None, 1).unwrap();
        episode.session_ids = vec!["session-exact".into()];
        episode.execution_lane_ids = vec![lane_id];
        workstream.active_episode_id = Some(episode.episode_id);
        workstream.predecessor_revision_id = Some(RevisionId::new_v7());
        let lane = ExecutionLane {
            execution_lane_id: lane_id,
            lane_revision: 1,
            predecessor_revision: None,
            host_session_id: "session-exact".into(),
            agent_id: "agent".into(),
            host_lane_key: "lane".into(),
            incarnation_ref: "incarnation".into(),
            parent_lane_id: None,
            parent_host_lane_key: None,
            spawn_event_ref: None,
            terminal_event_ref: None,
            termination_evidence_refs: Vec::new(),
            delegated_goal_ref: None,
            delegated_target_refs: Vec::new(),
            delegated_acceptance_refs: Vec::new(),
            status: LaneStatus::Active,
            terminal_kind: None,
            liveness_state: LivenessState::Live,
            liveness_probe_refs: vec!["probe".into()],
            finalized: false,
            event_watermark: 1,
            adapter_manifest_ids: vec!["adapter".into()],
            active_capture_receipt_revision_id: CaptureReceiptId::new_v7(),
            coverage_level: CoverageLevel::Full,
            source_coverage: SourceCoverage::Open,
            pairing_integrity: PairingIntegrity::Complete,
            payload_integrity: PayloadIntegrity::Complete,
            ordering_integrity: OrderingIntegrity::Complete,
            reasoning_visibility: vec![ReasoningVisibility::ExplicitRationale],
            operation_ids: Vec::new(),
            correction_reason: None,
        };
        let episode_id = episode.episode_id;
        (
            ProjectionSnapshot {
                frontier: 4,
                rows: vec![
                    row(
                        "lane",
                        "execution_lane",
                        JournalPayload::ExecutionLaneRecorded(Box::new(lane)),
                    ),
                    row("task", "task", JournalPayload::TaskRecorded(Box::new(task))),
                    row(
                        "workstream",
                        "workstream",
                        JournalPayload::WorkstreamRecorded(Box::new(workstream)),
                    ),
                    row(
                        "episode",
                        "work_episode",
                        JournalPayload::WorkEpisodeRecorded(Box::new(episode)),
                    ),
                ],
            },
            BindingAnchor {
                session_id: "session-exact".into(),
                turn_id: "turn".into(),
                tool_use_id: "tool".into(),
                agent_id: None,
            },
            task_id,
            workstream_id,
            episode_id,
        )
    }

    #[test]
    fn cwd_and_explicit_identity_require_unique_current_projection_rows() {
        let repository_id = RepositoryId::new_v7();
        let worktree_id = WorktreeId::new_v7();
        let repository = repository(repository_id, "/workspace/repo");
        let worktree = worktree(worktree_id, repository_id, "/workspace/repo/wt");
        let mut snapshot = ProjectionSnapshot {
            frontier: 2,
            rows: vec![
                row(
                    "repository",
                    "repository",
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repository.clone())),
                ),
                row(
                    "worktree",
                    "worktree",
                    JournalPayload::WorktreeInstanceRecorded(Box::new(worktree.clone())),
                ),
            ],
        };
        let cwd = resolve_query_anchor(
            &snapshot,
            &binding(PublicWorkspace::Active, McpScopeMechanism::CwdOnly),
            "/workspace/repo/wt/src",
        )
        .unwrap();
        assert!(cwd.cwd_only);
        assert_eq!(cwd.repository_id, Some(repository_id));
        assert_eq!(cwd.worktree_id, Some(worktree_id));
        assert!(cwd.task_id.is_none());
        let mut typed = snapshot.clone();
        typed.rows[1].object_id = Some(worktree_id.to_string());
        let mut scoped_asset = typed.rows[1].clone();
        scoped_asset.row_id = "scoped-asset".into();
        scoped_asset.repository_id = None;
        scoped_asset.worktree_id = Some(worktree_id.to_string());
        let access = crate::repository::row_repository_contexts_from_scopes(
            typed.data_rows(),
            &[&scoped_asset],
        )
        .unwrap();
        assert_eq!(
            access["scoped-asset"],
            [repository_id].into_iter().collect()
        );
        typed.rows.pop();
        assert!(
            crate::repository::row_repository_contexts_from_scopes(
                typed.data_rows(),
                &[&scoped_asset],
            )
            .is_err()
        );
        assert!(
            resolve_query_anchor(
                &snapshot,
                &binding(
                    PublicWorkspace::Repository(repository_id),
                    McpScopeMechanism::Explicit
                ),
                "/elsewhere",
            )
            .is_some()
        );
        assert!(
            resolve_query_anchor(
                &snapshot,
                &binding(
                    PublicWorkspace::Worktree(WorktreeId::new_v7()),
                    McpScopeMechanism::Explicit
                ),
                "/elsewhere",
            )
            .is_none()
        );

        snapshot.rows.push(row(
            "worktree-duplicate",
            "worktree",
            JournalPayload::WorktreeInstanceRecorded(Box::new(worktree)),
        ));
        assert!(
            resolve_query_anchor(
                &snapshot,
                &binding(PublicWorkspace::Active, McpScopeMechanism::CwdOnly),
                "/workspace/repo/wt/src",
            )
            .is_none()
        );
        snapshot.rows.push(row(
            "repository-duplicate",
            "repository",
            JournalPayload::RepositoryInstanceRecorded(Box::new(repository)),
        ));
        assert!(
            resolve_query_anchor(
                &snapshot,
                &binding(
                    PublicWorkspace::Repository(repository_id),
                    McpScopeMechanism::Explicit
                ),
                "/elsewhere",
            )
            .is_none()
        );
    }

    #[test]
    fn exact_chain_is_unique_and_explicit_workspace_overrides_only_the_shard() {
        let (mut snapshot, anchor, task_id, workstream_id, episode_id) = exact_fixture();
        let repository_id = RepositoryId::new_v7();
        snapshot.rows.push(row(
            "explicit-repository",
            "repository",
            JournalPayload::RepositoryInstanceRecorded(Box::new(repository(
                repository_id,
                "/explicit/repo",
            ))),
        ));
        let exact = McpResolvedScope {
            workspace: PublicWorkspace::Active,
            anchor: Some(anchor.clone()),
            bound_cwd: None,
            mechanism: McpScopeMechanism::ExactClaim,
            repository_report: None,
            inventory_host: None,
        };
        let resolved = resolve_query_anchor(&snapshot, &exact, "/cwd").unwrap();
        assert_eq!(resolved.task_id, Some(task_id));
        assert_eq!(resolved.workstream_id, Some(workstream_id));
        assert_eq!(resolved.episode_id, Some(episode_id));
        assert!(resolved.repository_id.is_none());

        let overridden = resolve_query_anchor(
            &snapshot,
            &McpResolvedScope {
                workspace: PublicWorkspace::Repository(repository_id),
                anchor: Some(anchor),
                bound_cwd: None,
                mechanism: McpScopeMechanism::ExactClaim,
                repository_report: None,
                inventory_host: None,
            },
            "/cwd",
        )
        .unwrap();
        assert_eq!(overridden.task_id, Some(task_id));
        assert_eq!(overridden.workstream_id, Some(workstream_id));
        assert_eq!(overridden.episode_id, Some(episode_id));
        assert_eq!(overridden.repository_id, Some(repository_id));
    }

    #[test]
    fn every_exact_chain_stage_rejects_zero_and_multiple_current_candidates() {
        for kind in ["execution_lane", "workstream", "work_episode", "task"] {
            let (snapshot, anchor, _, _, _) = exact_fixture();
            let binding = McpResolvedScope {
                workspace: PublicWorkspace::Active,
                anchor: Some(anchor),
                bound_cwd: None,
                mechanism: McpScopeMechanism::ExactClaim,
                repository_report: None,
                inventory_host: None,
            };
            let mut missing = snapshot.clone();
            missing
                .rows
                .retain(|row| row.object_kind.as_deref() != Some(kind));
            assert!(resolve_query_anchor(&missing, &binding, "/cwd").is_none());

            let mut multiple = snapshot;
            let mut duplicate = multiple
                .rows
                .iter()
                .find(|row| row.object_kind.as_deref() == Some(kind))
                .unwrap()
                .clone();
            duplicate.row_id = format!("duplicate-{kind}");
            multiple.rows.push(duplicate);
            assert!(resolve_query_anchor(&multiple, &binding, "/cwd").is_none());
        }
    }

    #[test]
    fn exact_agent_id_disambiguates_active_lanes_without_nearest_fallback() {
        let (mut snapshot, mut anchor, task_id, _, _) = exact_fixture();
        let lane_payload = snapshot
            .rows
            .iter()
            .find(|row| row.object_kind.as_deref() == Some("execution_lane"))
            .and_then(|row| row.payload_json.as_deref())
            .and_then(|value| serde_json::from_str::<JournalPayload>(value).ok())
            .unwrap();
        let JournalPayload::ExecutionLaneRecorded(mut other_lane) = lane_payload else {
            unreachable!()
        };
        other_lane.execution_lane_id = ExecutionLaneId::new_v7();
        other_lane.agent_id = "other-agent".into();
        snapshot.rows.push(row(
            "other-lane",
            "execution_lane",
            JournalPayload::ExecutionLaneRecorded(other_lane),
        ));
        let binding = |anchor: BindingAnchor| McpResolvedScope {
            workspace: PublicWorkspace::Active,
            anchor: Some(anchor),
            bound_cwd: None,
            mechanism: McpScopeMechanism::ExactClaim,
            repository_report: None,
            inventory_host: None,
        };
        assert!(resolve_query_anchor(&snapshot, &binding(anchor.clone()), "/cwd").is_none());
        anchor.agent_id = Some("agent".into());
        assert_eq!(
            resolve_query_anchor(&snapshot, &binding(anchor.clone()), "/cwd")
                .and_then(|value| value.task_id),
            Some(task_id)
        );
        anchor.agent_id = Some("missing-agent".into());
        assert!(resolve_query_anchor(&snapshot, &binding(anchor), "/cwd").is_none());
    }

    #[test]
    fn exact_anchor_selects_current_episode_and_never_revives_an_open_predecessor() {
        let (mut snapshot, anchor, _, _, _) = exact_fixture();
        let payload = snapshot
            .rows
            .iter()
            .find(|row| row.object_kind.as_deref() == Some("work_episode"))
            .and_then(|row| row.payload_json.as_deref())
            .and_then(|value| serde_json::from_str::<JournalPayload>(value).ok())
            .unwrap();
        let JournalPayload::WorkEpisodeRecorded(open) = payload else {
            unreachable!()
        };
        let mut closed = (*open).clone();
        closed.predecessor_revision_id = Some(open.revision_id);
        closed.revision_id = RevisionId::new_v7();
        closed.revision_generation += 1;
        closed.lifecycle_status = EpisodeLifecycle::Closed;
        closed.boundary_status = evertrace_domain::work::BoundaryStatus::Confirmed;
        closed.confirmation_watermark = closed.source_watermark.max(1);
        assert!(closed.validate().is_ok());
        snapshot.rows.push(row(
            "closed-episode-successor",
            "work_episode",
            JournalPayload::WorkEpisodeRecorded(Box::new(closed)),
        ));
        let binding = McpResolvedScope {
            workspace: PublicWorkspace::Active,
            anchor: Some(anchor),
            bound_cwd: None,
            mechanism: McpScopeMechanism::ExactClaim,
            repository_report: None,
            inventory_host: None,
        };
        assert!(resolve_query_anchor(&snapshot, &binding, "/cwd").is_none());
    }

    #[test]
    fn shared_mcp_connection_resolves_consecutive_bound_cwds_without_cross_repo_leakage() {
        use super::super::{McpBindingAuthority, McpBindingIssue};
        use evertrace_capture::DeviceKeyStore;
        use evertrace_codex::binding::{BINDING_PROTOCOL_REVISION, CanonicalBindingCall};

        let key_dir =
            std::env::temp_dir().join(format!("evertrace-scope-key-{}", RevisionId::new_v7()));
        let key = DeviceKeyStore::new(&key_dir).load_or_create().unwrap();
        std::fs::remove_dir_all(key_dir).unwrap();
        let authority = McpBindingAuthority::new(key);

        let plugin_cwd = "/home/u/.gemini/config/plugins/evertrace";
        authority.pin_client_cwd("agy-shared", plugin_cwd).unwrap();

        let repo_a = RepositoryId::new_v7();
        let wt_a = WorktreeId::new_v7();
        let repo_b = RepositoryId::new_v7();
        let wt_b = WorktreeId::new_v7();
        let snapshot = ProjectionSnapshot {
            frontier: 4,
            rows: vec![
                row(
                    "repo-a",
                    "repository",
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repository(
                        repo_a,
                        "/workspace/repo-a",
                    ))),
                ),
                row(
                    "wt-a",
                    "worktree",
                    JournalPayload::WorktreeInstanceRecorded(Box::new(worktree(
                        wt_a,
                        repo_a,
                        "/workspace/repo-a",
                    ))),
                ),
                row(
                    "repo-b",
                    "repository",
                    JournalPayload::RepositoryInstanceRecorded(Box::new(repository(
                        repo_b,
                        "/workspace/repo-b",
                    ))),
                ),
                row(
                    "wt-b",
                    "worktree",
                    JournalPayload::WorktreeInstanceRecorded(Box::new(worktree(
                        wt_b,
                        repo_b,
                        "/workspace/repo-b",
                    ))),
                ),
            ],
        };

        let call = |workspace: &str, input: &str| CanonicalBindingCall {
            action: "search".into(),
            workspace: workspace.into(),
            input: input.into(),
            refs: Vec::new(),
        };
        let issue = |session: &str, input: &str, bound_cwd: &str| McpBindingIssue {
            session_id: session.into(),
            turn_id: "step-1".into(),
            tool_use_id: format!("tool-{session}"),
            agent_id: None,
            bound_cwd: Some(bound_cwd.into()),
            action: "search".into(),
            workspace: "@active".into(),
            input: input.into(),
            refs: Vec::new(),
            launcher_protocol_revision: BINDING_PROTOCOL_REVISION,
        };

        let unbound = authority.resolve(&call("@active", "before")).unwrap();
        assert!(resolve_query_anchor(&snapshot, &unbound, plugin_cwd).is_none());

        let grant_a = authority
            .issue(issue("session-a", "q-a", "/workspace/repo-a/src"))
            .unwrap();
        let grant_b = authority
            .issue(issue("session-b", "q-b", "/workspace/repo-b/pkg"))
            .unwrap();

        let scope_a = authority
            .resolve(&call(&grant_a.bound_workspace, "q-a"))
            .unwrap();
        let anchor_a = resolve_query_anchor(&snapshot, &scope_a, plugin_cwd).unwrap();
        assert_eq!(anchor_a.repository_id, Some(repo_a));
        assert_eq!(anchor_a.worktree_id, Some(wt_a));
        assert_eq!(anchor_a.session_id.as_deref(), Some("session-a"));

        let scope_b = authority
            .resolve(&call(&grant_b.bound_workspace, "q-b"))
            .unwrap();
        let anchor_b = resolve_query_anchor(&snapshot, &scope_b, plugin_cwd).unwrap();
        assert_eq!(anchor_b.repository_id, Some(repo_b));
        assert_eq!(anchor_b.worktree_id, Some(wt_b));
        assert_eq!(anchor_b.session_id.as_deref(), Some("session-b"));

        let after = authority.resolve(&call("@active", "after")).unwrap();
        assert!(resolve_query_anchor(&snapshot, &after, plugin_cwd).is_none());

        let conn_scoped = McpResolvedScope {
            workspace: PublicWorkspace::Active,
            anchor: Some(BindingAnchor {
                session_id: "session-a".into(),
                turn_id: "step-1".into(),
                tool_use_id: "tool-a".into(),
                agent_id: None,
            }),
            bound_cwd: Some("/workspace/repo-a".into()),
            mechanism: McpScopeMechanism::ConnectionScoped,
            repository_report: None,
            inventory_host: None,
        };
        assert!(resolve_query_anchor(&snapshot, &conn_scoped, plugin_cwd).is_none());
    }
}
