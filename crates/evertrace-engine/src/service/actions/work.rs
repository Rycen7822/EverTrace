use super::*;
use evertrace_domain::{
    ids::{TaskId, WorkstreamId},
    work::{
        PhaseContract, Task, TaskIdentityConfidence, TaskLifecycle, Workstream, WorkstreamStatus,
    },
};
use evertrace_store::WorkIdentityCurrentView;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Choice {
    Root,
    Continue,
    Switch,
    Fork,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    kind: String,
    choice: Choice,
    task_id: TaskId,
    expected_task_revision: Option<RevisionId>,
    from_task_id: Option<TaskId>,
    goal: String,
    workstream: Option<StreamDeclaration>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StreamDeclaration {
    workstream_id: WorkstreamId,
    expected_revision: Option<RevisionId>,
    parent_workstream_id: Option<WorkstreamId>,
    goal: Option<String>,
    target_family: Option<String>,
    hypothesis_or_failure_family: Option<String>,
    acceptance_boundary: Option<String>,
    phase_contract: Option<PhaseContract>,
}

impl Declaration {
    fn protect(&mut self, key: &evertrace_capture::DeviceKey) -> Result<(), McpServiceError> {
        let protect = |text: &mut String| -> Result<(), McpServiceError> {
            let value = evertrace_capture::protect(text.as_bytes(), key)
                .map_err(|_| McpServiceError::Store)?;
            *text = String::from_utf8(value.protected_bytes().to_vec())
                .map_err(|_| McpServiceError::Store)?;
            Ok(())
        };
        protect(&mut self.goal)?;
        if let Some(stream) = &mut self.workstream {
            for text in [
                &mut stream.goal,
                &mut stream.target_family,
                &mut stream.hypothesis_or_failure_family,
                &mut stream.acceptance_boundary,
            ]
            .into_iter()
            .flatten()
            {
                protect(text)?;
            }
            if let Some(phase) = &mut stream.phase_contract {
                for text in [
                    &mut phase.local_goal,
                    &mut phase.phase_label,
                    &mut phase.acceptance_boundary,
                    &mut phase.expected_state_transition,
                ] {
                    protect(text)?;
                }
                for text in phase
                    .primary_targets
                    .iter_mut()
                    .chain(&mut phase.entry_conditions)
                {
                    protect(text)?;
                }
            }
        }
        Ok(())
    }
}

pub(super) fn is_work_annotation(input: &str) -> bool {
    serde_json::from_str::<Value>(input)
        .ok()
        .and_then(|value| value.get("kind").cloned())
        == Some(Value::String("work_annotation".into()))
}

pub(super) fn has_work_refs(action: McpServiceAction, input: &str, refs: &[String]) -> bool {
    matches!(action, McpServiceAction::Search | McpServiceAction::Get)
        && (input.parse::<TaskId>().is_ok()
            || input.parse::<WorkstreamId>().is_ok()
            || refs.iter().any(|value| {
                value.parse::<TaskId>().is_ok() || value.parse::<WorkstreamId>().is_ok()
            }))
}

fn verified_session(binding: &McpResolvedScope) -> Option<&str> {
    matches!(binding.mechanism, McpScopeMechanism::ExactClaim)
        .then_some(binding.anchor.as_ref()?.session_id.as_str())
}

fn passive_result(
    request_id: RequestId,
    items: Vec<McpServiceItem>,
    warnings: Vec<String>,
) -> McpServiceResult {
    McpServiceResult {
        request_id,
        status: McpServiceStatus::Partial,
        scope: "explicit_work_evidence".into(),
        freshness: "current".into(),
        completeness: "partial".into(),
        items,
        warnings,
        truncated: false,
        next_refs: vec![],
    }
}

fn invalid(request_id: RequestId, reason: &'static str) -> McpServiceResult {
    empty_result(
        request_id,
        McpServiceStatus::InvalidInput,
        "explicit_work_evidence",
        "unknown",
        [reason],
    )
}

fn source_pair(
    snapshot: &ProjectionSnapshot,
    reference: &str,
) -> Result<
    Option<(
        evertrace_domain::evidence::SourceReceipt,
        evertrace_domain::evidence::SourceObservation,
    )>,
    McpServiceError,
> {
    let Some((row, true)) = select_object_row(snapshot, reference).ok().flatten() else {
        return Ok(None);
    };
    let payload = serde_json::from_str::<JournalPayload>(
        row.payload_json.as_deref().ok_or(McpServiceError::Store)?,
    )
    .map_err(|_| McpServiceError::Store)?;
    let observation_id = match payload {
        JournalPayload::SourceReceiptRecorded(value) => value.source_observation_id,
        JournalPayload::SourceObservationRecorded(value) => value.source_observation_id,
        _ => return Ok(None),
    };
    let Some(observation_row) = snapshot.row(&format!(
        "object:evidence:source_observation:{observation_id}"
    )) else {
        return Ok(None);
    };
    let JournalPayload::SourceObservationRecorded(observation) = serde_json::from_str(
        observation_row
            .payload_json
            .as_deref()
            .ok_or(McpServiceError::Store)?,
    )
    .map_err(|_| McpServiceError::Store)?
    else {
        return Err(McpServiceError::Store);
    };
    let Some(receipt_row) = snapshot.row(&format!(
        "object:evidence:source_receipt:{}",
        observation.source_receipt_ref
    )) else {
        return Ok(None);
    };
    let JournalPayload::SourceReceiptRecorded(receipt) = serde_json::from_str(
        receipt_row
            .payload_json
            .as_deref()
            .ok_or(McpServiceError::Store)?,
    )
    .map_err(|_| McpServiceError::Store)?
    else {
        return Err(McpServiceError::Store);
    };
    if receipt.source_observation_id != observation_id {
        return Ok(None);
    }
    if read::retained_forgotten_source(snapshot, observation_row)? {
        return Ok(None);
    }
    Ok(Some((*receipt, *observation)))
}

fn current_source_pair(
    source: &evertrace_store::CaptureCurrentItem,
) -> Result<
    Option<(
        evertrace_domain::evidence::SourceReceipt,
        evertrace_domain::evidence::SourceObservation,
    )>,
    McpServiceError,
> {
    if source.suppressed {
        return Ok(None);
    }
    let mut observation = None;
    let mut receipt = None;
    for row in &source.source_rows {
        let payload: JournalPayload =
            serde_json::from_str(row.payload_json.as_deref().ok_or(McpServiceError::Store)?)
                .map_err(|_| McpServiceError::Store)?;
        match payload {
            JournalPayload::SourceObservationRecorded(value) => observation = Some(*value),
            JournalPayload::SourceReceiptRecorded(value) => receipt = Some(*value),
            _ => {}
        }
    }
    Ok(receipt.zip(observation).filter(|(receipt, observation)| {
        receipt.source_observation_id == observation.source_observation_id
            && observation.source_receipt_ref == receipt.source_receipt_id
    }))
}

fn submitted(
    receipt: &evertrace_domain::evidence::SourceReceipt,
    observation: &evertrace_domain::evidence::SourceObservation,
    session: &str,
) -> bool {
    receipt.source_session_ref == session
        && receipt.source_kind.is_host_hook()
        && receipt.observation_role == ObservationRole::Message
        && observation.observation_role == ObservationRole::Message
        && observation.source_role == SourceRole::Host
        && observation.content_trust == ContentTrust::Observed
        && receipt.capture_completeness == CaptureCompleteness::Partial
        && observation.capture_completeness == CaptureCompleteness::Partial
}

fn archived_claim(
    receipt: &evertrace_domain::evidence::SourceReceipt,
    observation: &evertrace_domain::evidence::SourceObservation,
    session: &str,
) -> bool {
    receipt.source_session_ref == session
        && receipt.source_kind.is_session_transcript()
        && evertrace_store::is_session_import_source(receipt.source_instance_id.as_str())
        && observation.source_role == SourceRole::Imported
        && observation.content_trust == ContentTrust::ImportedClaim
}

fn repository_visible(
    snapshot: &ProjectionSnapshot,
    binding: &McpResolvedScope,
    repository: evertrace_domain::ids::RepositoryId,
    worktrees: &[evertrace_domain::ids::WorktreeId],
    budget: &mut Duration,
) -> Result<bool, McpServiceError> {
    if evertrace_store::ScopePurgeCurrentView::from_snapshot(snapshot)
        .map_err(|_| McpServiceError::Store)?
        .events
        .contains_key(&repository)
    {
        return Ok(false);
    }
    let current = evertrace_store::repository::RepositoryCurrentView::from_snapshot(snapshot)
        .map_err(|_| McpServiceError::Store)?;
    repository_visible_current(
        &current.repositories,
        &current.worktrees,
        binding,
        repository,
        worktrees,
        budget,
    )
}

fn repository_visible_current(
    repositories: &BTreeMap<
        evertrace_domain::ids::RepositoryId,
        evertrace_domain::repository::RepositoryInstance,
    >,
    worktree_facts: &BTreeMap<
        evertrace_domain::ids::WorktreeId,
        evertrace_domain::repository::WorktreeInstance,
    >,
    binding: &McpResolvedScope,
    repository: evertrace_domain::ids::RepositoryId,
    worktrees: &[evertrace_domain::ids::WorktreeId],
    budget: &mut Duration,
) -> Result<bool, McpServiceError> {
    let Some(report) = binding.repository_report.as_deref() else {
        return Ok(false);
    };
    let root_worktree;
    let worktrees = if worktrees.is_empty() {
        let Some(repo) = repositories.get(&repository) else {
            return Ok(false);
        };
        let mut roots = worktree_facts.values().filter(|value| {
            value.repository_instance_id == repository
                && value.current_path.as_deref() == Some(repo.current_path.as_str())
        });
        let Some(root) = roots.next() else {
            return Ok(false);
        };
        if roots.next().is_some() {
            return Ok(false);
        }
        root_worktree = [root.worktree_instance_id];
        &root_worktree
    } else {
        worktrees
    };
    for id in worktrees {
        if worktree_facts
            .get(id)
            .is_none_or(|worktree| worktree.repository_instance_id != repository)
        {
            return Ok(false);
        }
        let start = Instant::now();
        let result = crate::repository::read_report_worktree_trust_before(
            report,
            worktree_facts.get(id),
            start + *budget,
        );
        *budget = budget.saturating_sub(start.elapsed());
        if result.state != evertrace_codex::policy::RepositoryTrustState::Trusted {
            return Ok(false);
        }
    }
    Ok(true)
}

fn work_visible(
    snapshot: &ProjectionSnapshot,
    binding: &McpResolvedScope,
    task: &Task,
    budget: &mut Duration,
) -> Result<bool, McpServiceError> {
    for membership in &task.scope_memberships {
        if let Some(repository) = membership.repository_instance_id
            && !repository_visible(
                snapshot,
                binding,
                repository,
                &membership.worktree_instance_ids,
                budget,
            )?
        {
            return Ok(false);
        }
    }
    for reference in &task.request_root_refs {
        let Some((receipt, _observation)) = source_pair(snapshot, reference)? else {
            return Ok(false);
        };
        if let Some(repository) = receipt.repository_instance_id
            && !repository_visible(
                snapshot,
                binding,
                repository,
                receipt.worktree_instance_id.as_slice(),
                budget,
            )?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn missing_stream_fields(value: Option<&StreamDeclaration>) -> Vec<String> {
    let Some(value) = value else {
        return vec!["missing_workstream_declaration".into()];
    };
    [
        ("workstream_goal", value.goal.is_some()),
        ("target_family", value.target_family.is_some()),
        (
            "hypothesis_or_failure_family",
            value.hypothesis_or_failure_family.is_some(),
        ),
        ("acceptance_boundary", value.acceptance_boundary.is_some()),
        ("phase_contract", value.phase_contract.is_some()),
    ]
    .into_iter()
    .filter(|(_, present)| !present)
    .map(|(name, _)| format!("missing_{name}"))
    .collect()
}

fn stream_matches(stream: &Workstream, value: &StreamDeclaration, task: &Task) -> bool {
    stream.task_id == task.task_id
        && !stream.status.is_terminal()
        && stream.parent_workstream_id == value.parent_workstream_id
        && Some(stream.workstream_goal.as_str()) == value.goal.as_deref()
        && Some(stream.target_family.as_str()) == value.target_family.as_deref()
        && Some(stream.hypothesis_or_failure_family.as_str())
            == value.hypothesis_or_failure_family.as_deref()
        && Some(stream.acceptance_boundary.as_str()) == value.acceptance_boundary.as_deref()
        && Some(&stream.phase_contract) == value.phase_contract.as_ref()
}

fn build_stream(
    value: &StreamDeclaration,
    task: &Task,
    previous: Option<&Workstream>,
    watermark: u64,
) -> Workstream {
    Workstream {
        workstream_id: value.workstream_id,
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: previous.map(|value| value.revision_id),
        task_id: task.task_id,
        repository_instance_id: previous.and_then(|value| value.repository_instance_id),
        worktree_instance_ids: previous
            .map_or_else(Vec::new, |value| value.worktree_instance_ids.clone()),
        active_worktree_instance_id: previous.and_then(|value| value.active_worktree_instance_id),
        worktree_lineage_refs: previous
            .map_or_else(Vec::new, |value| value.worktree_lineage_refs.clone()),
        parent_workstream_id: value.parent_workstream_id,
        dependency_workstream_ids: previous
            .map_or_else(Vec::new, |value| value.dependency_workstream_ids.clone()),
        status: previous.map_or(WorkstreamStatus::Active, |value| value.status),
        root_goal: previous.map_or_else(
            || task.canonical_goal.clone(),
            |stream| stream.root_goal.clone(),
        ),
        workstream_goal: value.goal.clone().expect("complete declaration"),
        target_family: value.target_family.clone().expect("complete declaration"),
        hypothesis_or_failure_family: value
            .hypothesis_or_failure_family
            .clone()
            .expect("complete declaration"),
        acceptance_boundary: value
            .acceptance_boundary
            .clone()
            .expect("complete declaration"),
        phase_contract: value.phase_contract.clone().expect("complete declaration"),
        active_episode_id: previous.and_then(|value| value.active_episode_id),
        execution_lane_ids: previous
            .map_or_else(Vec::new, |value| value.execution_lane_ids.clone()),
        source_watermark: watermark,
    }
}

fn work_result(
    request_id: RequestId,
    task: &Task,
    stream: Option<&Workstream>,
    mut warnings: Vec<String>,
    outcome: &str,
) -> Result<McpServiceResult, McpServiceError> {
    warnings.push("agent_claim_plan_not_execution_or_authorization".into());
    let item = |kind: &str, id: String, revision: RevisionId, text: String| McpServiceItem {
        partition: McpItemPartition::Evidence,
        kind: kind.into(),
        object_ref: Some(id),
        object_revision_ref: Some(revision.to_string()),
        source_revision_ref: None,
        scope: Some(task.task_id.to_string()),
        applicability: None,
        authority: Some("none".into()),
        content_trust: ContentTrust::AgentClaim,
        capture_completeness: Some("partial".into()),
        instruction_authority: InstructionAuthority::None,
        text: Some(text),
    };
    let mut items = vec![item(
        "task",
        task.task_id.to_string(),
        task.revision_id,
        serde_json::to_string(&serde_json::json!({
            "outcome": outcome,
            "goal": task.canonical_goal,
            "identity_confidence": task.identity_confidence,
            "source_refs": task.request_root_refs,
        }))
        .map_err(|_| McpServiceError::Store)?,
    )];
    if let Some(stream) = stream {
        items.push(item(
            "workstream",
            stream.workstream_id.to_string(),
            stream.revision_id,
            serde_json::to_string(&serde_json::json!({
                "goal": stream.workstream_goal,
                "phase": stream.phase_contract,
                "acceptance": stream.acceptance_boundary,
            }))
            .map_err(|_| McpServiceError::Store)?,
        ));
    }
    Ok(passive_result(request_id, items, warnings))
}

fn conflict(request_id: RequestId, task: &Task, stream: Option<&Workstream>) -> McpServiceResult {
    let mut result = work_result(
        request_id,
        task,
        stream,
        vec!["current_revision_conflict_retry_with_current_refs".into()],
        "conflict",
    )
    .unwrap_or_else(|_| invalid(request_id, "current_revision_unavailable"));
    result.status = McpServiceStatus::Conflict;
    result
}

impl McpActionService {
    fn root_sources(
        &self,
        snapshot: &ProjectionSnapshot,
        binding: &McpResolvedScope,
        session: &str,
        refs: &[String],
        budget: &mut Duration,
    ) -> Result<Option<Vec<String>>, McpServiceError> {
        if refs.is_empty() {
            return Ok(None);
        }
        let mut roots = BTreeSet::new();
        for reference in refs {
            let Some((receipt, observation)) = source_pair(snapshot, reference)? else {
                return Ok(None);
            };
            if !submitted(&receipt, &observation, session) {
                return Ok(None);
            }
            if let Some(repository) = receipt.repository_instance_id
                && !repository_visible(
                    snapshot,
                    binding,
                    repository,
                    receipt.worktree_instance_id.as_slice(),
                    budget,
                )?
            {
                return Ok(None);
            }
            roots.insert(observation.source_observation_id.to_string());
        }
        Ok(Some(roots.into_iter().collect()))
    }

    pub(super) async fn work_annotation(
        &self,
        request_id: RequestId,
        binding: McpResolvedScope,
        snapshot: ProjectionSnapshot,
        input: String,
        refs: Vec<String>,
    ) -> Result<McpServiceResult, McpServiceError> {
        let Some(session) = verified_session(&binding) else {
            return Ok(scope_unresolved(request_id));
        };
        let mut trust_budget = crate::repository::SESSION_ROOT_PROBE_BUDGET;
        let key = evertrace_capture::DeviceKeyStore::new(&self.runtime_snapshot.device_key_dir)
            .load()
            .map_err(|_| McpServiceError::Store)?;
        let Ok(mut declaration) = serde_json::from_str::<Declaration>(&input) else {
            return Ok(invalid(request_id, "invalid_work_annotation"));
        };
        declaration.protect(&key)?;
        if declaration.kind != "work_annotation" {
            return Ok(invalid(request_id, "invalid_work_annotation"));
        }
        let Some(roots) =
            self.root_sources(&snapshot, &binding, session, &refs, &mut trust_budget)?
        else {
            return Ok(invalid(request_id, "source_refs_unavailable"));
        };
        let view = WorkIdentityCurrentView::from_snapshot(&snapshot)
            .map_err(|_| McpServiceError::Store)?;
        let current = view.tasks.get(&declaration.task_id);
        if let Some(task) = current
            && !work_visible(&snapshot, &binding, task, &mut trust_budget)?
        {
            return Ok(scope_unresolved(request_id));
        }
        let missing = missing_stream_fields(declaration.workstream.as_ref());
        if declaration.choice == Choice::Fork
            && declaration
                .workstream
                .as_ref()
                .is_none_or(|value| value.parent_workstream_id.is_none())
        {
            return Ok(invalid(request_id, "fork_requires_parent_workstream"));
        }
        if declaration.from_task_id.is_some()
            && (declaration.choice != Choice::Continue
                || current
                    .is_some_and(|task| task.continuation_of_task_id != declaration.from_task_id))
        {
            return Ok(invalid(request_id, "unexpected_continuation_source"));
        }
        if let Some(task) = current {
            if task.lifecycle.is_terminal() {
                return Ok(conflict(
                    request_id,
                    task,
                    declaration
                        .workstream
                        .as_ref()
                        .and_then(|value| view.workstreams.get(&value.workstream_id))
                        .filter(|stream| stream.task_id == task.task_id),
                ));
            }
            let stream_unchanged = declaration.workstream.as_ref().is_none_or(|value| {
                missing.is_empty()
                    && view
                        .workstreams
                        .get(&value.workstream_id)
                        .is_some_and(|stream| stream_matches(stream, value, task))
            });
            if task.canonical_goal == declaration.goal && stream_unchanged {
                return work_result(
                    request_id,
                    task,
                    declaration
                        .workstream
                        .as_ref()
                        .and_then(|value| view.workstreams.get(&value.workstream_id))
                        .filter(|stream| stream.task_id == task.task_id),
                    missing,
                    "no_delta",
                );
            }
            if declaration.choice == Choice::Switch
                || (declaration.choice == Choice::Fork && task.canonical_goal != declaration.goal)
                || ((task.canonical_goal != declaration.goal || missing.is_empty())
                    && declaration.expected_task_revision != Some(task.revision_id))
            {
                return Ok(conflict(
                    request_id,
                    task,
                    declaration
                        .workstream
                        .as_ref()
                        .and_then(|value| view.workstreams.get(&value.workstream_id))
                        .filter(|stream| stream.task_id == task.task_id),
                ));
            }
        } else if declaration.task_id.as_uuid().get_version_num() != 7
            || declaration.expected_task_revision.is_some()
            || matches!(declaration.choice, Choice::Switch | Choice::Fork)
        {
            return Ok(invalid(request_id, "invalid_new_task_target"));
        }
        if declaration.choice == Choice::Continue && current.is_none() {
            let Some(source) = declaration.from_task_id.and_then(|id| view.tasks.get(&id)) else {
                return Ok(invalid(request_id, "continuation_source_missing"));
            };
            if !matches!(
                source.lifecycle,
                TaskLifecycle::Completed | TaskLifecycle::Abandoned
            ) || source.canonical_goal != declaration.goal
                || !work_visible(&snapshot, &binding, source, &mut trust_budget)?
            {
                return Ok(invalid(request_id, "continuation_not_established"));
            }
        }
        let Some(annotation) = self
            .capture_annotation(request_id, &binding, input, (None, None, None))
            .await?
        else {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::Partial,
                "explicit_work_evidence",
                "unknown",
                ["capture_degraded"],
            ));
        };
        let fresh = self
            .writer
            .project()
            .await
            .map_err(|_| McpServiceError::Store)?;
        let annotation_record = source_pair(&fresh, &annotation.to_string())?;
        if annotation_record
            .as_ref()
            .is_none_or(|(receipt, observation)| {
                receipt.source_session_ref != session
                    || receipt.source_record_identity.as_str() != request_id.to_string()
                    || receipt.source_kind != EvidenceSourceKind::Other
                    || observation.content_trust != ContentTrust::AgentClaim
                    || observation.source_role != SourceRole::Assistant
            })
        {
            return Ok(empty_result(
                request_id,
                McpServiceStatus::Partial,
                "explicit_work_evidence",
                "unknown",
                ["annotation_ingest_pending_retry_same_target"],
            ));
        }
        if self
            .root_sources(&fresh, &binding, session, &refs, &mut trust_budget)?
            .as_ref()
            != Some(&roots)
        {
            return Ok(invalid(request_id, "source_refs_changed"));
        }
        let latest =
            WorkIdentityCurrentView::from_snapshot(&fresh).map_err(|_| McpServiceError::Store)?;
        if latest
            .tasks
            .get(&declaration.task_id)
            .map(|value| value.revision_id)
            != current.map(|value| value.revision_id)
        {
            return Ok(latest.tasks.get(&declaration.task_id).map_or_else(
                || invalid(request_id, "task_changed"),
                |task| conflict(request_id, task, None),
            ));
        }
        if let Some(task) = latest.tasks.get(&declaration.task_id)
            && !work_visible(&fresh, &binding, task, &mut trust_budget)?
        {
            return Ok(scope_unresolved(request_id));
        }
        if current.is_none()
            && let Some(source) = declaration
                .from_task_id
                .and_then(|id| latest.tasks.get(&id))
            && (!matches!(
                source.lifecycle,
                TaskLifecycle::Completed | TaskLifecycle::Abandoned
            ) || source.canonical_goal != declaration.goal
                || !work_visible(&fresh, &binding, source, &mut trust_budget)?)
        {
            return Ok(invalid(request_id, "continuation_source_changed"));
        }
        let now = unix_time_us_for_mcp();
        let context = crate::work::WorkCommandContext {
            command_id: CommandId::new_v7(),
            occurred_at_us: now,
            effective_config_hash: self.runtime_snapshot.effective_config_hash,
            algorithm_revision: "work-annotation-v1",
        };
        let mut task = current.cloned().unwrap_or(Task {
            task_id: declaration.task_id,
            revision_id: RevisionId::new_v7(),
            predecessor_revision_id: None,
            request_root_refs: roots,
            canonical_goal: declaration.goal.clone(),
            scope_memberships: vec![],
            identity_confidence: TaskIdentityConfidence::Provisional,
            lifecycle: TaskLifecycle::Active,
            continuation_of_task_id: declaration.from_task_id,
            split_from_task_id: None,
            split_into_task_ids: vec![],
            merged_from_task_ids: vec![],
            merged_into_task_id: None,
            created_at_us: now,
            closed_at_us: None,
            source_watermark: fresh.frontier,
        });
        let mut events = vec![];
        let evidence = vec![annotation.to_string()];
        if let Some(previous) = current {
            if task.canonical_goal != declaration.goal {
                task.canonical_goal = declaration.goal.clone();
                task.predecessor_revision_id = Some(previous.revision_id);
                task.revision_id = RevisionId::new_v7();
                task.source_watermark = fresh.frontier;
                let Ok(command) = crate::work::task::revise_task(
                    context,
                    previous,
                    task.clone(),
                    crate::work::TypedTaskChange::Goal,
                    &evidence,
                ) else {
                    return Ok(invalid(request_id, "invalid_task_revision"));
                };
                events.extend_from_slice(command.events());
            }
        } else {
            let command = if let Some(source) = declaration
                .from_task_id
                .and_then(|id| latest.tasks.get(&id))
            {
                crate::work::task::continue_task(context, source, task.clone(), &evidence)
            } else {
                crate::work::task::create_task(context, task.clone())
            };
            let Ok(command) = command else {
                return Ok(invalid(request_id, "invalid_task"));
            };
            events.extend_from_slice(command.events());
        }
        let mut stream_result = None;
        if missing.is_empty()
            && let Some(value) = &declaration.workstream
        {
            let repositories =
                evertrace_store::repository::RepositoryCurrentView::from_snapshot(&fresh)
                    .map_err(|_| McpServiceError::Store)?;
            let previous = latest.workstreams.get(&value.workstream_id);
            if previous.is_some_and(|stream| stream.task_id != task.task_id)
                || (previous.is_none() && value.workstream_id.as_uuid().get_version_num() != 7)
                || value.parent_workstream_id.is_some_and(|id| {
                    latest
                        .workstreams
                        .get(&id)
                        .is_none_or(|parent| parent.task_id != task.task_id)
                })
            {
                return Ok(invalid(request_id, "invalid_workstream_target"));
            }
            if previous.map(|stream| stream.revision_id) != value.expected_revision {
                return Ok(current.map_or_else(
                    || invalid(request_id, "invalid_workstream_target"),
                    |task| conflict(request_id, task, previous),
                ));
            }
            let stream = build_stream(value, &task, previous, fresh.frontier);
            let command = if let Some(previous) = previous {
                crate::work::workstream::revise_workstream(
                    context,
                    &task,
                    &repositories,
                    previous,
                    stream.clone(),
                    crate::work::TypedWorkstreamChange::StructuredRevision,
                    &evidence,
                )
            } else {
                crate::work::workstream::create_workstream(
                    context,
                    &task,
                    &repositories,
                    stream.clone(),
                )
            };
            let Ok(command) = command else {
                return Ok(invalid(request_id, "invalid_workstream"));
            };
            events.extend_from_slice(command.events());
            stream_result = Some(stream);
        }
        for event in &mut events {
            event.causation_id = Some(annotation.to_string());
        }
        let annotation_only = events.is_empty();
        if !events.is_empty() {
            let command = JournalCommand::new(context.command_id, events)
                .map_err(|_| McpServiceError::Store)?;
            match self
                .writer
                .commit_if_frontier(command, now, fresh.frontier)
                .await
            {
                Ok(_) => (),
                Err(WriterActorError::StaleFrontier) => {
                    return Ok(empty_result(
                        request_id,
                        McpServiceStatus::Conflict,
                        "explicit_work_evidence",
                        "unknown",
                        ["frontier_changed_retry_same_target"],
                    ));
                }
                Err(_) => return Err(McpServiceError::Store),
            }
        }
        work_result(
            request_id,
            &task,
            stream_result.as_ref(),
            missing,
            if annotation_only {
                "annotation_only"
            } else {
                "recorded_agent_claim"
            },
        )
    }

    async fn passive_source_blocked(
        &self,
        context: &evertrace_store::PassiveSourceCurrentContext,
        report: Option<&evertrace_codex::CodexCapabilities>,
    ) -> Result<BTreeSet<String>, McpServiceError> {
        let mut sources = BTreeMap::new();
        let mut source_row_owners = BTreeMap::new();
        let mut blocked = BTreeSet::new();
        for item in &context.items {
            let row = &item.selected;
            if let Some(digest) = semantic_digest(row)? {
                if let Some(source) = digest.source_target.as_ref() {
                    let mut observations = BTreeMap::new();
                    let mut receipts = Vec::new();
                    for source_item in &item.sources {
                        if let Some((receipt, observation)) = current_source_pair(source_item)? {
                            observations.insert(
                                receipt.source_receipt_id.to_string(),
                                Box::new(observation),
                            );
                            receipts.push(receipt);
                        }
                    }
                    if crate::session_import::validate_source_summary_receipts(
                        source,
                        digest.from_watermark,
                        digest.to_watermark,
                        &digest.selected_direct_refs,
                        observations,
                        receipts,
                        item.sources.iter().any(|source| source.suppressed),
                    )
                    .is_err()
                    {
                        blocked.insert(row.row_id.clone());
                        continue;
                    }
                    sources.insert(
                        row.row_id.clone(),
                        source.source_instance_id.as_str().to_owned(),
                    );
                } else {
                    if item.sources.is_empty()
                        || item.sources.iter().any(|source| source.suppressed)
                    {
                        blocked.insert(row.row_id.clone());
                        continue;
                    }
                    let mut instance_ids = BTreeSet::new();
                    let mut valid = true;
                    for source_item in &item.sources {
                        let Some((receipt, _)) = current_source_pair(source_item)? else {
                            valid = false;
                            break;
                        };
                        instance_ids.insert(receipt.source_instance_id.as_str().to_owned());
                    }
                    if !valid || instance_ids.is_empty() {
                        blocked.insert(row.row_id.clone());
                        continue;
                    }
                    for (idx, instance_id) in instance_ids.into_iter().enumerate() {
                        let key = if idx == 0 {
                            row.row_id.clone()
                        } else {
                            let composite = format!("{}#{idx}", row.row_id);
                            source_row_owners.insert(composite.clone(), row.row_id.clone());
                            composite
                        };
                        sources.insert(key, instance_id);
                    }
                }
            } else if let Some(source) = item.sources.first()
                && let Some((receipt, _)) = current_source_pair(source)?
            {
                sources.insert(
                    row.row_id.clone(),
                    receipt.source_instance_id.as_str().to_owned(),
                );
            } else {
                blocked.insert(row.row_id.clone());
            }
        }
        for blocked_key in crate::session_import::blocked_source_instances(
            &self.writer,
            report,
            sources,
            self.runtime_snapshot.effective_config_hash,
            None,
        )
        .await
        .map_err(|_| McpServiceError::Store)?
        {
            if let Some(owner) = source_row_owners.get(&blocked_key) {
                blocked.insert(owner.clone());
            } else {
                blocked.insert(blocked_key);
            }
        }
        let rows = context
            .items
            .iter()
            .map(|item| &item.selected)
            .collect::<Vec<_>>();
        let scopes = crate::repository::row_repository_contexts_from_scopes(
            context.scope_rows.iter(),
            &rows,
        )
        .map_err(|_| McpServiceError::Store)?;
        let repositories = crate::repository::blocked_repositories(
            &self.writer,
            scopes.values().flatten().copied().collect(),
            report,
            self.runtime_snapshot.effective_config_hash,
        )
        .await
        .map_err(|_| McpServiceError::Store)?;
        blocked.extend(
            scopes
                .into_iter()
                .filter(|(_, ids)| !ids.is_disjoint(&repositories))
                .map(|(row, _)| row.to_owned()),
        );
        Ok(blocked)
    }

    pub(super) async fn passive_source_read(
        &self,
        request_id: RequestId,
        action: McpServiceAction,
        binding: McpResolvedScope,
        input: String,
        refs: Vec<String>,
    ) -> Result<McpServiceResult, McpServiceError> {
        if !matches!(action, McpServiceAction::Search | McpServiceAction::Get) || input == "@due" {
            return Ok(scope_unresolved(request_id));
        }
        let Some(session) = verified_session(&binding) else {
            return Ok(scope_unresolved(request_id));
        };
        let requested = if action == McpServiceAction::Get {
            vec![input.clone()]
        } else {
            refs
        };
        let window = requested.is_empty();
        let selection = if window {
            evertrace_store::PassiveSourceSelection::Session(session.to_owned())
        } else {
            evertrace_store::PassiveSourceSelection::References(
                requested.into_iter().take(3).collect(),
            )
        };
        let mut current = self
            .writer
            .passive_source_current_context(selection)
            .await
            .map_err(|_| McpServiceError::Store)?;
        let report = match &self.session_report {
            Some(report) => report.read().await.clone(),
            None => None,
        };
        let report = binding.repository_report.as_deref().or(report.as_ref());
        let mut blocked = self.passive_source_blocked(&current, report).await?;
        let digest_refs = if window {
            current
                .items
                .iter()
                .filter(|item| {
                    item.selected.object_kind.as_deref() == Some("semantic_digest")
                        && !blocked.contains(&item.selected.row_id)
                })
                .filter_map(|item| item.selected.object_id.clone())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let mut digest_text = BTreeMap::new();
        let truncated = current.truncated;
        if !digest_refs.is_empty() {
            self.writer
                .sync_frontier()
                .await
                .map_err(|_| McpServiceError::Store)?;
            digest_text = self
                .search_index
                .snapshot()
                .await
                .map_err(|_| McpServiceError::Store)?
                .fts_selected(&input, &digest_refs, 32)
                .await
                .map_err(|_| McpServiceError::Store)?
                .into_iter()
                .filter_map(|row| row.candidate_id.map(|id| (id, row.text)))
                .collect();
            let refs = current
                .items
                .iter()
                .filter_map(|item| item.selected.object_id.clone())
                .collect();
            current = self
                .writer
                .passive_source_current_context(
                    evertrace_store::PassiveSourceSelection::References(refs),
                )
                .await
                .map_err(|_| McpServiceError::Store)?;
            blocked.extend(self.passive_source_blocked(&current, report).await?);
        }
        let mut items = Vec::new();
        let mut remaining = 8 * 1024 * 1024usize;
        let mut next_refs = Vec::new();
        let mut truncated = truncated;
        let mut trust_budget = crate::repository::SESSION_ROOT_PROBE_BUDGET;
        let mut trusted_repos = std::collections::BTreeSet::new();
        let mut seen_refs = std::collections::BTreeSet::new();
        for item in &current.items {
            let row = &item.selected;
            if blocked.contains(&row.row_id) {
                continue;
            }
            let Some(reference) = &row.object_id else {
                continue;
            };
            if window {
                let bytes = row.payload_json.as_ref().map_or(0, |text| text.len());
                if bytes > remaining {
                    truncated = true;
                    next_refs.push(reference.clone());
                    break;
                }
                remaining -= bytes;
            }
            if let Some(digest) = semantic_digest(row)? {
                let Some((repo_id, wt_id)) = digest_repo_scope(&digest) else {
                    continue;
                };
                if !repository_visible_current(
                    &current.repositories,
                    &current.worktrees,
                    &binding,
                    repo_id,
                    wt_id.as_slice(),
                    &mut trust_budget,
                )? {
                    continue;
                }
                trusted_repos.insert(repo_id);
                let (text, digest_truncated) = if window {
                    let Some(text) = digest_text.remove(reference) else {
                        continue;
                    };
                    (Some(text), false)
                } else {
                    let (formatted, cut) =
                        format_semantic_digest_for_mcp(&digest, MCP_DIGEST_GET_MAX_BYTES);
                    (Some(formatted), cut)
                };
                if digest_truncated {
                    truncated = true;
                }
                seen_refs.insert(reference.clone());
                items.push(classify_object_row(row, text, true, unix_time_us_for_mcp()));
            } else if let Some(source) = item.sources.first()
                && let Some((receipt, observation)) = current_source_pair(source)?
            {
                if !submitted(&receipt, &observation, session)
                    && !(archived_claim(&receipt, &observation, session)
                        && (!window
                            || (receipt.unsupported_record_classification.is_none()
                                && receipt.observation_role != ObservationRole::StateProbe)))
                {
                    continue;
                }
                if let Some(repository) = receipt.repository_instance_id {
                    if !repository_visible_current(
                        &current.repositories,
                        &current.worktrees,
                        &binding,
                        repository,
                        receipt.worktree_instance_id.as_slice(),
                        &mut trust_budget,
                    )? {
                        continue;
                    }
                    trusted_repos.insert(repository);
                }
                let fallback = source.source_rows.iter().find_map(|row| {
                    let json = row.payload_json.as_deref()?;
                    match serde_json::from_str::<evertrace_store::JournalPayload>(json).ok()? {
                        evertrace_store::JournalPayload::EvidenceSurfaceRecorded(surface) => {
                            Some(surface.protected_text)
                        }
                        _ => None,
                    }
                });
                let text = presentation_text(&receipt, fallback.as_deref());
                if window && !text.to_lowercase().contains(&input.to_lowercase()) {
                    continue;
                }
                seen_refs.insert(reference.clone());
                items.push(evidence_item(row, text, observation.content_trust));
            }
            if window && items.len() == 3 {
                truncated = true;
                break;
            }
        }
        if window && !input.trim().is_empty() && !trusted_repos.is_empty() {
            self.append_trusted_repo_passive_recall(
                &input,
                &trusted_repos,
                report,
                &mut seen_refs,
                &mut items,
                &mut next_refs,
            )
            .await?;
        }
        let mut result = passive_result(
            request_id,
            items,
            vec!["evidence_only_no_active_work_binding".into()],
        );
        result.truncated = truncated;
        result.next_refs = next_refs;
        if truncated {
            result
                .warnings
                .push("bounded_session_submission_window".into());
        }
        Ok(result)
    }

    async fn append_trusted_repo_passive_recall(
        &self,
        input: &str,
        trusted_repos: &std::collections::BTreeSet<evertrace_domain::ids::RepositoryId>,
        report: Option<&evertrace_codex::CodexCapabilities>,
        seen_refs: &mut std::collections::BTreeSet<String>,
        items: &mut Vec<McpServiceItem>,
        next_refs: &mut Vec<String>,
    ) -> Result<(), McpServiceError> {
        self.writer
            .sync_frontier()
            .await
            .map_err(|_| McpServiceError::Store)?;
        let search_snap = self
            .search_index
            .snapshot()
            .await
            .map_err(|_| McpServiceError::Store)?;
        let mut extra_hits = Vec::new();
        for repo_id in trusted_repos {
            for kind in ["procedure_revision", "semantic_digest"] {
                let filter = evertrace_store::SearchHardFilter {
                    repository_id: Some(repo_id.to_string()),
                    object_kind: Some(kind.into()),
                    ..Default::default()
                };
                if let Ok(rows) = search_snap.fts(input, &filter, 4).await {
                    extra_hits.extend(rows);
                }
            }
        }
        if extra_hits.is_empty() {
            return Ok(());
        }
        let full_snap = self
            .writer
            .project()
            .await
            .map_err(|_| McpServiceError::Store)?;
        let mut candidate_rows = Vec::new();
        for hit in &extra_hits {
            let Some(cid) = hit.candidate_id.as_deref() else {
                continue;
            };
            if !seen_refs.contains(cid)
                && let Ok(Some((row, true))) = select_object_row(&full_snap, cid)
            {
                candidate_rows.push((cid, hit.text.clone(), row));
            }
        }
        let row_refs = candidate_rows
            .iter()
            .map(|(_, _, r)| *r)
            .collect::<Vec<_>>();
        let repo_blocked = self
            .blocked_read_rows(report, &full_snap, &row_refs, None)
            .await?;
        let now = unix_time_us_for_mcp();
        for (cid, fts_text, row) in candidate_rows {
            if repo_blocked.contains(&row.row_id) || !seen_refs.insert(cid.to_owned()) {
                continue;
            }
            match row.object_kind.as_deref() {
                Some("procedure_revision") => {
                    let Some(JournalPayload::ProcedureRevisionRecorded(proc_rev)) = row
                        .payload_json
                        .as_deref()
                        .and_then(|v| serde_json::from_str::<JournalPayload>(v).ok())
                    else {
                        continue;
                    };
                    let repo_ok = match proc_rev.draft.scope {
                        evertrace_domain::procedure::ProcedureScope::Repository {
                            repository_id,
                        }
                        | evertrace_domain::procedure::ProcedureScope::Worktree {
                            repository_id,
                            ..
                        } => trusted_repos.contains(&repository_id),
                        evertrace_domain::procedure::ProcedureScope::Global => true,
                    };
                    let active = matches!(
                        row.publication_state.as_deref(),
                        Some("active_probationary" | "active_stable")
                    );
                    if !repo_ok || !active {
                        continue;
                    }
                    let d = &proc_rev.draft;
                    let summary = super::read::format_procedure_presentation(
                        Some(d),
                        Some(proc_rev.created_at_us),
                        "APPLY",
                        "passive_recall",
                        false,
                        false,
                        &d.actions.avoid,
                        &d.when.excludes,
                        &d.pitfalls,
                        Some(&d.actions),
                        Some(&d.done),
                    )
                    .ok()
                    .and_then(|v| serde_json::to_string(&v).ok())
                    .unwrap_or_else(|| format!("{} — {}", d.title, d.summary));
                    let mut proc_item = classify_object_row(row, Some(summary), true, now);
                    proc_item.partition = McpItemPartition::Procedure;
                    items.insert(0, proc_item);
                }
                Some("semantic_digest") => {
                    if let Some(digest) = semantic_digest(row)?
                        && let Some((repo_id, _)) = digest_repo_scope(&digest)
                        && trusted_repos.contains(&repo_id)
                    {
                        next_refs.push(cid.to_owned());
                        items.push(classify_object_row(row, Some(fts_text), true, now));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(super) async fn passive_work_read(
        &self,
        request_id: RequestId,
        action: McpServiceAction,
        binding: McpResolvedScope,
        snapshot: ProjectionSnapshot,
        input: String,
        refs: Vec<String>,
    ) -> Result<McpServiceResult, McpServiceError> {
        let Some(session) = verified_session(&binding) else {
            return Ok(scope_unresolved(request_id));
        };
        let mut trust_budget = crate::repository::SESSION_ROOT_PROBE_BUDGET;
        if !matches!(action, McpServiceAction::Search | McpServiceAction::Get) || input == "@due" {
            return Ok(scope_unresolved(request_id));
        }
        let view = WorkIdentityCurrentView::from_snapshot(&snapshot)
            .map_err(|_| McpServiceError::Store)?;
        let requested = if action == McpServiceAction::Get
            || input.parse::<TaskId>().is_ok()
            || input.parse::<WorkstreamId>().is_ok()
        {
            vec![input.clone()]
        } else {
            refs
        };
        let mut items = vec![];
        let report = match &self.session_report {
            Some(report) => report.read().await.clone(),
            None => None,
        };
        if requested.is_empty() {
            return Ok(scope_unresolved(request_id));
        }
        let selected = requested
            .iter()
            .take(3)
            .filter_map(|reference| {
                select_object_row(&snapshot, reference)
                    .ok()
                    .flatten()
                    .map(|(row, _)| row)
            })
            .collect::<Vec<_>>();
        let blocked = self
            .blocked_read_rows(
                binding.repository_report.as_deref().or(report.as_ref()),
                &snapshot,
                &selected,
                None,
            )
            .await
            .map_err(|_| McpServiceError::Store)?;
        for reference in requested.iter().take(3) {
            let Some((row, true)) = select_object_row(&snapshot, reference).ok().flatten() else {
                continue;
            };
            if blocked.contains(&row.row_id) {
                continue;
            }
            let task = reference
                .parse::<TaskId>()
                .ok()
                .and_then(|id| view.tasks.get(&id))
                .or_else(|| {
                    reference
                        .parse::<WorkstreamId>()
                        .ok()
                        .and_then(|id| view.workstreams.get(&id))
                        .and_then(|stream| view.tasks.get(&stream.task_id))
                });
            if let Some(task) = task {
                if !work_visible(&snapshot, &binding, task, &mut trust_budget)? {
                    continue;
                }
                if let Some(stream) = reference
                    .parse::<WorkstreamId>()
                    .ok()
                    .and_then(|id| view.workstreams.get(&id))
                    && let Some(repository) = stream.repository_instance_id
                    && !repository_visible(
                        &snapshot,
                        &binding,
                        repository,
                        &stream.worktree_instance_ids,
                        &mut trust_budget,
                    )?
                {
                    continue;
                }
                let stream = reference
                    .parse::<WorkstreamId>()
                    .ok()
                    .and_then(|id| view.workstreams.get(&id));
                let detail = serde_json::json!({
                    "canonical_goal": task.canonical_goal,
                    "identity_confidence": task.identity_confidence,
                    "source_refs": task.request_root_refs,
                    "workstream_goal": stream.map(|value| &value.workstream_goal),
                    "phase": stream.map(|value| &value.phase_contract),
                    "acceptance": stream.map(|value| &value.acceptance_boundary),
                });
                items.push(evidence_item(
                    row,
                    serde_json::to_string(&detail).map_err(|_| McpServiceError::Store)?,
                    ContentTrust::AgentClaim,
                ));
            } else if let Some(digest) = semantic_digest(row)? {
                if let Some((repo_id, wt_id)) = digest_repo_scope(&digest)
                    && repository_visible(
                        &snapshot,
                        &binding,
                        repo_id,
                        wt_id.as_slice(),
                        &mut trust_budget,
                    )?
                {
                    let (formatted, _) =
                        format_semantic_digest_for_mcp(&digest, MCP_DIGEST_GET_MAX_BYTES);
                    items.push(classify_object_row(
                        row,
                        Some(formatted),
                        true,
                        unix_time_us_for_mcp(),
                    ));
                }
            } else if let Some((receipt, observation)) = source_pair(&snapshot, reference)?
                && (submitted(&receipt, &observation, session)
                    || archived_claim(&receipt, &observation, session))
            {
                if let Some(repository) = receipt.repository_instance_id
                    && !repository_visible(
                        &snapshot,
                        &binding,
                        repository,
                        receipt.worktree_instance_id.as_slice(),
                        &mut trust_budget,
                    )?
                {
                    continue;
                }
                let fallback = snapshot
                    .row(&format!(
                        "projection:evidence_surface:{}",
                        receipt.source_observation_id
                    ))
                    .and_then(|surface_row| surface_row.payload_json.as_deref())
                    .and_then(
                        |json| match serde_json::from_str::<evertrace_store::JournalPayload>(json)
                            .ok()?
                        {
                            evertrace_store::JournalPayload::EvidenceSurfaceRecorded(surface) => {
                                Some(surface.protected_text)
                            }
                            _ => None,
                        },
                    );
                items.push(evidence_item(
                    row,
                    presentation_text(&receipt, fallback.as_deref()),
                    observation.content_trust,
                ));
            }
        }
        Ok(passive_result(
            request_id,
            items,
            vec!["evidence_only_no_active_work_binding".into()],
        ))
    }
}

pub(super) fn semantic_digest(
    row: &ObjectRow,
) -> Result<Option<Box<evertrace_domain::semantic::SemanticDigest>>, McpServiceError> {
    if row.object_kind.as_deref() != Some("semantic_digest") {
        return Ok(None);
    }
    let JournalPayload::SemanticDigestRecorded(digest) =
        serde_json::from_str(row.payload_json.as_deref().ok_or(McpServiceError::Store)?)
            .map_err(|_| McpServiceError::Store)?
    else {
        return Err(McpServiceError::Store);
    };
    digest.validate().map_err(|_| McpServiceError::Store)?;
    Ok(Some(digest))
}

fn digest_repo_scope(
    digest: &evertrace_domain::semantic::SemanticDigest,
) -> Option<(
    evertrace_domain::ids::RepositoryId,
    Option<evertrace_domain::ids::WorktreeId>,
)> {
    if let Some(src) = digest.source_target.as_ref() {
        return Some((src.repository_id, Some(src.worktree_id)));
    }
    digest
        .repository_id
        .map(|repo_id| (repo_id, digest.worktree_id))
}

fn presentation_text(
    receipt: &evertrace_domain::evidence::SourceReceipt,
    fallback_surface_text: Option<&str>,
) -> String {
    use evertrace_domain::evidence::ProtectedPresentation;
    let presentation = receipt
        .protected_presentation
        .clone()
        .or_else(|| {
            fallback_surface_text.map(|text| ProtectedPresentation::Inline {
                text: text.to_owned(),
            })
        })
        .map(|value| match value {
            ProtectedPresentation::Inline { mut text } if text.len() > 65_536 => {
                let mut end = 65_536;
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                text.truncate(end);
                ProtectedPresentation::Preview { text }
            }
            value => value,
        });
    serde_json::to_string(&serde_json::json!({
        "protected_presentation":presentation, "protected_length":receipt.protected_length, "cas_ref":receipt.cas_ref,
    })).unwrap_or_default()
}

fn evidence_item(row: &ObjectRow, text: String, trust: ContentTrust) -> McpServiceItem {
    McpServiceItem {
        partition: McpItemPartition::Evidence,
        kind: row.object_kind.clone().unwrap_or_default(),
        object_ref: row.object_id.clone(),
        object_revision_ref: row.current_revision_id.clone(),
        source_revision_ref: None,
        scope: Some("explicit_evidence_only".into()),
        applicability: None,
        authority: Some("none".into()),
        content_trust: trust,
        capture_completeness: Some("partial".into()),
        instruction_authority: InstructionAuthority::None,
        text: Some(text),
    }
}
