use std::{collections::BTreeSet, path::Path};

use evertrace_capture::{DeviceKeyStore, RuntimeSnapshot};
use evertrace_domain::{
    config::{GlobalPromotionConfig, PromotionLevel},
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceByteRange,
        EvidenceSourceKind, HostCorrelationEvidence, IdentityStrength, ObservationRole,
        SourceArchiveMode, SourceInstanceId, SourceObservation, SourceReceipt,
        SourceRecordIdentity, SourceRevision, SourceRevisionMode, SourceRole, payload_fingerprint,
        source_observation_id, source_receipt_id,
    },
    ids::{
        CaptureReceiptId, CommandId, ExecutionLaneId, RepositoryId, RequestId, TaskId,
        WorkstreamId, WorktreeId,
    },
    procedure::{
        ProcedureActions, ProcedureDone, ProcedureDraft, ProcedureKind, ProcedureScope,
        ProcedureWhen,
    },
    repository::{
        FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation,
        RepositoryInstance, WorktreeInstance, WorktreeKind, WorktreeLifecycle,
    },
    revision::RevisionId,
    semantic::{
        ApplicabilityExpr, AtomDraft, AtomKind, AtomProposalPayload, AtomProvenance, AtomScope,
        AtomValue, ConstraintExpr, ConstraintField, ConstraintValue, CoreMembershipProposalPayload,
        CoreScopeIdentity, EpistemicStatus, ProcedureProposalPayload, ProposalCreatedBy,
        ProposalEligibility, ProposalOperation, ProposalPayload, ProposalStatus,
        ProposalTargetKind, ProposalWaitingOn, SemanticQualifier, ValidityInterval,
        WebAcceptanceIntent, WebAtomEdit,
    },
    work::{
        AdmissionFailureObservability, CaptureResolverInput, CoverageLevel, InterruptionReason,
        LivenessState, PhaseContract, PhaseKind, ResumeStateAssessment, StrategyContract, Task,
        TaskIdentityConfidence, TaskLifecycle, TaskScopeMembership, TerminalKind, Workstream,
        WorkstreamStatus, resolve_capture,
    },
};
use evertrace_engine::{
    HumanGovernanceService, open_writer,
    semantic::{
        ProposalCommandContext, ProposalResolution, RevisionProposalService, SubmitProposalRequest,
    },
    spawn_writer,
    work::attempt::{create_resume_attempt, new_attempt},
};
use evertrace_store::{
    AttemptCurrentView, DirtyTarget, DirtyTargetKind, JournalCommand, JournalEventDraft,
    JournalPayload, SemanticCurrentView, SourceIngestWatermark, SourceKind,
};
use tempfile::TempDir;

const CONFIG: [u8; 32] = [31; 32];

fn runtime_snapshot(root: &Path) -> RuntimeSnapshot {
    evertrace_testkit::harness::runtime_snapshot(root, CONFIG)
}

fn interrupted_capture_pair(
    lane_id: ExecutionLaneId,
) -> (
    evertrace_domain::work::ExecutionLane,
    evertrace_domain::work::CaptureReceipt,
) {
    resolve_capture(CaptureResolverInput {
        execution_lane_id: lane_id,
        capture_receipt_revision_id: CaptureReceiptId::new_v7(),
        previous_lane: None,
        previous_receipt: None,
        host_session_id: "session-s31-mark-new".into(),
        agent_id: "agent-s31-mark-new".into(),
        host_lane_key: "lane-s31-mark-new".into(),
        incarnation_ref: "incarnation-s31-mark-new".into(),
        parent_lane_id: None,
        parent_host_lane_key: None,
        spawn_event_ref: Some("spawn-s31-mark-new".into()),
        terminal_event_ref: Some("terminal-s31-mark-new".into()),
        terminal_kind: Some(TerminalKind::Cancelled),
        host_final_return: false,
        parent_session_end_seen: false,
        liveness_state: LivenessState::Absent,
        liveness_probe_refs: vec!["liveness-s31-mark-new".into()],
        all_sources_closed: false,
        source_closed_refs: Vec::new(),
        source_close_watermark_refs: Vec::new(),
        source_close_reconciliation_refs: Vec::new(),
        source_reconciliation_complete: false,
        adapter_manifest_ids: vec!["manifest-s31-mark-new".into()],
        eligible_event_manifest_refs: vec!["eligible-s31-mark-new".into()],
        source_revision_refs: Vec::new(),
        manifest_coverage: vec![CoverageLevel::Full],
        required_for_full: BTreeSet::new(),
        observed_capabilities: BTreeSet::new(),
        admission_failure_observability: AdmissionFailureObservability::Complete,
        independent_reconciliation: false,
        admission_failure_evidence_refs: Vec::new(),
        identity_strength: IdentityStrength::StableNative,
        child_session_id: Some("child-s31-mark-new".into()),
        first_sequence: None,
        last_sequence: None,
        sequence_gaps: Vec::new(),
        capture_gap_marker_refs: Vec::new(),
        unresolved_gap_marker_refs: Vec::new(),
        capture_outage_interval_refs: Vec::new(),
        unresolved_outage_interval_refs: Vec::new(),
        tool_calls_seen: Vec::new(),
        tool_results_seen: Vec::new(),
        unmatched_tool_call_ids: Vec::new(),
        unmatched_tool_result_ids: Vec::new(),
        payload_truncations: Vec::new(),
        redaction_refs: Vec::new(),
        corrupt_payload_refs: Vec::new(),
        unavailable_payload_refs: Vec::new(),
        unsupported_record_types: Vec::new(),
        causal_race: false,
        ordering_best_effort: false,
        reasoning_visibility: Vec::new(),
        import_watermark: 1,
        delegated_goal_ref: Some("goal-s31-mark-new".into()),
        delegated_target_refs: vec!["target-s31-mark-new".into()],
        delegated_acceptance_refs: vec!["accept-s31-mark-new".into()],
        operation_ids: Vec::new(),
        correction_reason: None,
    })
    .unwrap()
}

fn mark_new_strategy() -> StrategyContract {
    StrategyContract {
        hypothesis: "resume from interrupted source with unknown state".into(),
        intervention: "start a clean attempt".into(),
        intervention_family: "typed-attempt".into(),
        search_policy_ref: Some("policy:bounded".into()),
        objective_ref: Some("objective:correctness".into()),
        expected_effect: "preserve source and create one clean child".into(),
        target_refs: vec!["target:attempt".into()],
        acceptance_boundary_ref: "acceptance:human-mark-new".into(),
    }
}

fn source(
    label: &str,
    task_id: TaskId,
    repository_id: RepositoryId,
) -> (SourceReceipt, SourceObservation) {
    let instance = SourceInstanceId::parse(format!("source-{label}")).unwrap();
    let revision = SourceRevision::parse("revision-1").unwrap();
    let record = SourceRecordIdentity::parse(format!("record-{label}")).unwrap();
    let observation_id = source_observation_id(&instance, &revision, &record).unwrap();
    let receipt_id = source_receipt_id(&instance, &revision, &record).unwrap();
    let fingerprint = evertrace_domain::evidence::hex(
        &payload_fingerprint(1, b"reviewed evidence", None).unwrap(),
    );
    let receipt = SourceReceipt {
        protected_presentation: None,
        source_receipt_id: receipt_id,
        source_observation_id: observation_id,
        source_instance_id: instance.clone(),
        source_kind: EvidenceSourceKind::CodexSessionJsonl,
        identity_domain: "codex-session-v1".into(),
        source_ref: format!("source-ref-{label}"),
        source_session_ref: format!("session-{label}"),
        source_revision: revision.clone(),
        source_record_identity: record.clone(),
        identity_strength: IdentityStrength::StableNative,
        source_sequence: 1,
        source_sequence_origin: None,
        task_id: Some(task_id),
        repository_instance_id: Some(repository_id),
        worktree_instance_id: None,
        source_byte_range: None,
        spool_byte_range: EvidenceByteRange { start: 1, end: 2 },
        source_revision_mode: SourceRevisionMode::Append,
        previous_source_revision: None,
        close_watermark: Some(1),
        observation_role: ObservationRole::Message,
        unsupported_record_classification: None,
        capture_completeness: CaptureCompleteness::Complete,
        archive_mode: SourceArchiveMode::Exact,
        cas_ref: fingerprint.clone(),
        protected_length: 17,
        original_length: 17,
        protected_secret_digest: None,
        redaction_spans: Vec::new(),
        adapter_revision: 1,
        adapter_manifest_ref: "adapter-s31".into(),
        eligible_event_manifest_ref: "eligible-s31".into(),
        parser_revision: 1,
        canonicalization_revision: 1,
        detector_revision: 1,
        redaction_revision: 1,
        protection_key_generation: 1,
        event_time_us: 1,
        event_time_provenance: None,
        recorded_at_us: 1,
        lifecycle: None,
    };
    let observation = SourceObservation {
        source_local_evidence: None,
        source_observation_id: observation_id,
        source_instance_id: instance,
        source_revision: revision,
        source_record_identity: record,
        observation_role: ObservationRole::Message,
        identity_strength: IdentityStrength::StableNative,
        payload_fingerprint: fingerprint,
        source_receipt_ref: receipt_id,
        source_role: SourceRole::User,
        content_trust: ContentTrust::UserStatement,
        capture_completeness: CaptureCompleteness::Complete,
        adapter_revision: 1,
        parser_revision: 1,
        canonicalization_revision: 1,
        detector_revision: 1,
        redaction_revision: 1,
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
            adapter_manifest_ref: "adapter-s31".into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
    };
    (receipt, observation)
}

fn proposal_context(at: i64) -> ProposalCommandContext {
    ProposalCommandContext {
        command_id: CommandId::new_v7(),
        occurred_at_us: at,
        effective_config_hash: CONFIG,
        algorithm_revision: "s31-test-v1".into(),
    }
}

fn atom_draft(
    repository_id: RepositoryId,
    receipt: &SourceReceipt,
    observation: &SourceObservation,
) -> AtomDraft {
    AtomDraft {
        kind: AtomKind::Constraint,
        epistemic_status: EpistemicStatus::NotApplicable,
        value: AtomValue {
            text: "preserve reviewed evidence".into(),
            subject: "evidence".into(),
            predicate: "preserve".into(),
            object: Some("reviewed".into()),
            qualifiers: vec![SemanticQualifier {
                name: "scope".into(),
                value: "repository".into(),
            }],
            critical_revision_refs: Vec::new(),
        },
        scope: AtomScope::Repository {
            repository_instance_id: repository_id,
        },
        applicability_expr: ApplicabilityExpr::Always,
        future_cue_lifecycle_exprs: None,
        validity_interval: ValidityInterval {
            valid_from_us: 1,
            valid_until_us: None,
        },
        provenance: vec![AtomProvenance::AgentClaimed],
        source_observation_refs: vec![observation.source_observation_id],
        evidence_refs: vec![receipt.source_receipt_id.to_string()],
        supersedes_revision_refs: Vec::new(),
        supports_revision_refs: Vec::new(),
        contradicts_revision_refs: Vec::new(),
    }
}

fn procedure_draft(repository_id: RepositoryId, evidence: String) -> ProcedureDraft {
    ProcedureDraft {
        scope: ProcedureScope::Repository { repository_id },
        title: "Verify reviewed repository evidence".into(),
        summary: "Use the objective verifier before publishing".into(),
        kind: ProcedureKind::Diagnostic,
        when: ProcedureWhen {
            goals: vec!["release".into()],
            targets: vec!["artifact".into()],
            signals: vec!["verification requested".into()],
            stage: "verify".into(),
            requires: vec!["objective verifier".into()],
            excludes: vec!["already verified".into()],
        },
        condition_ir_version: 1,
        applicability_expr: ConstraintExpr::Eq {
            field: ConstraintField::Phase,
            value: ConstraintValue::Text("verify".into()),
        },
        avoid_expr: ConstraintExpr::Eq {
            field: ConstraintField::VerifierState,
            value: ConstraintValue::Text("passed".into()),
        },
        completion_expr: ConstraintExpr::Eq {
            field: ConstraintField::ArtifactKind,
            value: ConstraintValue::Text("release".into()),
        },
        stage_alignment: None,
        actions: ProcedureActions {
            stages: vec!["run the verifier".into()],
            branches: Vec::new(),
            avoid: vec!["do not publish early".into()],
        },
        done: ProcedureDone {
            success: vec!["verifier passes".into()],
            abort: vec!["stop on mismatch".into()],
            verify: vec!["record verifier result".into()],
        },
        pitfalls: vec!["stale artifacts".into()],
        evidence_refs: vec![evidence],
        support_revision_refs: Vec::new(),
    }
}

#[tokio::test]
async fn mark_new_attempt_creates_one_unknown_child_and_replays_after_reopen() {
    let root = TempDir::new().unwrap();
    let store = root.path().join("store");
    let writer = open_writer(&store).await.unwrap();
    let (handle, writer_task) = spawn_writer(writer, 8).unwrap();
    let task_id = TaskId::new_v7();
    let task = Task {
        task_id,
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        request_root_refs: vec!["request:s31-mark-new".into()],
        canonical_goal: "represent a human-marked unknown resume".into(),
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
    let lane_id = ExecutionLaneId::new_v7();
    let (lane, capture_receipt) = interrupted_capture_pair(lane_id);
    let workstream_id = WorkstreamId::new_v7();
    let workstream = Workstream {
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
        root_goal: "resolve interrupted execution honestly".into(),
        workstream_goal: "create one clean unknown child".into(),
        target_family: "attempt".into(),
        hypothesis_or_failure_family: "unknown resume state".into(),
        acceptance_boundary: "human mark-new decision".into(),
        phase_contract: PhaseContract {
            local_goal: "record unknown child".into(),
            phase_kind: PhaseKind::Implement,
            phase_label: "s31-mark-new".into(),
            primary_targets: vec!["attempt".into()],
            entry_conditions: vec!["source interrupted".into()],
            acceptance_boundary: "one manual child".into(),
            expected_state_transition: "new proposed attempt".into(),
        },
        active_episode_id: None,
        execution_lane_ids: vec![lane_id],
        source_watermark: 1,
    };
    let mut source_attempt = new_attempt(
        task_id,
        workstream_id,
        None,
        Vec::new(),
        vec![lane_id],
        mark_new_strategy(),
        1,
    )
    .unwrap();
    source_attempt.execution_status = evertrace_domain::work::AttemptExecutionStatus::Interrupted;
    source_attempt.interruption_refs = vec!["interrupt:s31-mark-new".into()];
    source_attempt.interruption_reason = Some(InterruptionReason::Cancelled);
    source_attempt.validate().unwrap();
    let initial = JournalCommand::new(
        CommandId::new_v7(),
        [
            JournalPayload::TaskRecorded(Box::new(task)),
            JournalPayload::WorkstreamRecorded(Box::new(workstream)),
            JournalPayload::ExecutionLaneRecorded(Box::new(lane)),
            JournalPayload::CaptureReceiptRecorded(Box::new(capture_receipt)),
            JournalPayload::AttemptRecorded(Box::new(source_attempt.clone())),
        ]
        .into_iter()
        .map(|payload| JournalEventDraft::runtime(1, CONFIG, "s31-test-v1", payload))
        .collect(),
    )
    .unwrap();
    handle.commit(initial, 1).await.unwrap();
    let service = HumanGovernanceService::new(handle.clone(), CONFIG);
    let action_frontier = handle.project().await.unwrap().frontier;
    assert!(
        service
            .web_mark_new_attempt_available(action_frontier, source_attempt.revision_id)
            .await
            .unwrap()
    );
    let mut forged_child = new_attempt(
        task_id,
        workstream_id,
        None,
        Vec::new(),
        Vec::new(),
        source_attempt.strategy_contract.clone(),
        action_frontier,
    )
    .unwrap();
    forged_child.resume_event_refs = vec![source_attempt.revision_id.to_string()];
    let mut forged_child = create_resume_attempt(
        forged_child,
        &source_attempt,
        ResumeStateAssessment::Unknown,
    )
    .unwrap();
    forged_child.source_watermark += 1;
    let mut forged_event = JournalEventDraft::runtime(
        2,
        CONFIG,
        "s31-test-v1",
        JournalPayload::AttemptRecorded(Box::new(forged_child)),
    );
    forged_event.source_kind = SourceKind::Manual;
    assert!(
        handle
            .commit(
                JournalCommand::new(CommandId::new_v7(), vec![forged_event]).unwrap(),
                2,
            )
            .await
            .is_err()
    );
    assert_eq!(handle.project().await.unwrap().frontier, action_frontier);

    let request_id = RequestId::new_v7();
    let evertrace_engine::HumanActionOutcome::Applied {
        current_revision_ref,
        audit_event_ref,
    } = service
        .submit_web_mark_new_attempt(request_id, action_frontier, source_attempt.revision_id)
        .await
        .unwrap()
    else {
        panic!("mark-new must apply one child")
    };
    let child_revision_id = current_revision_ref.parse::<RevisionId>().unwrap();
    let snapshot = handle.project().await.unwrap();
    let after_frontier = snapshot.frontier;
    let view = AttemptCurrentView::from_snapshot(&snapshot).unwrap();
    let child = view
        .attempts
        .values()
        .find(|attempt| attempt.revision_id == child_revision_id)
        .unwrap();
    assert_eq!(
        child.resumes_from_attempt_id,
        Some(source_attempt.attempt_id)
    );
    assert_eq!(
        child.resume_state_assessment,
        Some(ResumeStateAssessment::Unknown)
    );
    assert_eq!(
        child.resume_event_refs,
        vec![source_attempt.revision_id.to_string()]
    );
    assert_eq!(
        child.execution_status,
        evertrace_domain::work::AttemptExecutionStatus::Proposed
    );
    assert!(child.execution_lane_ids.is_empty());
    assert!(child.interruption_refs.is_empty());
    assert_eq!(view.attempts[&source_attempt.attempt_id], source_attempt);
    assert!(
        !service
            .web_mark_new_attempt_available(after_frontier, source_attempt.revision_id)
            .await
            .unwrap()
    );
    assert_eq!(
        service
            .submit_web_mark_new_attempt(request_id, action_frontier, source_attempt.revision_id)
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied {
            current_revision_ref: child_revision_id.to_string(),
            audit_event_ref: audit_event_ref.clone(),
        }
    );
    assert_eq!(
        service
            .submit_web_mark_new_attempt(
                RequestId::new_v7(),
                after_frontier,
                source_attempt.revision_id,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::NoDelta {
            current_revision_ref: child_revision_id.to_string(),
        }
    );
    assert!(matches!(
        service
            .submit_web_mark_new_attempt(
                RequestId::new_v7(),
                action_frontier,
                source_attempt.revision_id,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Conflict { .. }
    ));
    assert!(matches!(
        service
            .submit_web_mark_new_attempt(RequestId::new_v7(), after_frontier, child_revision_id)
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Unavailable { .. }
    ));
    assert_eq!(handle.project().await.unwrap().frontier, after_frontier);

    let mut system_child = new_attempt(
        task_id,
        workstream_id,
        None,
        Vec::new(),
        Vec::new(),
        source_attempt.strategy_contract.clone(),
        after_frontier,
    )
    .unwrap();
    system_child.resume_event_refs = vec![source_attempt.revision_id.to_string()];
    let system_child = create_resume_attempt(
        system_child,
        &source_attempt,
        ResumeStateAssessment::Unknown,
    )
    .unwrap();
    let system_child_revision_id = system_child.revision_id;
    let selected_child_revision_id = if child.attempt_id < system_child.attempt_id {
        child_revision_id
    } else {
        system_child_revision_id
    };
    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    3,
                    CONFIG,
                    "s31-test-v1",
                    JournalPayload::AttemptRecorded(Box::new(system_child)),
                )],
            )
            .unwrap(),
            3,
        )
        .await
        .unwrap();
    let multiple_children_frontier = handle.project().await.unwrap().frontier;
    assert_eq!(
        service
            .submit_web_mark_new_attempt(
                RequestId::new_v7(),
                multiple_children_frontier,
                source_attempt.revision_id,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::NoDelta {
            current_revision_ref: selected_child_revision_id.to_string(),
        }
    );
    assert_eq!(
        handle.project().await.unwrap().frontier,
        multiple_children_frontier
    );

    handle.shutdown().await.unwrap();
    writer_task.await.unwrap().unwrap();
    let reopened = open_writer(&store).await.unwrap();
    let persisted_objects = reopened.project().await.unwrap();
    let replayed_objects = reopened.full_projection().await.unwrap();
    assert_eq!(persisted_objects, replayed_objects);
    let expected_l0002 = evertrace_store::derive_l0002_projections(&replayed_objects).unwrap();
    assert_eq!(
        reopened.relation_rows().await.unwrap(),
        expected_l0002.relations
    );
    assert_eq!(reopened.search_rows().await.unwrap(), expected_l0002.search);
    let (reopened_handle, reopened_task) = spawn_writer(reopened, 8).unwrap();
    let reopened_service = HumanGovernanceService::new(reopened_handle.clone(), CONFIG);
    assert_eq!(
        reopened_service
            .reviewed_web_mark_new_attempt_outcome(
                request_id,
                action_frontier,
                source_attempt.revision_id,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied {
            current_revision_ref: child_revision_id.to_string(),
            audit_event_ref,
        }
    );
    assert_eq!(
        reopened_handle.project().await.unwrap().frontier,
        multiple_children_frontier
    );
    let export_service = HumanGovernanceService::with_acceptance(
        reopened_handle.clone(),
        CONFIG,
        runtime_snapshot(root.path()),
        GlobalPromotionConfig {
            atom: PromotionLevel::Manual,
            procedure: PromotionLevel::Manual,
            core_membership: PromotionLevel::Manual,
        },
    );
    let mut revision = source_attempt.clone();
    let mut displayed = None;
    for generation in 2..=3 {
        revision.predecessor_revision_id = Some(revision.revision_id);
        revision.revision_id = RevisionId::new_v7();
        revision.revision_generation = generation;
        revision.source_watermark += 1;
        let command = JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                10 + generation as i64,
                CONFIG,
                "s31-test-v1",
                JournalPayload::AttemptRecorded(Box::new(revision.clone())),
            )],
        )
        .unwrap();
        reopened_handle
            .commit(command, 10 + generation as i64)
            .await
            .unwrap();
        if let Some(selection) = displayed.take() {
            let stale = export_service.export(vec![selection]).await;
            assert_eq!(
                stale.status,
                evertrace_engine::HumanExportStatus::Conflict,
                "{stale:?}"
            );
            assert!(stale.path.is_none());
        }
        let selection = evertrace_engine::HumanExportSelection {
            object_ref: revision.attempt_id.to_string(),
            expected_revision_ref: Some(revision.revision_id.to_string()),
        };
        let exported = export_service.export(vec![selection.clone()]).await;
        assert_eq!(
            exported.status,
            evertrace_engine::HumanExportStatus::Published,
            "{exported:?}"
        );
        let body = std::fs::read_to_string(
            std::path::Path::new(exported.path.as_ref().unwrap()).join("01-object.md"),
        )
        .unwrap();
        assert!(body.contains(&revision.revision_id.to_string()));
        let stale = export_service
            .export(vec![evertrace_engine::HumanExportSelection {
                object_ref: source_attempt.revision_id.to_string(),
                expected_revision_ref: None,
            }])
            .await;
        assert_eq!(
            stale.status,
            evertrace_engine::HumanExportStatus::Conflict,
            "{stale:?}"
        );
        assert!(stale.path.is_none());
        displayed = Some(selection);
    }
    reopened_handle.shutdown().await.unwrap();
    reopened_task.await.unwrap().unwrap();
}

async fn protected_archive_export(
    root: &Path,
    transcript: &Path,
    report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::CodexCapabilities>>>,
    session: &str,
) {
    let import_data = root.join("export-import");
    std::fs::create_dir(&import_data).unwrap();
    std::fs::set_permissions(
        &import_data,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let import_runtime = runtime_snapshot(&import_data);
    DeviceKeyStore::new(import_runtime.device_key_dir.clone())
        .load_or_create()
        .unwrap();
    let cold = import_runtime.clone();
    tokio::task::spawn_blocking(move || {
        drop(evertrace_capture::CaptureRuntime::open(cold).unwrap())
    })
    .await
    .unwrap();
    let writer = tokio::spawn(async move { open_writer(&import_data).await.unwrap() })
        .await
        .unwrap();
    let (import_handle, import_task) = spawn_writer(writer, 8).unwrap();
    let import_service = HumanGovernanceService::with_acceptance(
        import_handle.clone(),
        CONFIG,
        import_runtime.clone(),
        GlobalPromotionConfig::default(),
    )
    .with_session_report(report.clone());
    use evertrace_domain::query::{
        ExactRecordQuery, ExactRecordRef, ExactSourceTextQuery, ExactUtf8Range,
        HumanContentState as ReadState, HumanRevisionRef, MetadataReadOutcome, SourceTextField,
    };
    let record_cas = import_runtime.cas_dir.clone();
    let read_record = |stable_key: String, revision_ref: String| {
        let writer = import_handle.clone();
        let report = report.clone();
        let cas_dir = record_cas.clone();
        async move {
            let MetadataReadOutcome::Page(page) =
                evertrace_engine::EngineService::read_exact_record(
                    writer,
                    Box::new(ExactRecordQuery {
                        reference: ExactRecordRef {
                            stable_key,
                            revision_ref: Some(revision_ref),
                        },
                        field: None,
                        range: None,
                        expected_data_identity: None,
                        expected_selection: None,
                    }),
                    CONFIG,
                    report,
                    cas_dir,
                )
                .await
                .unwrap()
            else {
                panic!("exact source record")
            };
            *page
        }
    };
    let preview_cas = import_runtime.cas_dir.clone();
    let read_preview = |stable_key: String, revision_ref: String| {
        let writer = import_handle.clone();
        let report = report.clone();
        let cas = preview_cas.clone();
        async move {
            let MetadataReadOutcome::Page(page) =
                evertrace_engine::EngineService::read_exact_source(
                    writer,
                    Box::new(ExactSourceTextQuery {
                        reference: HumanRevisionRef {
                            stable_key,
                            revision_ref,
                        },
                        field: SourceTextField::Presentation,
                        range: Some(ExactUtf8Range {
                            offset: 0,
                            length: 8192,
                        }),
                        expected_data_identity: None,
                        expected_source: None,
                    }),
                    CONFIG,
                    report,
                    cas,
                )
                .await
                .unwrap()
            else {
                panic!("exact source presentation")
            };
            *page
        }
    };
    let catalog =
        evertrace_engine::session_import::SessionCatalogService::new(import_handle.clone(), CONFIG);
    catalog
        .refresh(report.read().await.as_ref().unwrap())
        .await
        .unwrap();
    let source = evertrace_store::SessionImportCurrentView::from_snapshot(
        &import_handle.project().await.unwrap(),
    )
    .unwrap()
    .sessions
    .into_values()
    .next()
    .unwrap()
    .source_key();
    let admin = evertrace_engine::session_import::SessionImportAdminService::new(
        import_handle.clone(),
        report.clone(),
        CONFIG,
    );
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                session,
                evertrace_engine::session_import::SessionImportAdminAction::QueueImport,
                100
            )
            .await
            .unwrap(),
        evertrace_engine::session_import::SessionImportAdminOutcome::Queued
    );
    let worker = evertrace_engine::SessionImportWorker::new(
        import_handle.clone(),
        import_runtime,
        report.clone(),
    )
    .unwrap();
    for _ in 0..8 {
        let progress = worker
            .process_checkpoint(
                &source,
                evertrace_engine::SessionImportBudget {
                    max_bytes: 256 * 1024,
                    max_records: 16,
                    max_work_time: std::time::Duration::from_millis(250),
                },
            )
            .await
            .unwrap();
        if progress.completed {
            break;
        }
    }
    let imported = import_handle.project().await.unwrap();
    let archived = imported.data_rows().find(|row| {
        row.object_kind.as_deref() == Some("source_receipt") && row.payload_json.as_deref().is_some_and(|json| {
            matches!(serde_json::from_str::<JournalPayload>(json), Ok(JournalPayload::SourceReceiptRecorded(receipt))
                if evertrace_store::is_session_import_source(receipt.source_instance_id.as_str())
                    && receipt.observation_role == evertrace_domain::evidence::ObservationRole::Message)
        })
    }).unwrap();
    let selection = vec![evertrace_engine::HumanExportSelection {
        object_ref: archived.row_id.clone(),
        expected_revision_ref: archived.current_revision_id.clone(),
    }];
    let JournalPayload::SourceReceiptRecorded(receipt) =
        serde_json::from_str(archived.payload_json.as_deref().unwrap()).unwrap()
    else {
        panic!("receipt")
    };
    let live_export = import_service.export(selection.clone()).await;
    assert_eq!(
        live_export.status,
        evertrace_engine::HumanExportStatus::Published,
        "{live_export:?}"
    );
    std::fs::remove_file(transcript).unwrap();
    let capture_frontier = imported.frontier;
    let mut data_identity = None;
    let mut after = None;
    let mut checked_count = 0usize;
    loop {
        let evertrace_domain::query::MetadataReadOutcome::Page(arch_batch) =
            evertrace_engine::EngineService::read_metadata_batch(
                import_handle.clone(),
                Box::new(evertrace_domain::query::MetadataBatchQuery {
                    expected_frontier: Some(capture_frontier),
                    expected_data_identity: data_identity,
                    items: vec![evertrace_domain::query::MetadataReadQuery::Archive {
                        query: evertrace_domain::source::SourceArchiveQuery::Records {
                            source_instance_id: receipt.source_instance_id.as_str().into(),
                            source_revision: receipt.source_revision.clone(),
                            from_sequence: None,
                            until_sequence: None,
                        },
                        after: after.clone(),
                        limit: 8,
                    }],
                }),
                CONFIG,
                &Default::default(),
                report.clone(),
            )
            .await
            .unwrap()
        else {
            panic!("archive batch")
        };
        data_identity = Some(arch_batch.state.data_identity);
        let evertrace_domain::query::MetadataReadPage::Archive { page } = &arch_batch.items[0]
        else {
            panic!("archive page")
        };
        let evertrace_domain::source::SourceArchiveMetadataEntries::Records { records } =
            &page.entries
        else {
            panic!("archive records")
        };
        checked_count += records.len();
        after = page.next.clone();
        for entry in records {
            let stable_key = entry.stable_key.clone();
            let revision_ref = entry.observation_id.to_string();
            let selected = imported.row(&stable_key).unwrap();
            let JournalPayload::SourceObservationRecorded(observation) =
                serde_json::from_str(selected.payload_json.as_deref().unwrap()).unwrap()
            else {
                panic!("observation")
            };
            let receipt_row = imported
                .row(&format!(
                    "object:evidence:source_receipt:{}",
                    observation.source_receipt_ref
                ))
                .unwrap();
            let JournalPayload::SourceReceiptRecorded(receipt) =
                serde_json::from_str(receipt_row.payload_json.as_deref().unwrap()).unwrap()
            else {
                panic!("receipt")
            };
            let detail = read_record(stable_key.clone(), revision_ref.clone()).await;
            assert_eq!(detail.content_state, ReadState::Ready);
            assert!(detail.state.frontier >= capture_frontier);
            let evertrace_domain::query::ExactRecordInfo::Source {
                record,
                source,
                source_kind,
                source_session_ref,
            } = detail.info.as_ref().unwrap()
            else {
                panic!("source facts")
            };
            assert_eq!(*source_kind, receipt.source_kind);
            assert_eq!(*source_session_ref, receipt.source_session_ref);
            assert_eq!(record.observation_id, observation.source_observation_id);
            assert_eq!(record.receipt_id, receipt.source_receipt_id);
            assert_eq!(record.observation_role, observation.observation_role);
            assert_eq!(record.source_role, observation.source_role);
            assert_eq!(record.content_trust, observation.content_trust);
            assert_eq!(record.completeness, receipt.capture_completeness);
            assert_eq!(record.event_time_us, receipt.event_time_us);
            assert_eq!(record.recorded_at_us, receipt.recorded_at_us);
            assert_eq!(record.event_time_provenance, receipt.event_time_provenance);
            assert_eq!(source.protected_bytes, receipt.protected_length);
            assert_eq!(source.original_bytes, receipt.original_length);
            assert_eq!(source.payload_fingerprint, observation.payload_fingerprint);
            let receipt_detail = read_record(
                receipt_row.object_id.clone().unwrap(),
                receipt_row.current_revision_id.clone().unwrap(),
            )
            .await;
            assert_eq!(receipt_detail.info, detail.info);
            assert_eq!(
                receipt_detail.selection.as_ref().unwrap().source_event_seq,
                receipt_row.source_event_seq
            );
            let preview = read_preview(stable_key, revision_ref).await;
            match &receipt.protected_presentation {
                Some(
                    evertrace_domain::evidence::ProtectedPresentation::Inline { text }
                    | evertrace_domain::evidence::ProtectedPresentation::Preview { text },
                ) => {
                    assert_eq!(preview.content_state, ReadState::Ready);
                    let window = preview.window.unwrap();
                    assert_eq!(window.start, 0);
                    assert_eq!(window.total_bytes, text.len() as u64);
                    assert_eq!(window.text, text[..window.end as usize]);
                }
                _ => assert!(preview.window.is_none()),
            }
        }
        if after.is_none() {
            break;
        }
    }
    assert_eq!(checked_count, 16);
    // Under ExternalIndexed mode, deleting the original external transcript degrades
    // exact raw-source export gracefully while metadata remains readable.
    let archived_export = import_service.export(selection.clone()).await;
    assert_eq!(
        archived_export.status,
        evertrace_engine::HumanExportStatus::Failed,
        "{archived_export:?}"
    );
    assert_eq!(
        archived_export.reason.as_deref(),
        Some("protected_content_unavailable_or_corrupt")
    );
    let independent_task_id = TaskId::new_v7();
    let independent_task = Task {
        task_id: independent_task_id,
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        request_root_refs: vec![receipt.source_observation_id.to_string()],
        canonical_goal: "compare independently authorized sources".into(),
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
    let (mut independent_receipt, independent_observation) = self::source(
        "independent-context",
        independent_task_id,
        RepositoryId::new_v7(),
    );
    independent_receipt.repository_instance_id = None;
    independent_receipt.protected_presentation =
        Some(evertrace_domain::evidence::ProtectedPresentation::Inline {
            text: "reviewed evidence".into(),
        });
    let independent_receipt_ref = independent_receipt.source_receipt_id.to_string();
    let independent_ref = independent_observation.source_observation_id.to_string();
    import_handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![
                    JournalPayload::TaskRecorded(Box::new(independent_task)),
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: independent_receipt.source_instance_id.clone(),
                        source_revision: independent_receipt.source_revision.clone(),
                        source_sequence: 1,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: independent_ref.clone(),
                        algorithm_revision: "s31-test-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: independent_ref.clone(),
                        algorithm_revision: "s31-test-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::SourceReceiptRecorded(Box::new(independent_receipt)),
                    JournalPayload::SourceObservationRecorded(Box::new(independent_observation)),
                ]
                .into_iter()
                .map(|payload| JournalEventDraft::runtime(1, CONFIG, "s31-test-v1", payload))
                .collect(),
            )
            .unwrap(),
            100,
        )
        .await
        .unwrap();
    let independent_before = read_record(independent_ref.clone(), independent_ref.clone()).await;
    assert_eq!(independent_before.content_state, ReadState::Ready);
    let independent_preview = read_preview(independent_ref.clone(), independent_ref.clone()).await;
    assert_eq!(
        independent_preview.window.as_ref().unwrap().text,
        "reviewed evidence"
    );
    assert_eq!(
        admin
            .handle(
                RequestId::new_v7(),
                session,
                evertrace_engine::session_import::SessionImportAdminAction::RevokeAccess,
                101
            )
            .await
            .unwrap(),
        evertrace_engine::session_import::SessionImportAdminOutcome::Revoked
    );
    let revoked_export = import_service.export(selection).await;
    assert_eq!(
        revoked_export.status,
        evertrace_engine::HumanExportStatus::Denied,
        "{revoked_export:?}"
    );
    assert!(revoked_export.path.is_none());
    let denied = read_record(
        archived.row_id.clone(),
        archived.current_revision_id.clone().unwrap(),
    )
    .await;
    assert_eq!(denied.content_state, ReadState::AccessDenied);
    assert!(denied.info.is_none() && denied.window.is_none());
    let denied_preview = read_preview(
        archived.row_id.clone(),
        archived.current_revision_id.clone().unwrap(),
    )
    .await;
    assert_eq!(denied_preview.content_state, ReadState::AccessDenied);
    assert!(denied_preview.window.is_none() && denied_preview.source.is_none());
    let independent_after = read_record(independent_ref.clone(), independent_ref.clone()).await;
    assert_eq!(independent_after.content_state, ReadState::Ready);
    assert_eq!(
        independent_after.info, independent_before.info,
        "unrelated revoked Task request root must not hide the selected source facts"
    );
    let independent_preview_after =
        read_preview(independent_ref.clone(), independent_ref.clone()).await;
    assert_eq!(independent_preview_after.window, independent_preview.window);
    let independent_receipt_after = read_record(
        independent_receipt_ref.clone(),
        independent_receipt_ref.clone(),
    )
    .await;
    assert_eq!(independent_receipt_after.info, independent_after.info);
    let independent_export = import_service
        .export(vec![evertrace_engine::HumanExportSelection {
            object_ref: independent_ref.clone(),
            expected_revision_ref: Some(independent_ref.clone()),
        }])
        .await;
    assert_eq!(
        independent_export.status,
        evertrace_engine::HumanExportStatus::Denied
    );
    let stale = evertrace_engine::EngineService::read_pending_reviews(
        import_handle.clone(),
        Some(capture_frontier),
        None,
        64,
    )
    .await
    .unwrap();
    assert!(stale.is_err());
    import_handle.shutdown().await.unwrap();
    import_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn protected_source_export_survives_deleted_original_and_rejects_revocation() {
    let root = TempDir::new().unwrap();
    let dated = root.path().join("host/sessions/2026/09/09");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::set_permissions(
        root.path().join("host"),
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let session = "019d0000-0000-7000-8000-000000000032";
    let transcript = dated.join(format!("rollout-2026-09-09T00-00-00-{session}.jsonl"));
    let header = serde_json::json!({
        "timestamp": "2026-09-09T00:00:00Z",
        "type": "session_meta",
        "payload": { "id": session, "session_id": session, "cwd": root.path() },
    });
    let mut records = format!("{header}\n");
    for index in 1..=15 {
        let message = serde_json::json!({
            "timestamp": format!("2026-09-09T00:00:{index:02}Z"),
            "type": "event_msg",
            "payload": {
                "type": "user_message",
                "message": format!("original removed, archive retained {index}"),
            },
        });
        records.push_str(&format!("{message}\n"));
    }
    std::fs::write(&transcript, records).unwrap();
    let report = evertrace_engine::repository::observe_session_catalog_report(
        transcript.to_str(),
        session,
        "export",
        None,
    )
    .unwrap();
    protected_archive_export(
        root.path(),
        &transcript,
        std::sync::Arc::new(tokio::sync::RwLock::new(Some(report))),
        session,
    )
    .await;
}

#[tokio::test]
async fn web_accept_edit_and_dispose_use_one_real_command_for_atom_procedure_and_core() {
    use std::{os::unix::fs::PermissionsExt, sync::Arc};
    let root = TempDir::new().unwrap();
    let runtime = runtime_snapshot(root.path());
    DeviceKeyStore::new(runtime.device_key_dir.clone())
        .load_or_create()
        .unwrap();
    let cold_runtime = runtime.clone();
    tokio::task::spawn_blocking(move || {
        drop(evertrace_capture::CaptureRuntime::open(cold_runtime).unwrap());
    })
    .await
    .unwrap();
    let store = root.path().join("store");
    let writer = open_writer(&store).await.unwrap();
    let (handle, writer_task) = spawn_writer(writer, 8).unwrap();
    let repository_id = RepositoryId::new_v7();
    let worktree_id = WorktreeId::new_v7();
    let task_id = TaskId::new_v7();
    let repository_path = root.path().join("repo").display().to_string();
    std::fs::create_dir(&repository_path).unwrap();
    let adapter = root.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/09");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let session = "019d0000-0000-7000-8000-000000000031";
    let transcript = dated.join(format!("rollout-2026-09-09T00-00-00-{session}.jsonl"));
    std::fs::write(
        &transcript,
        format!(
            "{}\n",
            serde_json::json!({
                "ordinal":0,"timestamp":"2026-09-09T00:00:00Z","type":"session_meta",
                "payload":{"id":session,"session_id":session,"cwd":repository_path,
                "originator":"codex_cli_rs","model_provider":"test","git":null}
            })
        ),
    )
    .unwrap();
    std::fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(&repository_path).unwrap()
        ),
    )
    .unwrap();
    let report = Arc::new(tokio::sync::RwLock::new(Some(
        evertrace_engine::repository::observe_session_catalog_report(
            transcript.to_str(),
            session,
            "tool",
            None,
        )
        .unwrap(),
    )));
    let path_observation = PathObservation {
        path: repository_path.clone(),
        first_observed_at_us: 1,
        last_observed_at_us: 1,
        evidence_refs: vec!["path:s31".into()],
    };
    let repository = RepositoryInstance {
        user_disabled: false,
        capability_state: None,
        repository_id,
        repository_revision: 1,
        predecessor_revision: None,
        current_path: repository_path.clone(),
        path_history: vec![path_observation.clone()],
        git_common_dir_path: Some(format!("{repository_path}/.git")),
        common_dir_filesystem: Some(FilesystemIdentity {
            device: 31,
            inode: 1,
        }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec!["repository:s31".into()],
        recorded_at_us: 1,
    };
    let worktree = WorktreeInstance {
        worktree_instance_id: worktree_id,
        worktree_revision: 1,
        predecessor_revision: None,
        repository_instance_id: repository_id,
        kind: WorktreeKind::Main,
        lifecycle: WorktreeLifecycle::Active,
        current_path: Some(repository_path.clone()),
        path_history: vec![path_observation.clone()],
        git_admin_path_history: vec![PathObservation {
            path: format!("{repository_path}/.git"),
            ..path_observation
        }],
        git_registration_state: GitRegistrationState::Registered,
        current_snapshot_id: None,
        created_event_ref: "worktree:s31".into(),
        terminal_event_ref: None,
        recreated_from_worktree_instance_id: None,
        recorded_at_us: 1,
    };
    let task = Task {
        task_id,
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        request_root_refs: vec!["request:s31-web".into()],
        canonical_goal: "verify protected web governance".into(),
        scope_memberships: vec![TaskScopeMembership {
            repository_instance_id: Some(repository_id),
            worktree_instance_ids: vec![worktree_id],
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
    let (receipt, observation) = source("web-seed", task_id, repository_id);
    let seed = JournalCommand::new(
        CommandId::new_v7(),
        [
            JournalPayload::RepositoryInstanceRecorded(Box::new(repository)),
            JournalPayload::WorktreeInstanceRecorded(Box::new(worktree)),
            JournalPayload::TaskRecorded(Box::new(task)),
            JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
            JournalPayload::SourceObservationRecorded(Box::new(observation.clone())),
            JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                source_instance_id: receipt.source_instance_id.clone(),
                source_revision: receipt.source_revision.clone(),
                source_sequence: 1,
                confirmed_prefix_digest: None,
                earlier_prefix: None,
            }),
            JournalPayload::DirtyTarget(DirtyTarget {
                target_kind: DirtyTargetKind::EvidenceSurface,
                target_id: observation.source_observation_id.to_string(),
                algorithm_revision: "s31-test-v1".into(),
                source_watermark: 1,
            }),
            JournalPayload::DirtyTarget(DirtyTarget {
                target_kind: DirtyTargetKind::PhysicalNormalization,
                target_id: observation.source_observation_id.to_string(),
                algorithm_revision: "s31-test-v1".into(),
                source_watermark: 1,
            }),
        ]
        .into_iter()
        .map(|payload| JournalEventDraft::runtime(1, CONFIG, "s31-test-v1", payload))
        .collect(),
    )
    .unwrap();
    handle.commit(seed, 1).await.unwrap();

    let service = HumanGovernanceService::with_acceptance(
        handle.clone(),
        CONFIG,
        runtime.clone(),
        GlobalPromotionConfig {
            atom: PromotionLevel::Manual,
            procedure: PromotionLevel::Manual,
            core_membership: PromotionLevel::Manual,
        },
    )
    .with_session_report(report.clone());
    let proposals = RevisionProposalService;
    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: atom_proposal,
        command: atom_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(2),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: atom_draft(repository_id, &receipt, &observation),
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("atom proposal must persist")
    };
    handle.commit(atom_submit, 2).await.unwrap();
    let atom_frontier = handle.project().await.unwrap().frontier;
    let pending_browse = evertrace_testkit::governance::read_memories_batch(
        &handle,
        Some(atom_frontier),
        CONFIG,
        &report,
    )
    .await;
    assert!(pending_browse.records.is_empty());
    assert_eq!(pending_browse.total_count, Some(0));
    let pending_refs = evertrace_testkit::governance::read_memories_batch_kind(
        &handle,
        Some(atom_frontier),
        CONFIG,
        &report,
        evertrace_domain::query::MemoryReadingKind::References,
    )
    .await;
    assert_eq!(pending_refs.records.len(), 1);
    let atom_intent = WebAcceptanceIntent::for_review(&atom_proposal, atom_frontier, None).unwrap();
    let atom_digest = atom_intent.digest_hex();
    let atom_request = RequestId::new_v7();
    let evertrace_engine::HumanActionOutcome::Applied {
        current_revision_ref: accepted_atom_proposal_rev,
        ..
    } = service
        .acceptance()
        .accept_reviewed_web(
            &service,
            atom_request,
            atom_proposal.proposal_id,
            atom_proposal.proposal_revision_id,
            atom_intent,
        )
        .await
        .unwrap()
    else {
        panic!("web atom acceptance must apply")
    };
    let atom_command = handle
        .committed_command(CommandId::from_uuid(atom_request.as_uuid()).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        atom_command
            .payloads
            .iter()
            .any(|p| matches!(p, JournalPayload::SourceReceiptRecorded(_)))
    );
    assert!(
        atom_command
            .payloads
            .iter()
            .any(|p| matches!(p, JournalPayload::RevisionProposalRecorded(v) if v.status == ProposalStatus::Accepted))
    );
    let accepted_atom = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
        .unwrap()
        .atoms
        .into_values()
        .find(|atom| atom.accepted_proposal_id == Some(atom_proposal.proposal_id))
        .unwrap();
    let accepted_browse =
        evertrace_testkit::governance::read_memories_batch(&handle, None, CONFIG, &report).await;
    assert_eq!(accepted_browse.records.len(), 1);
    assert_eq!(accepted_browse.records[0]["object_kind"], "atom_revision");
    assert!(
        !accepted_browse
            .records
            .iter()
            .any(|row| row["object_kind"] == "revision_proposal_revision")
    );

    let mut edit_draft = atom_draft(repository_id, &receipt, &observation);
    edit_draft.value.text = "initial review text".into();
    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: edit_proposal,
        command: edit_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(3),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: edit_draft,
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("edit proposal must persist")
    };
    handle.commit(edit_submit, 3).await.unwrap();
    let edit_frontier = handle.project().await.unwrap().frontier;
    let edit = WebAtomEdit {
        text: "edited reviewed text".into(),
        subject: "evidence".into(),
        predicate: "preserve".into(),
        object: Some("reviewed".into()),
    };
    let edit_intent =
        WebAcceptanceIntent::for_atom_edit(&edit_proposal, edit_frontier, Box::new(edit)).unwrap();
    assert!(matches!(
        service
            .acceptance()
            .accept_reviewed_web(
                &service,
                RequestId::new_v7(),
                edit_proposal.proposal_id,
                edit_proposal.proposal_revision_id,
                edit_intent,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));

    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: proc_proposal,
        command: proc_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(4),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft: procedure_draft(repository_id, receipt.source_receipt_id.to_string()),
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("procedure proposal must persist")
    };
    handle.commit(proc_submit, 4).await.unwrap();
    let proc_frontier = handle.project().await.unwrap().frontier;
    let coverage = evertrace_domain::inventory::CapabilityCoverageSummary {
        inventory_refs: Vec::new(),
        present_assets: 0,
        unobserved_sources: 0,
        unknown_contracts: 0,
        equivalent_assets: Vec::new(),
        incremental_base_revision: None,
        omissions: Vec::new(),
        likely_redundant: false,
    };
    let proc_intent =
        WebAcceptanceIntent::for_review(&proc_proposal, proc_frontier, Some(&coverage)).unwrap();
    assert!(matches!(
        service
            .acceptance()
            .accept_reviewed_web(
                &service,
                RequestId::new_v7(),
                proc_proposal.proposal_id,
                proc_proposal.proposal_revision_id,
                proc_intent,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));

    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: core_proposal,
        command: core_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(5),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::CoreMembership,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::CoreMembership(Box::new(
                    CoreMembershipProposalPayload::Create {
                        atom_revision_id: accepted_atom.revision_id,
                        scope_identity: CoreScopeIdentity::Repository(repository_id),
                    },
                )),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("core proposal must persist")
    };
    handle.commit(core_submit, 5).await.unwrap();
    let core_frontier = handle.project().await.unwrap().frontier;
    let core_intent = WebAcceptanceIntent::for_review(&core_proposal, core_frontier, None).unwrap();
    assert!(matches!(
        service
            .acceptance()
            .accept_reviewed_web(
                &service,
                RequestId::new_v7(),
                core_proposal.proposal_id,
                core_proposal.proposal_revision_id,
                core_intent,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));

    let mut defer_draft = atom_draft(repository_id, &receipt, &observation);
    defer_draft.value.text = "deferred review candidate".into();
    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: defer_proposal,
        command: defer_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(6),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                    draft: defer_draft,
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("defer proposal must persist")
    };
    handle.commit(defer_submit, 6).await.unwrap();
    let defer_frontier = handle.project().await.unwrap().frontier;
    let defer_digest = evertrace_domain::evidence::hex(&defer_proposal.fingerprint);
    let defer_request = RequestId::new_v7();
    assert!(matches!(
        service
            .acceptance()
            .dispose_reviewed_web(
                defer_request,
                defer_frontier,
                &defer_proposal,
                &defer_digest,
                Some(ProposalWaitingOn::NewEvidence),
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));

    handle.shutdown().await.unwrap();
    writer_task.await.unwrap().unwrap();
    let reopened = open_writer(&store).await.unwrap();
    let persisted_objects = reopened.project().await.unwrap();
    let replayed_objects = reopened.full_projection().await.unwrap();
    assert_eq!(persisted_objects, replayed_objects);
    let expected_l0002 = evertrace_store::derive_l0002_projections(&replayed_objects).unwrap();
    assert_eq!(
        reopened.relation_rows().await.unwrap(),
        expected_l0002.relations
    );
    assert_eq!(reopened.search_rows().await.unwrap(), expected_l0002.search);
    let (reopened_handle, reopened_task) = spawn_writer(reopened, 8).unwrap();
    let reopened_service = HumanGovernanceService::with_acceptance(
        reopened_handle.clone(),
        CONFIG,
        runtime,
        GlobalPromotionConfig {
            atom: PromotionLevel::Manual,
            procedure: PromotionLevel::Manual,
            core_membership: PromotionLevel::Manual,
        },
    )
    .with_session_report(report);
    assert!(matches!(
        reopened_service
            .acceptance()
            .reviewed_web_outcome(
                &reopened_service,
                atom_request,
                atom_frontier,
                (
                    atom_proposal.proposal_id,
                    atom_proposal.proposal_revision_id,
                    &atom_digest,
                ),
                Some((None, false, None)),
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied {
            current_revision_ref,
            ..
        } if current_revision_ref == accepted_atom_proposal_rev
    ));
    assert!(matches!(
        reopened_service
            .acceptance()
            .web_disposition_outcome(
                &reopened_service,
                defer_request,
                defer_frontier,
                (
                    defer_proposal.proposal_id,
                    defer_proposal.proposal_revision_id,
                    &defer_digest,
                ),
                Some(ProposalWaitingOn::NewEvidence),
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    reopened_handle.shutdown().await.unwrap();
    reopened_task.await.unwrap().unwrap();
}
