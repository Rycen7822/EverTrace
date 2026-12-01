use std::{
    collections::BTreeSet, fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path,
};

use evertrace_capture::{
    CaptureRecordInput, DeviceKeyStore, DurableSpool, RUNTIME_SNAPSHOT_VERSION, RecallCueGateMode,
    RecoveryGateMode, RuntimeSnapshot, SpoolLimits,
};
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
        AttemptId, CaptureReceiptId, CommandId, ExecutionLaneId, RepositoryId, RequestId,
        RevisionProposalId, TaskId, WorkstreamId, WorktreeId,
    },
    procedure::{
        ProcedureActions, ProcedureDone, ProcedureDraft, ProcedureKind, ProcedureScope,
        ProcedureStateReason, ProcedureWhen,
    },
    repository::{
        FilesystemIdentity, GitObjectFormat, GitRegistrationState, PathObservation,
        RepositoryInstance, WorktreeInstance, WorktreeKind, WorktreeLifecycle,
    },
    revision::RevisionId,
    semantic::{
        ApplicabilityExpr, AtomDraft, AtomKind, AtomProposalPayload, AtomProvenance, AtomScope,
        AtomValue, ConstraintExpr, ConstraintField, ConstraintValue, CoreMembershipProposalPayload,
        CoreScopeIdentity, EpistemicStatus, GlobalSupportState, GlobalSupportValidationEvent,
        ProcedureProposalPayload, ProposalCreatedBy, ProposalEligibility, ProposalOperation,
        ProposalPayload, ProposalStatus, ProposalTargetId, ProposalTargetKind, RevisionProposal,
        SemanticQualifier, TUI_ACCEPTANCE_EVENT_MANIFEST_REF, ValidityInterval,
        tui_acceptance_event_payload,
    },
    work::{
        AdmissionFailureObservability, CaptureResolverInput, CoverageLevel, InterruptionReason,
        LivenessState, PhaseContract, PhaseKind, ResumeStateAssessment, StrategyContract, Task,
        TaskIdentityConfidence, TaskLifecycle, TaskScopeMembership, TerminalKind, Workstream,
        WorkstreamStatus, resolve_capture,
    },
};
use evertrace_engine::{
    HumanGovernanceError, HumanGovernanceService, HumanProposalDecision, open_writer,
    procedure::{
        ProcedureAcceptanceContext, ProcedureAcceptanceResolution, accept_procedure,
        publication_event,
    },
    semantic::{
        AtomAcceptanceContext, ProposalCommandContext, ProposalResolution, RevisionProposalService,
        SubmitProposalRequest, mark_support_pending,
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
type SupportReplayProof = Box<(RequestId, u64, RevisionId, String, String)>;
type SupportProofFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = SupportReplayProof> + 'a>>;

fn runtime_snapshot(root: &Path) -> RuntimeSnapshot {
    let limits = SpoolLimits {
        high_watermark_bytes: 2 * 1024 * 1024,
        low_watermark_bytes: 64 * 1024,
        max_main_files: 16,
        emergency_slots: 2,
    };
    RuntimeSnapshot {
        snapshot_version: RUNTIME_SNAPSHOT_VERSION,
        generation: 1,
        device_key_dir: root.join("keys"),
        cas_dir: root.join("cas"),
        spool_dir: root.join("spool"),
        main_high_watermark_bytes: limits.high_watermark_bytes,
        main_low_watermark_bytes: limits.low_watermark_bytes,
        max_main_files: limits.max_main_files,
        emergency_slots: limits.emergency_slots,
        recovery_gate: RecoveryGateMode::Disabled,
        recovery_socket_path: root.join("runtime/evertraced-v1.sock"),
        recovery_preflight_timeout_ms: 250,
        effective_config_hash: CONFIG,
        recovery_adapter_manifest_id: None,
        recovery_classifier_revision: 1,
        recovery_max_bundle_bytes: 4 << 20,
        recovery_max_untracked_file_bytes: 1 << 20,
        recovery_max_untracked_total_bytes: 2 << 20,
        recall_cue_gate: RecallCueGateMode::Disabled,
        recall_cue_adapter_manifest_id: None,
        recall_cues: Vec::new(),
    }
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

fn isolated_acceptance_input(
    proposal: &RevisionProposal,
    payload: &str,
    task_id: TaskId,
    repository_id: RepositoryId,
) -> CaptureRecordInput {
    let record_id = format!(
        "tui-accept-{}-{}",
        proposal.proposal_id, proposal.proposal_revision_id
    );
    CaptureRecordInput {
        source_local_evidence: None,
        spool_record_id: Some(record_id.clone()),
        source_observation_id_hint: None,
        source_instance_id: format!("tui-acceptance:{}", proposal.proposal_id),
        source_revision: proposal.proposal_revision_id.to_string(),
        source_record_identity: Some(record_id),
        identity_strength: Some(IdentityStrength::StableNative),
        source_kind: EvidenceSourceKind::Other,
        identity_domain: TUI_ACCEPTANCE_EVENT_MANIFEST_REF.into(),
        source_ref: proposal.proposal_id.to_string(),
        session_ref: "human-governance".into(),
        turn_ref: None,
        tool_ref: None,
        source_sequence: 1,
        source_sequence_origin: Some(1),
        task_id: Some(task_id.to_string()),
        repository_instance_id: Some(repository_id.to_string()),
        worktree_instance_id: None,
        source_byte_range: None,
        source_revision_mode: SourceRevisionMode::Append,
        previous_source_revision: None,
        close_watermark: None,
        observation_role: ObservationRole::Message,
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
            adapter_manifest_ref: TUI_ACCEPTANCE_EVENT_MANIFEST_REF.into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
        lifecycle: None,
        unsupported_record_classification: None,
        source_role: SourceRole::User,
        content_trust: ContentTrust::UserStatement,
        capture_completeness: CaptureCompleteness::Complete,
        surface_eligible: true,
        adapter_revision: 1,
        adapter_manifest_ref: TUI_ACCEPTANCE_EVENT_MANIFEST_REF.into(),
        eligible_event_manifest_ref: TUI_ACCEPTANCE_EVENT_MANIFEST_REF.into(),
        parser_revision: 1,
        canonicalization_revision: 1,
        event_time_us: None,
        event_time_provenance: None,
        raw_payload: payload.as_bytes().to_vec(),
    }
}

fn typed_tui_source(
    label: &str,
    proposal: &RevisionProposal,
    task_id: TaskId,
    repository_id: RepositoryId,
) -> (SourceReceipt, SourceObservation) {
    let (mut receipt, mut observation) = source(label, task_id, repository_id);
    let canonical = tui_acceptance_event_payload(
        proposal.proposal_id,
        proposal.proposal_revision_id,
        &proposal.fingerprint,
    );
    let fingerprint = evertrace_domain::evidence::hex(
        &payload_fingerprint(1, canonical.as_bytes(), None).unwrap(),
    );
    receipt.cas_ref = fingerprint.clone();
    receipt.protected_length = canonical.len() as u64;
    receipt.original_length = canonical.len() as u64;
    receipt.eligible_event_manifest_ref = TUI_ACCEPTANCE_EVENT_MANIFEST_REF.into();
    receipt.event_time_us = proposal.created_at_us;
    receipt.recorded_at_us = proposal.created_at_us + 1;
    observation.payload_fingerprint = fingerprint;
    (receipt, observation)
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

fn make_edit_candidate(
    original: &RevisionProposal,
    payload: ProposalPayload,
    created_at_us: i64,
) -> RevisionProposal {
    let mut candidate = RevisionProposal {
        proposal_id: RevisionProposalId::new_v7(),
        proposal_revision_id: RevisionId::new_v7(),
        parent_proposal_revision_id: None,
        target_kind: original.target_kind,
        target_id: original.target_id,
        base_revision_id: original.base_revision_id,
        operation: original.operation,
        payload,
        evidence_refs: original.evidence_refs.clone(),
        source_cohort_refs: original.source_cohort_refs.clone(),
        source_cohort_hash: original.source_cohort_hash,
        fingerprint: [0; 32],
        eligibility: ProposalEligibility::ManualRequired,
        status: ProposalStatus::Pending,
        waiting_on: Vec::new(),
        review_reason: None,
        created_by: ProposalCreatedBy::User,
        acceptance: None,
        created_at_us,
        reviewed_at_us: None,
    };
    candidate.fingerprint = candidate.recompute_fingerprint().unwrap();
    original.validate_edit_candidate(&candidate).unwrap();
    candidate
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
        .mark_new_attempt(request_id, action_frontier, source_attempt.revision_id)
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
            .mark_new_attempt(request_id, action_frontier, source_attempt.revision_id,)
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied {
            current_revision_ref: child_revision_id.to_string(),
            audit_event_ref: audit_event_ref.clone(),
        }
    );
    assert_eq!(
        service
            .mark_new_attempt(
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
            .mark_new_attempt(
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
            .mark_new_attempt(RequestId::new_v7(), after_frontier, child_revision_id)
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
            .mark_new_attempt(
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
    let (reopened_handle, reopened_task) = spawn_writer(reopened, 8).unwrap();
    let reopened_service = HumanGovernanceService::new(reopened_handle.clone(), CONFIG);
    assert_eq!(
        reopened_service
            .mark_new_attempt(request_id, after_frontier, source_attempt.revision_id)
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
    // Real retained Work revisions: export logical current, never a stale row.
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

async fn plain_accept_uses_one_real_command_for_atom_procedure_and_core_inner() {
    use std::{os::unix::fs::PermissionsExt, sync::Arc};
    let root = TempDir::new().unwrap();
    let runtime = runtime_snapshot(root.path());
    DeviceKeyStore::new(runtime.device_key_dir.clone())
        .load_or_create()
        .unwrap();
    let cold_runtime = runtime.clone();
    // Keep cold Capture/Lance initialization off this existing large scenario's
    // polling stack; all initialization and subsequent writes remain serial.
    tokio::task::spawn_blocking(move || {
        drop(evertrace_capture::CaptureRuntime::open(cold_runtime).unwrap());
    })
    .await
    .unwrap();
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
    let task_value = Task {
        task_id,
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        request_root_refs: vec!["request:s31".into()],
        canonical_goal: "exercise atomic human acceptance".into(),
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
    let (receipt, observation) = source("governance", task_id, repository_id);
    let target = observation.source_observation_id.to_string();
    let initial = JournalCommand::new(
        CommandId::new_v7(),
        vec![
            JournalPayload::SourceReceiptRecorded(Box::new(receipt.clone())),
            JournalPayload::SourceObservationRecorded(Box::new(observation.clone())),
            JournalPayload::EvidenceSurfaceRecorded(Box::new(
                evertrace_domain::evidence::EvidenceSurface {
                    source_observation_revision_ref: observation.source_observation_id,
                    source_role: observation.source_role,
                    content_trust: observation.content_trust,
                    instruction_authority: evertrace_domain::evidence::InstructionAuthority::None,
                    task_id: Some(task_id),
                    repository_instance_id: Some(repository_id),
                    worktree_instance_id: None,
                    event_time_us: 1,
                    recorded_at_us: 1,
                    source_sequence: 1,
                    capture_completeness: observation.capture_completeness,
                    canonicalization_version: 1,
                    span_hash: evertrace_domain::evidence::hex(
                        &evertrace_domain::evidence::evidence_span_hash(
                            observation.source_observation_id,
                            1,
                            "governance source evidence",
                        )
                        .unwrap(),
                    ),
                    projection_generation: 1,
                    protected_text: "governance source evidence".into(),
                },
            )),
            JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                source_instance_id: receipt.source_instance_id.clone(),
                source_revision: receipt.source_revision.clone(),
                source_sequence: 1,
                confirmed_prefix_digest: None,
                earlier_prefix: None,
            }),
            JournalPayload::DirtyTarget(DirtyTarget {
                target_kind: DirtyTargetKind::EvidenceSurface,
                target_id: target.clone(),
                algorithm_revision: "s31-test-v1".into(),
                source_watermark: 1,
            }),
            JournalPayload::DirtyTarget(DirtyTarget {
                target_kind: DirtyTargetKind::PhysicalNormalization,
                target_id: target,
                algorithm_revision: "s31-test-v1".into(),
                source_watermark: 1,
            }),
            JournalPayload::RepositoryInstanceRecorded(Box::new(repository)),
            JournalPayload::WorktreeInstanceRecorded(Box::new(worktree)),
            JournalPayload::TaskRecorded(Box::new(task_value)),
        ]
        .into_iter()
        .map(|payload| JournalEventDraft::runtime(1, CONFIG, "s31-test-v1", payload))
        .collect(),
    )
    .unwrap();
    let store = root.path().join("store");
    let cold_store = store.clone();
    let writer = tokio::spawn(async move { open_writer(&cold_store).await.unwrap() })
        .await
        .unwrap();
    let (handle, writer_task) = spawn_writer(writer, 8).unwrap();
    handle.commit(initial, 1).await.unwrap();
    let proposals = RevisionProposalService;

    let snapshot = handle.project().await.unwrap();
    let observation_ref = observation.source_observation_id.to_string();
    let fact = snapshot
        .rows
        .iter()
        .find(|row| {
            row.object_id.as_deref() == Some(&observation_ref)
                && row.row_class == Some(evertrace_store::ObjectRowClass::Object)
        })
        .unwrap();
    let projection = snapshot
        .rows
        .iter()
        .find(|row| row.row_id == format!("projection:evidence_surface:{observation_ref}"))
        .unwrap();
    let evertrace_domain::query::MetadataReadOutcome::Page(by_reference) =
        evertrace_engine::EngineService::read_exact_record(
            handle.clone(),
            Box::new(evertrace_domain::query::ExactRecordQuery {
                reference: evertrace_domain::query::ExactRecordRef {
                    stable_key: observation_ref.clone(),
                    revision_ref: None,
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            CONFIG,
            std::sync::Arc::new(tokio::sync::RwLock::new(None)),
            root.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("source record")
    };
    assert_eq!(
        by_reference.metadata.as_ref().unwrap()["row_id"],
        fact.row_id
    );
    let _ = projection;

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
        panic!("atom proposal must be new")
    };
    handle.commit(atom_submit, 2).await.unwrap();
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
    assert!(matches!(
        service
            .resolve_competing_selected(
                RequestId::new_v7(),
                handle.project().await.unwrap().frontier.saturating_sub(1),
                RevisionId::new_v7(),
                AttemptId::new_v7(),
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Conflict {
            current_revision_ref: None
        }
    ));
    let atom_frontier = handle.project().await.unwrap().frontier;
    let (_, atom_review) = service
        .web_proposal_review(
            atom_proposal.proposal_id,
            atom_proposal.proposal_revision_id,
            atom_frontier,
            true,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(atom_review.base.is_none(), "Create has no base");
    assert!(
        atom_review
            .review
            .as_ref()
            .is_some_and(|review| review.plain_accept_eligible
                && matches!(&review.proposal.payload, ProposalPayload::Atom(_)))
    );
    let atom_frontier = handle.project().await.unwrap().frontier;
    let atom_request = RequestId::new_v7();
    let atom_outcome = service
        .decide_proposal(
            atom_request,
            atom_frontier,
            atom_proposal.proposal_id,
            atom_proposal.proposal_revision_id,
            &evertrace_domain::evidence::hex(&atom_proposal.fingerprint),
            HumanProposalDecision::Accept,
        )
        .await
        .unwrap();
    assert!(matches!(
        atom_outcome,
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    let atom_command = handle
        .committed_command(CommandId::from_uuid(atom_request.as_uuid()).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        atom_command
            .payloads
            .iter()
            .any(|payload| matches!(payload, JournalPayload::SourceReceiptRecorded(_)))
    );
    assert!(
        atom_command
            .payloads
            .iter()
            .any(|payload| matches!(payload, JournalPayload::SourceObservationRecorded(_)))
    );
    assert!(atom_command.payloads.iter().any(|payload| matches!(payload, JournalPayload::RevisionProposalRecorded(value) if value.status == ProposalStatus::Accepted)));
    let accepted_atom_revision =
        SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
            .unwrap()
            .proposals[&atom_proposal.proposal_id]
            .acceptance
            .as_ref()
            .unwrap()
            .accepted_atom()
            .unwrap()
            .1;

    let first_atom = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
        .unwrap()
        .atom_revisions[&accepted_atom_revision]
        .clone();

    let readable_frontier = handle.project().await.unwrap().frontier;
    let atom_stable_key = format!("object:atom:atom_revision:{}", first_atom.revision_id);
    let evertrace_domain::query::MetadataReadOutcome::Page(readable) =
        evertrace_engine::EngineService::read_exact_record(
            handle.clone(),
            Box::new(evertrace_domain::query::ExactRecordQuery {
                reference: evertrace_domain::query::ExactRecordRef {
                    stable_key: atom_stable_key.clone(),
                    revision_ref: Some(first_atom.revision_id.to_string()),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            CONFIG,
            report.clone(),
            root.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("atom record")
    };
    assert_eq!(
        readable.content_state,
        evertrace_domain::query::HumanContentState::Ready
    );

    let source_query = |after, expected_frontier, expected_data_identity| {
        Box::new(evertrace_domain::query::MetadataBatchQuery {
            expected_frontier,
            expected_data_identity,
            items: vec![evertrace_domain::query::MetadataReadQuery::References {
                reference: evertrace_domain::query::ExactRecordRef {
                    stable_key: atom_stable_key.clone(),
                    revision_ref: Some(first_atom.revision_id.to_string()),
                },
                after,
                limit: 1,
            }],
        })
    };
    let evertrace_domain::query::MetadataReadOutcome::Page(source_batch) =
        evertrace_engine::EngineService::read_metadata_batch(
            handle.clone(),
            source_query(None, Some(readable_frontier), None),
            CONFIG,
            &Default::default(),
            report.clone(),
        )
        .await
        .unwrap()
    else {
        panic!("source metadata")
    };
    let evertrace_domain::query::MetadataReadPage::References { page: source_page } =
        &source_batch.items[0]
    else {
        panic!("source references")
    };
    assert_eq!(
        source_page.content_state,
        evertrace_domain::query::HumanContentState::Ready
    );
    assert_eq!(source_page.records.len(), 1);
    assert!(
        source_page.records[0]
            .metadata
            .as_ref()
            .unwrap()
            .get("payload_json")
            .is_none(),
        "Related metadata never loads semantic bodies"
    );

    // An unrelated background commit must not make an immutable, readable
    // revision impossible to open; pagination and writes remain pinned.
    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    2,
                    CONFIG,
                    "s31-test-v1",
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::ObjectsProjection,
                        target_id: "unrelated-detail-read".into(),
                        algorithm_revision: "s31-test-v1".into(),
                        source_watermark: readable_frontier,
                    }),
                )],
            )
            .unwrap(),
            2,
        )
        .await
        .unwrap();
    let new_frontier = handle.project().await.unwrap().frontier;
    assert!(new_frontier > readable_frontier);
    let evertrace_domain::query::MetadataReadOutcome::Page(after_background_atom) =
        evertrace_engine::EngineService::read_exact_record(
            handle.clone(),
            Box::new(evertrace_domain::query::ExactRecordQuery {
                reference: evertrace_domain::query::ExactRecordRef {
                    stable_key: atom_stable_key.clone(),
                    revision_ref: Some(first_atom.revision_id.to_string()),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            CONFIG,
            report.clone(),
            root.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("atom record after background")
    };
    assert_eq!(
        after_background_atom.content_state,
        evertrace_domain::query::HumanContentState::Ready
    );
    assert_eq!(
        after_background_atom.metadata.as_ref().unwrap()["row_id"],
        atom_stable_key
    );
    let evertrace_domain::query::MetadataReadOutcome::Page(after_background) =
        evertrace_engine::EngineService::read_metadata_batch(
            handle.clone(),
            source_query(None, None, None),
            CONFIG,
            &Default::default(),
            report.clone(),
        )
        .await
        .unwrap()
    else {
        panic!("immutable source remains readable after unrelated append")
    };
    assert_eq!(after_background.state.frontier, new_frontier);
    let cursor = source_page
        .next
        .clone()
        .expect("source references have a second page");
    let stale = evertrace_engine::EngineService::read_metadata_batch(
        handle.clone(),
        source_query(
            Some(cursor),
            Some(source_batch.state.frontier),
            Some(source_batch.state.data_identity),
        ),
        CONFIG,
        &Default::default(),
        report.clone(),
    )
    .await
    .unwrap();
    assert!(matches!(stale,
        evertrace_domain::query::MetadataReadOutcome::Conflict(frontier) if frontier == new_frontier));
    assert!(matches!(
        service
            .create_backup(RequestId::new_v7(), readable_frontier)
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Conflict { .. }
    ));
    assert_eq!(handle.project().await.unwrap().frontier, new_frontier);

    fn prove_support_replacement<'a>(
        handle: &'a evertrace_engine::WriterHandle,
        service: &'a HumanGovernanceService,
        proposals: &'a RevisionProposalService,
        first_atom: &'a evertrace_domain::semantic::Atom,
        repository_id: RepositoryId,
        receipt: &'a SourceReceipt,
        observation: &'a SourceObservation,
    ) -> SupportProofFuture<'a> {
        Box::pin(async move {
            let mut global_atom_draft = atom_draft(repository_id, receipt, observation);
            global_atom_draft.scope = AtomScope::Global;
            global_atom_draft.value.text = "global successor before support correction".into();
            global_atom_draft.supports_revision_refs = vec![first_atom.revision_id];
            let view =
                SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
            let ProposalResolution::Revision {
                value: global_atom_proposal,
                command: global_atom_submit,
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
                            draft: global_atom_draft,
                        })),
                        evidence_refs: vec![receipt.source_receipt_id.to_string()],
                        source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                        eligibility: ProposalEligibility::ManualRequired,
                        created_by: ProposalCreatedBy::Agent,
                    },
                )
                .unwrap()
            else {
                panic!("global atom proposal must be new")
            };
            handle.commit(global_atom_submit, 3).await.unwrap();
            let global_atom_accept = RequestId::new_v7();
            let frontier = handle.project().await.unwrap().frontier;
            assert!(matches!(
                service
                    .decide_proposal(
                        global_atom_accept,
                        frontier,
                        global_atom_proposal.proposal_id,
                        global_atom_proposal.proposal_revision_id,
                        &evertrace_domain::evidence::hex(&global_atom_proposal.fingerprint),
                        HumanProposalDecision::Accept,
                    )
                    .await
                    .unwrap(),
                evertrace_engine::HumanActionOutcome::Applied { .. }
            ));
            let global_atom_accept_command = handle
                .committed_command(CommandId::from_uuid(global_atom_accept.as_uuid()).unwrap())
                .await
                .unwrap()
                .unwrap();
            let global_atom_valid = global_atom_accept_command
                .payloads
                .iter()
                .find_map(|payload| match payload {
                    JournalPayload::GlobalSupportValidationRecorded(value) => Some(value.as_ref()),
                    _ => None,
                })
                .unwrap();
            let valid_frontier = handle.project().await.unwrap().frontier;
            assert_eq!(
                service
                    .web_support_actions(valid_frontier, global_atom_valid.validation_revision_id)
                    .await
                    .unwrap(),
                (false, false)
            );
            assert!(matches!(
                service
                    .submit_support_replacement(
                        RequestId::new_v7(),
                        valid_frontier,
                        global_atom_valid.validation_revision_id,
                        global_atom_proposal.payload.clone(),
                    )
                    .await
                    .unwrap(),
                evertrace_engine::HumanActionOutcome::Unavailable {
                    reason: "support_replacement_requires_non_valid_support"
                }
            ));
            assert_eq!(handle.project().await.unwrap().frontier, valid_frontier);
            let atom_pending_payloads = mark_support_pending(
                global_atom_valid,
                vec!["support:atom-edit".into()],
                CONFIG,
                5,
            )
            .unwrap();
            let atom_pending = atom_pending_payloads
                .iter()
                .find_map(|payload| match payload {
                    JournalPayload::GlobalSupportValidationRecorded(value) => Some(value.clone()),
                    _ => None,
                })
                .unwrap();
            handle
                .commit(
                    JournalCommand::new(
                        CommandId::new_v7(),
                        atom_pending_payloads
                            .into_iter()
                            .map(|payload| {
                                JournalEventDraft::runtime(5, CONFIG, "s31-test-v1", payload)
                            })
                            .collect(),
                    )
                    .unwrap(),
                    5,
                )
                .await
                .unwrap();
            let atom_support_frontier = handle.project().await.unwrap().frontier;
            assert!(
                service
                    .web_support_actions(atom_support_frontier, atom_pending.validation_revision_id)
                    .await
                    .unwrap()
                    .0
            );
            let atom_view =
                SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
            let base_atom =
                &atom_view.atom_revisions[&global_atom_valid.successor_ref.parse().unwrap()];
            let mut atom_replacement =
                ProposalPayload::Atom(Box::new(AtomProposalPayload::Replace {
                    draft: base_atom.into(),
                }));
            let ProposalPayload::Atom(atom_replacement_payload) = &mut atom_replacement else {
                unreachable!()
            };
            let AtomProposalPayload::Replace { draft } = atom_replacement_payload.as_mut() else {
                unreachable!()
            };
            draft.value.text = "global successor after support correction".into();
            let atom_replacement_request = RequestId::new_v7();
            let atom_replacement_outcome = service
                .submit_support_replacement(
                    atom_replacement_request,
                    atom_support_frontier,
                    atom_pending.validation_revision_id,
                    atom_replacement.clone(),
                )
                .await
                .unwrap();
            let evertrace_engine::HumanActionOutcome::Applied {
                current_revision_ref: atom_replacement_revision,
                audit_event_ref: atom_replacement_audit_ref,
            } = atom_replacement_outcome
            else {
                panic!("atom support replacement must apply")
            };
            let atom_replacement_revision =
                atom_replacement_revision.parse::<RevisionId>().unwrap();
            let atom_replacement_proposal =
                SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
                    .unwrap()
                    .proposal_revisions[&atom_replacement_revision]
                    .clone();
            let atom_replacement_command = handle
                .committed_command(
                    CommandId::from_uuid(atom_replacement_request.as_uuid()).unwrap(),
                )
                .await
                .unwrap()
                .unwrap();
            let atom_replacement_ordinal = atom_replacement_command
                .payloads
                .iter()
                .position(|payload| {
                    matches!(
                        payload,
                        JournalPayload::RevisionProposalRecorded(proposal)
                            if proposal.proposal_id == atom_replacement_proposal.proposal_id
                                && proposal.proposal_revision_id
                                    == atom_replacement_proposal.proposal_revision_id
                    )
                })
                .unwrap();
            assert_eq!(
                atom_replacement_command.event_ids[atom_replacement_ordinal],
                atom_replacement_audit_ref
            );
            assert_eq!(atom_replacement_proposal.status, ProposalStatus::Pending);
            assert_eq!(
                atom_replacement_proposal.evidence_refs,
                [atom_pending.validation_revision_id.to_string()]
            );
            assert_eq!(
                atom_replacement_proposal.source_cohort_refs,
                atom_replacement_proposal.evidence_refs
            );
            let after_atom_replacement = handle.project().await.unwrap().frontier;
            assert!(matches!(
                service
                    .submit_support_replacement(
                        RequestId::new_v7(),
                        after_atom_replacement,
                        atom_pending.validation_revision_id,
                        atom_replacement.clone(),
                    )
                    .await
                    .unwrap(),
                evertrace_engine::HumanActionOutcome::NoDelta { .. }
            ));
            assert_eq!(
                handle.project().await.unwrap().frontier,
                after_atom_replacement
            );
            assert!(matches!(
                service
                    .decide_proposal(
                        RequestId::new_v7(),
                        after_atom_replacement,
                        atom_replacement_proposal.proposal_id,
                        atom_replacement_proposal.proposal_revision_id,
                        &evertrace_domain::evidence::hex(&atom_replacement_proposal.fingerprint),
                        HumanProposalDecision::Reject,
                    )
                    .await
                    .unwrap(),
                evertrace_engine::HumanActionOutcome::Applied { .. }
            ));
            let rejected_snapshot = handle.project().await.unwrap();
            let rejected_view = SemanticCurrentView::from_snapshot(&rejected_snapshot).unwrap();
            let rejected = rejected_view.proposals[&atom_replacement_proposal.proposal_id].clone();
            assert_eq!(rejected.status, ProposalStatus::Rejected);
            let proposal_revision_count = rejected_view.proposal_revisions.len();
            assert!(matches!(
                service
                    .submit_support_replacement(
                        RequestId::new_v7(),
                        rejected_snapshot.frontier,
                        atom_pending.validation_revision_id,
                        atom_replacement.clone(),
                    )
                    .await
                    .unwrap(),
                evertrace_engine::HumanActionOutcome::NoDelta {
                    current_revision_ref
                } if current_revision_ref == rejected.proposal_revision_id.to_string()
            ));
            let after_rejected_retry = handle.project().await.unwrap();
            assert_eq!(after_rejected_retry.frontier, rejected_snapshot.frontier);
            assert_eq!(
                SemanticCurrentView::from_snapshot(&after_rejected_retry)
                    .unwrap()
                    .proposal_revisions
                    .len(),
                proposal_revision_count
            );
            let mut forged = atom_replacement_proposal.clone();
            forged.proposal_id = RevisionProposalId::new_v7();
            forged.proposal_revision_id = RevisionId::new_v7();
            let ProposalPayload::Atom(payload) = &mut forged.payload else {
                unreachable!()
            };
            let AtomProposalPayload::Replace { draft } = payload.as_mut() else {
                unreachable!()
            };
            draft.source_observation_refs.clear();
            forged.fingerprint = forged.recompute_fingerprint().unwrap();
            let before_forged = handle.project().await.unwrap().frontier;
            assert!(
                handle
                    .commit(
                        JournalCommand::new(
                            CommandId::new_v7(),
                            vec![JournalEventDraft::runtime(
                                6,
                                CONFIG,
                                "s31-test-v1",
                                JournalPayload::RevisionProposalRecorded(Box::new(forged)),
                            )],
                        )
                        .unwrap(),
                        6,
                    )
                    .await
                    .is_err()
            );
            assert_eq!(handle.project().await.unwrap().frontier, before_forged);

            let (replacement_atom, replacement_valid, downstream_valid) = Box::pin(async {
                let mut accepted_replacement = atom_replacement.clone();
                let ProposalPayload::Atom(payload) = &mut accepted_replacement else {
                    unreachable!()
                };
                let AtomProposalPayload::Replace { draft } = payload.as_mut() else {
                    unreachable!()
                };
                draft.value.text = "accepted global support replacement".into();
                let accepted_replacement_request = RequestId::new_v7();
                let accepted_replacement_frontier = handle.project().await.unwrap().frontier;
                assert!(matches!(
                    service
                        .submit_support_replacement(
                            accepted_replacement_request,
                            accepted_replacement_frontier,
                            atom_pending.validation_revision_id,
                            accepted_replacement,
                        )
                        .await
                        .unwrap(),
                    evertrace_engine::HumanActionOutcome::Applied { .. }
                ));
                let accepted_replacement_proposal =
                    SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
                        .unwrap()
                        .proposals
                        .values()
                        .find(|proposal| {
                            proposal.operation == ProposalOperation::Replace
                                && proposal.evidence_refs
                                    == [atom_pending.validation_revision_id.to_string()]
                                && proposal.status == ProposalStatus::Pending
                                && proposal.proposal_id != atom_replacement_proposal.proposal_id
                        })
                        .unwrap()
                        .clone();
                let accept_replacement_request = RequestId::new_v7();
                let accept_replacement_frontier = handle.project().await.unwrap().frontier;
                assert!(matches!(
                    service
                        .decide_proposal(
                            accept_replacement_request,
                            accept_replacement_frontier,
                            accepted_replacement_proposal.proposal_id,
                            accepted_replacement_proposal.proposal_revision_id,
                            &evertrace_domain::evidence::hex(
                                &accepted_replacement_proposal.fingerprint,
                            ),
                            HumanProposalDecision::Accept,
                        )
                        .await
                        .unwrap(),
                    evertrace_engine::HumanActionOutcome::Applied { .. }
                ));
                let replacement_accept_command = handle
                    .committed_command(
                        CommandId::from_uuid(accept_replacement_request.as_uuid()).unwrap(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let replacement_atom = replacement_accept_command
                    .payloads
                    .iter()
                    .find_map(|payload| match payload {
                        JournalPayload::AtomRecorded(value)
                            if value.parent_revision_id
                                == accepted_replacement_proposal.base_revision_id =>
                        {
                            Some(value.as_ref())
                        }
                        _ => None,
                    })
                    .unwrap()
                    .clone();
                let replacement_valid = replacement_accept_command
                    .payloads
                    .iter()
                    .find_map(|payload| match payload {
                        JournalPayload::GlobalSupportValidationRecorded(value)
                            if value.successor_ref == replacement_atom.revision_id.to_string()
                                && value.state == GlobalSupportState::Valid =>
                        {
                            Some(value.as_ref())
                        }
                        _ => None,
                    })
                    .unwrap()
                    .clone();
                assert_eq!(
                    replacement_accept_command
                        .payloads
                        .iter()
                        .filter(|payload| matches!(
                            payload,
                            JournalPayload::GlobalSupportContractRecorded(value)
                                if value.successor_revision_or_membership_ref
                                    == replacement_atom.revision_id.to_string()
                        ))
                        .count(),
                    1
                );

                let mut downstream_draft = atom_draft(repository_id, receipt, observation);
                downstream_draft.scope = AtomScope::Global;
                downstream_draft.value.text = "downstream support consumer".into();
                downstream_draft.supports_revision_refs = vec![replacement_atom.revision_id];
                let view =
                    SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
                let ProposalResolution::Revision {
                    value: downstream_proposal,
                    command: downstream_submit,
                } = proposals
                    .submit(
                        &view,
                        proposal_context(7),
                        SubmitProposalRequest {
                            target_kind: ProposalTargetKind::Atom,
                            target_id: None,
                            base_revision_id: None,
                            operation: ProposalOperation::Create,
                            payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Create {
                                draft: downstream_draft,
                            })),
                            evidence_refs: vec![receipt.source_receipt_id.to_string()],
                            source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                            eligibility: ProposalEligibility::ManualRequired,
                            created_by: ProposalCreatedBy::Agent,
                        },
                    )
                    .unwrap()
                else {
                    panic!("downstream proposal must be new")
                };
                handle.commit(downstream_submit, 7).await.unwrap();
                let downstream_accept_request = RequestId::new_v7();
                assert!(matches!(
                    service
                        .decide_proposal(
                            downstream_accept_request,
                            handle.project().await.unwrap().frontier,
                            downstream_proposal.proposal_id,
                            downstream_proposal.proposal_revision_id,
                            &evertrace_domain::evidence::hex(&downstream_proposal.fingerprint),
                            HumanProposalDecision::Accept,
                        )
                        .await
                        .unwrap(),
                    evertrace_engine::HumanActionOutcome::Applied { .. }
                ));
                let downstream_accept_command = handle
                    .committed_command(
                        CommandId::from_uuid(downstream_accept_request.as_uuid()).unwrap(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let downstream_valid = downstream_accept_command
                    .payloads
                    .iter()
                    .find_map(|payload| match payload {
                        JournalPayload::GlobalSupportValidationRecorded(value)
                            if value.state == GlobalSupportState::Valid =>
                        {
                            Some(value.as_ref())
                        }
                        _ => None,
                    })
                    .unwrap()
                    .clone();

                (replacement_atom, replacement_valid, downstream_valid)
            })
            .await;

            let (
                deprecate_submit_request_id,
                deprecate_submit_frontier,
                deprecate_validation_revision_id,
                deprecate_reason,
                deprecate_submit_audit,
            ) = Box::pin(async {
                let replacement_pending_payloads = mark_support_pending(
                    &replacement_valid,
                    vec!["support:deprecate".into()],
                    CONFIG,
                    8,
                )
                .unwrap();
                let replacement_pending = replacement_pending_payloads
                    .iter()
                    .find_map(|payload| match payload {
                        JournalPayload::GlobalSupportValidationRecorded(value) => {
                            Some(value.as_ref())
                        }
                        _ => None,
                    })
                    .unwrap()
                    .clone();
                handle
                    .commit(
                        JournalCommand::new(
                            CommandId::new_v7(),
                            replacement_pending_payloads
                                .into_iter()
                                .map(|payload| {
                                    JournalEventDraft::runtime(8, CONFIG, "s31-test-v1", payload)
                                })
                                .collect(),
                        )
                        .unwrap(),
                        8,
                    )
                    .await
                    .unwrap();
                let deprecate_submit_frontier = handle.project().await.unwrap().frontier;
                assert!(matches!(
                    service
                        .submit_support_deprecate(
                            RequestId::new_v7(),
                            deprecate_submit_frontier - 1,
                            replacement_pending.validation_revision_id,
                            "support cannot be restored".into(),
                        )
                        .await
                        .unwrap(),
                    evertrace_engine::HumanActionOutcome::Conflict { .. }
                ));
                let deprecate_submit_request_id = RequestId::new_v7();
                let deprecate_reason = "support cannot be restored".to_owned();
                let evertrace_engine::HumanActionOutcome::Applied {
                    audit_event_ref: deprecate_submit_audit,
                    ..
                } = service
                    .submit_support_deprecate(
                        deprecate_submit_request_id,
                        deprecate_submit_frontier,
                        replacement_pending.validation_revision_id,
                        deprecate_reason.clone(),
                    )
                    .await
                    .unwrap()
                else {
                    panic!("support deprecate must create a proposal")
                };
                let after_deprecate_submit = handle.project().await.unwrap();
                assert!(matches!(
                    service
                        .submit_support_deprecate(
                            deprecate_submit_request_id,
                            deprecate_submit_frontier,
                            replacement_pending.validation_revision_id,
                            deprecate_reason.clone(),
                        )
                        .await
                        .unwrap(),
                    evertrace_engine::HumanActionOutcome::Applied {
                        ref audit_event_ref,
                        ..
                    } if audit_event_ref == &deprecate_submit_audit
                ));
                assert_eq!(handle.project().await.unwrap(), after_deprecate_submit);
                assert!(matches!(
                    service
                        .submit_support_deprecate(
                            RequestId::new_v7(),
                            after_deprecate_submit.frontier,
                            replacement_pending.validation_revision_id,
                            deprecate_reason.clone(),
                        )
                        .await
                        .unwrap(),
                    evertrace_engine::HumanActionOutcome::NoDelta { .. }
                ));
                let deprecate_proposal =
                    SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
                        .unwrap()
                        .proposals
                        .values()
                        .find(|proposal| {
                            proposal.operation == ProposalOperation::Deprecate
                                && proposal.evidence_refs
                                    == [replacement_pending.validation_revision_id.to_string()]
                        })
                        .unwrap()
                        .clone();
                assert_eq!(
                    deprecate_proposal.source_cohort_refs,
                    deprecate_proposal.evidence_refs
                );
                let deprecate_accept_request = RequestId::new_v7();
                assert!(matches!(
                    service
                        .decide_proposal(
                            deprecate_accept_request,
                            handle.project().await.unwrap().frontier,
                            deprecate_proposal.proposal_id,
                            deprecate_proposal.proposal_revision_id,
                            &evertrace_domain::evidence::hex(&deprecate_proposal.fingerprint),
                            HumanProposalDecision::Accept,
                        )
                        .await
                        .unwrap(),
                    evertrace_engine::HumanActionOutcome::Applied { .. }
                ));
                let deprecate_accept_command = handle
                    .committed_command(
                        CommandId::from_uuid(deprecate_accept_request.as_uuid()).unwrap(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let deprecated = deprecate_accept_command
                    .payloads
                    .iter()
                    .find_map(|payload| match payload {
                        JournalPayload::AtomRecorded(value)
                            if value.parent_revision_id == Some(replacement_atom.revision_id) =>
                        {
                            Some(value.as_ref())
                        }
                        _ => None,
                    })
                    .unwrap();
                assert_eq!(
                    deprecated.lifecycle_status,
                    evertrace_domain::semantic::AtomLifecycleStatus::Deprecated
                );
                assert!(!deprecate_accept_command.payloads.iter().any(|payload| {
                    matches!(
                        payload,
                        JournalPayload::GlobalSupportContractRecorded(value)
                            if value.successor_revision_or_membership_ref
                                == deprecated.revision_id.to_string()
                    )
                }));
                let downstream_pending = deprecate_accept_command
                    .payloads
                    .iter()
                    .find_map(|payload| match payload {
                        JournalPayload::GlobalSupportValidationRecorded(value)
                            if value.support_contract_ref
                                == downstream_valid.support_contract_ref =>
                        {
                            Some(value.as_ref())
                        }
                        _ => None,
                    })
                    .unwrap();
                assert_eq!(
                    downstream_pending.state,
                    GlobalSupportState::RevalidationPending
                );
                assert_eq!(
                    downstream_pending.dependency_generation,
                    downstream_valid.dependency_generation + 1
                );
                assert_eq!(
                    downstream_pending.trigger_refs,
                    [replacement_atom.revision_id.to_string()]
                );
                assert!(deprecate_accept_command.payloads.iter().any(|payload| {
                    matches!(
                        payload,
                        JournalPayload::JobState(job)
                            if job.target_generation == downstream_pending.dependency_generation
                                && job.idempotency_key == format!(
                                    "support:{}:{}",
                                    downstream_pending.support_contract_ref,
                                    downstream_pending.dependency_generation
                                )
                    )
                }));
                (
                    deprecate_submit_request_id,
                    deprecate_submit_frontier,
                    replacement_pending.validation_revision_id,
                    deprecate_reason,
                    deprecate_submit_audit,
                )
            })
            .await;

            let atom_valid_after_pending = GlobalSupportValidationEvent {
                validation_revision_id: RevisionId::new_v7(),
                state: GlobalSupportState::Valid,
                trigger_refs: Vec::new(),
                created_at_us: 7,
                ..atom_pending.as_ref().clone()
            };
            handle
                .commit(
                    JournalCommand::new(
                        CommandId::new_v7(),
                        vec![JournalEventDraft::runtime(
                            7,
                            CONFIG,
                            "s31-test-v1",
                            JournalPayload::GlobalSupportValidationRecorded(Box::new(
                                atom_valid_after_pending.clone(),
                            )),
                        )],
                    )
                    .unwrap(),
                    7,
                )
                .await
                .unwrap();
            assert!(matches!(
                service
                    .submit_support_replacement(
                        RequestId::new_v7(),
                        before_forged,
                        atom_valid_after_pending.validation_revision_id,
                        atom_replacement.clone(),
                    )
                    .await
                    .unwrap(),
                evertrace_engine::HumanActionOutcome::Conflict {
                    current_revision_ref: Some(current_revision_ref)
                } if current_revision_ref
                    == atom_valid_after_pending.validation_revision_id.to_string()
            ));

            let mut global_procedure_draft =
                procedure_draft(repository_id, receipt.source_receipt_id.to_string());
            global_procedure_draft.scope = ProcedureScope::Global;
            global_procedure_draft.support_revision_refs = vec![first_atom.revision_id];
            let view =
                SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
            let ProposalResolution::Revision {
                value: global_procedure_proposal,
                command: global_procedure_submit,
            } = proposals
                .submit(
                    &view,
                    proposal_context(7),
                    SubmitProposalRequest {
                        target_kind: ProposalTargetKind::Procedure,
                        target_id: None,
                        base_revision_id: None,
                        operation: ProposalOperation::Create,
                        payload: ProposalPayload::Procedure(Box::new(
                            ProcedureProposalPayload::Create {
                                draft: global_procedure_draft,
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
                panic!("global procedure proposal must be new")
            };
            handle.commit(global_procedure_submit, 7).await.unwrap();
            let global_procedure_accept = RequestId::new_v7();
            let frontier = handle.project().await.unwrap().frontier;
            assert!(matches!(
                service
                    .decide_proposal(
                        global_procedure_accept,
                        frontier,
                        global_procedure_proposal.proposal_id,
                        global_procedure_proposal.proposal_revision_id,
                        &evertrace_domain::evidence::hex(&global_procedure_proposal.fingerprint),
                        HumanProposalDecision::Accept,
                    )
                    .await
                    .unwrap(),
                evertrace_engine::HumanActionOutcome::Applied { .. }
            ));
            let global_procedure_accept_command = handle
                .committed_command(CommandId::from_uuid(global_procedure_accept.as_uuid()).unwrap())
                .await
                .unwrap()
                .unwrap();
            let global_procedure_valid = global_procedure_accept_command
                .payloads
                .iter()
                .find_map(|payload| match payload {
                    JournalPayload::GlobalSupportValidationRecorded(value) => Some(value.as_ref()),
                    _ => None,
                })
                .unwrap();
            let procedure_pending_payloads = mark_support_pending(
                global_procedure_valid,
                vec!["support:procedure-edit".into()],
                CONFIG,
                9,
            )
            .unwrap();
            let procedure_pending = procedure_pending_payloads
                .iter()
                .find_map(|payload| match payload {
                    JournalPayload::GlobalSupportValidationRecorded(value) => Some(value.clone()),
                    _ => None,
                })
                .unwrap();
            handle
                .commit(
                    JournalCommand::new(
                        CommandId::new_v7(),
                        procedure_pending_payloads
                            .into_iter()
                            .map(|payload| {
                                JournalEventDraft::runtime(9, CONFIG, "s31-test-v1", payload)
                            })
                            .collect(),
                    )
                    .unwrap(),
                    9,
                )
                .await
                .unwrap();
            let procedure_support_frontier = handle.project().await.unwrap().frontier;
            let ProposalPayload::Procedure(global_procedure_create) =
                &global_procedure_proposal.payload
            else {
                unreachable!()
            };
            let ProcedureProposalPayload::Create {
                draft: base_procedure,
            } = global_procedure_create.as_ref()
            else {
                unreachable!()
            };
            let mut procedure_replacement_draft = base_procedure.clone();
            procedure_replacement_draft.title = "Corrected global support procedure".into();
            let procedure_replacement =
                ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Replace {
                    draft: procedure_replacement_draft,
                }));
            let procedure_replacement_outcome = service
                .submit_support_replacement(
                    RequestId::new_v7(),
                    procedure_support_frontier,
                    procedure_pending.validation_revision_id,
                    procedure_replacement,
                )
                .await
                .unwrap();
            let evertrace_engine::HumanActionOutcome::Applied {
                current_revision_ref: procedure_replacement_revision,
                ..
            } = procedure_replacement_outcome
            else {
                panic!("procedure support replacement must apply")
            };
            let procedure_replacement_revision = procedure_replacement_revision
                .parse::<RevisionId>()
                .unwrap();
            let procedure_replacement_proposal =
                SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
                    .unwrap()
                    .proposal_revisions[&procedure_replacement_revision]
                    .clone();
            assert_eq!(
                procedure_replacement_proposal.evidence_refs,
                [procedure_pending.validation_revision_id.to_string()]
            );
            assert!(matches!(
                procedure_replacement_proposal.payload,
                ProposalPayload::Procedure(payload)
                    if matches!(payload.as_ref(), ProcedureProposalPayload::Replace { .. })
            ));
            Box::new((
                deprecate_submit_request_id,
                deprecate_submit_frontier,
                deprecate_validation_revision_id,
                deprecate_reason,
                deprecate_submit_audit,
            ))
        })
    }
    let deprecate_replay = prove_support_replacement(
        &handle,
        &service,
        &proposals,
        &first_atom,
        repository_id,
        &receipt,
        &observation,
    )
    .await;

    let mut reviewed_edit_draft = atom_draft(repository_id, &receipt, &observation);
    reviewed_edit_draft.value.text = "reviewed text before edit".into();
    reviewed_edit_draft.provenance = first_atom.provenance.clone();
    reviewed_edit_draft.source_observation_refs = first_atom.source_observation_refs.clone();
    reviewed_edit_draft.evidence_refs = first_atom.evidence_refs.clone();
    reviewed_edit_draft.supersedes_revision_refs = first_atom.supersedes_revision_refs.clone();
    reviewed_edit_draft.supports_revision_refs = first_atom.supports_revision_refs.clone();
    reviewed_edit_draft.contradicts_revision_refs = first_atom.contradicts_revision_refs.clone();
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
                target_id: Some(ProposalTargetId::Atom(first_atom.atom_id)),
                base_revision_id: Some(first_atom.revision_id),
                operation: ProposalOperation::Replace,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Replace {
                    draft: reviewed_edit_draft.clone(),
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("edit source proposal must be new")
    };
    handle.commit(edit_submit, 3).await.unwrap();
    let edit_frontier = handle.project().await.unwrap().frontier;
    assert!(matches!(
        service
            .decide_proposal(
                RequestId::new_v7(),
                edit_frontier,
                edit_proposal.proposal_id,
                edit_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&edit_proposal.fingerprint),
                HumanProposalDecision::EditAndAccept(Box::new(edit_proposal.payload.clone())),
            )
            .await,
        Err(HumanGovernanceError::InvalidInput)
    ));
    let mut edited_draft = reviewed_edit_draft.clone();
    edited_draft.value.text = "edited text accepted atomically".into();
    let edited_payload = ProposalPayload::Atom(Box::new(AtomProposalPayload::Replace {
        draft: edited_draft.clone(),
    }));
    let mut forged_payload = edited_payload.clone();
    let ProposalPayload::Atom(forged_atom) = &mut forged_payload else {
        unreachable!()
    };
    let AtomProposalPayload::Replace { draft } = forged_atom.as_mut() else {
        unreachable!()
    };
    draft.source_observation_refs.clear();
    assert!(matches!(
        service
            .decide_proposal(
                RequestId::new_v7(),
                edit_frontier,
                edit_proposal.proposal_id,
                edit_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&edit_proposal.fingerprint),
                HumanProposalDecision::EditAndAccept(Box::new(forged_payload)),
            )
            .await,
        Err(HumanGovernanceError::InvalidInput)
    ));
    let mut missing_proof_payload = edited_payload.clone();
    let ProposalPayload::Atom(missing_proof_atom) = &mut missing_proof_payload else {
        unreachable!()
    };
    let AtomProposalPayload::Replace { draft } = missing_proof_atom.as_mut() else {
        unreachable!()
    };
    draft.evidence_refs.clear();
    assert!(matches!(
        service
            .decide_proposal(
                RequestId::new_v7(),
                edit_frontier,
                edit_proposal.proposal_id,
                edit_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&edit_proposal.fingerprint),
                HumanProposalDecision::EditAndAccept(Box::new(missing_proof_payload)),
            )
            .await,
        Err(HumanGovernanceError::InvalidInput)
    ));
    assert!(matches!(
        service
            .decide_proposal(
                RequestId::new_v7(),
                edit_frontier - 1,
                edit_proposal.proposal_id,
                edit_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&edit_proposal.fingerprint),
                HumanProposalDecision::EditAndAccept(Box::new(edited_payload.clone())),
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Conflict { .. }
    ));
    let edit_candidate = make_edit_candidate(&edit_proposal, edited_payload.clone(), 4);
    let edit_canonical = edit_proposal.edit_intent_toml(&edit_candidate).unwrap();
    assert!(
        RevisionProposal::parse_edit_intent_toml(&format!("{edit_canonical}unknown_field = 1\n"))
            .is_err()
    );
    let mut forged_cohort_candidate = edit_candidate.clone();
    forged_cohort_candidate.source_cohort_refs = vec![RevisionId::new_v7().to_string()];
    forged_cohort_candidate.source_cohort_hash = forged_cohort_candidate
        .recompute_source_cohort_hash()
        .unwrap();
    forged_cohort_candidate.fingerprint = forged_cohort_candidate.recompute_fingerprint().unwrap();
    assert!(
        edit_proposal
            .validate_edit_candidate(&forged_cohort_candidate)
            .is_err()
    );
    let failed_edit_candidate = make_edit_candidate(&edit_proposal, edited_payload.clone(), 4);
    let failed_edit_canonical = edit_proposal
        .edit_intent_toml(&failed_edit_candidate)
        .unwrap();
    let failed_edit_request = RequestId::new_v7();
    let failed_command_id = CommandId::from_uuid(failed_edit_request.as_uuid()).unwrap();
    let mut capture = evertrace_capture::CaptureRuntime::open(runtime.clone()).unwrap();
    let failed_isolated = capture
        .capture_isolated(
            isolated_acceptance_input(
                &edit_proposal,
                &failed_edit_canonical,
                task_id,
                repository_id,
            ),
            failed_command_id,
            &format!("tui-{}", edit_proposal.proposal_id.as_uuid().hyphenated()),
        )
        .unwrap();
    let failed_edit_path = failed_isolated.segment.path().to_path_buf();
    drop(failed_isolated);
    handle
        .commit(
            JournalCommand::new(
                failed_command_id,
                vec![JournalEventDraft::runtime(
                    4,
                    CONFIG,
                    "s31-test-v1",
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::ObjectsProjection,
                        target_id: "edit-commit-conflict".into(),
                        algorithm_revision: "s31-test-v1".into(),
                        source_watermark: 1,
                    }),
                )],
            )
            .unwrap(),
            4,
        )
        .await
        .unwrap();
    assert!(matches!(
        service
            .decide_proposal(
                failed_edit_request,
                handle.project().await.unwrap().frontier,
                edit_proposal.proposal_id,
                edit_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&edit_proposal.fingerprint),
                HumanProposalDecision::EditAndAccept(Box::new(edited_payload.clone())),
            )
            .await,
        Err(HumanGovernanceError::Store)
    ));
    assert!(failed_edit_path.exists());
    let failed_spool =
        DurableSpool::open_read_only(runtime.spool_dir.clone(), runtime.spool_limits().unwrap())
            .unwrap();
    let failed_segment = failed_spool
        .isolated_segments(16)
        .unwrap()
        .into_iter()
        .find(|segment| segment.path() == failed_edit_path)
        .unwrap();
    failed_spool.acknowledge_segment(failed_segment, 1).unwrap();
    let edit_request = RequestId::new_v7();
    let mut capture = evertrace_capture::CaptureRuntime::open(runtime.clone()).unwrap();
    let isolated = capture
        .capture_isolated(
            isolated_acceptance_input(&edit_proposal, &edit_canonical, task_id, repository_id),
            CommandId::from_uuid(edit_request.as_uuid()).unwrap(),
            &format!("tui-{}", edit_proposal.proposal_id.as_uuid().hyphenated()),
        )
        .unwrap();
    let edit_sealed_path = isolated.segment.path().to_path_buf();
    let edit_sealed_bytes = std::fs::read(&edit_sealed_path).unwrap();
    drop(isolated);
    assert!(matches!(
        service
            .decide_proposal(
                edit_request,
                handle.project().await.unwrap().frontier,
                edit_proposal.proposal_id,
                edit_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&edit_proposal.fingerprint),
                HumanProposalDecision::EditAndAccept(Box::new(edited_payload.clone())),
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    assert!(!edit_sealed_path.exists());
    let edit_command = handle
        .committed_command(CommandId::from_uuid(edit_request.as_uuid()).unwrap())
        .await
        .unwrap()
        .unwrap();
    let edit_receipt = edit_command
        .payloads
        .iter()
        .find_map(|payload| match payload {
            JournalPayload::SourceReceiptRecorded(value) => Some(value.as_ref()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        edit_receipt.source_ref,
        edit_proposal.proposal_id.to_string()
    );
    assert_eq!(
        edit_receipt.source_revision.as_str(),
        edit_proposal.proposal_revision_id.to_string()
    );
    let edit_view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert_eq!(
        edit_view.proposals[&edit_proposal.proposal_id].status,
        ProposalStatus::Superseded
    );
    let accepted_edit = &edit_view.proposals[&edit_candidate.proposal_id];
    assert_eq!(accepted_edit.status, ProposalStatus::Accepted);
    let (edited_atom_id, edited_atom_revision_id, _) = accepted_edit
        .acceptance
        .as_ref()
        .unwrap()
        .accepted_atom()
        .unwrap();
    assert_eq!(edited_atom_id, first_atom.atom_id);
    assert_eq!(
        edit_view.atom_revisions[&edited_atom_revision_id]
            .value
            .text,
        edited_draft.value.text
    );
    let retry_frontier = handle.project().await.unwrap().frontier;
    assert!(matches!(
        service
            .decide_proposal(
                RequestId::new_v7(),
                retry_frontier,
                edit_proposal.proposal_id,
                edit_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&edit_proposal.fingerprint),
                HumanProposalDecision::EditAndAccept(Box::new(edited_payload)),
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::NoDelta { .. }
    ));
    assert_eq!(handle.project().await.unwrap().frontier, retry_frontier);
    let mut restored_edit = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&edit_sealed_path)
        .unwrap();
    restored_edit.write_all(&edit_sealed_bytes).unwrap();
    restored_edit.sync_all().unwrap();
    drop(restored_edit);
    handle.shutdown().await.unwrap();
    writer_task.await.unwrap().unwrap();
    let cold_store = store.clone();
    let writer = tokio::spawn(async move { open_writer(&cold_store).await.unwrap() })
        .await
        .unwrap();
    let (handle, writer_task) = spawn_writer(writer, 8).unwrap();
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
    Box::pin(async {
        let before_deprecate_submit_retry = handle.project().await.unwrap();
        let evertrace_engine::HumanActionOutcome::Applied {
            audit_event_ref: reopened_deprecate_audit,
            ..
        } = service
            .submit_support_deprecate(
                deprecate_replay.0,
                deprecate_replay.1,
                deprecate_replay.2,
                deprecate_replay.3.clone(),
            )
            .await
            .unwrap()
        else {
            panic!("committed support deprecate must replay after reopen")
        };
        assert_eq!(reopened_deprecate_audit, deprecate_replay.4);
        assert_eq!(
            handle.project().await.unwrap(),
            before_deprecate_submit_retry
        );
    })
    .await;
    let before_edit_reconcile = handle.project().await.unwrap();
    service.reconcile_reserved_once().await.unwrap();
    let after_edit_reconcile = handle.project().await.unwrap();
    assert_eq!(
        after_edit_reconcile.frontier,
        before_edit_reconcile.frontier
    );
    assert_eq!(
        after_edit_reconcile.rows.len(),
        before_edit_reconcile.rows.len()
    );
    assert!(!edit_sealed_path.exists());
    let first_atom = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
        .unwrap()
        .atom_revisions[&edited_atom_revision_id]
        .clone();

    let mut second_draft = atom_draft(repository_id, &receipt, &observation);
    second_draft.value.text = "second merge input".into();
    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: second_atom_proposal,
        command: second_atom_submit,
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
                    draft: second_draft,
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("second atom proposal must be new")
    };
    handle.commit(second_atom_submit, 2).await.unwrap();
    let second_atom_request = RequestId::new_v7();
    assert!(matches!(
        service
            .decide_proposal(
                second_atom_request,
                handle.project().await.unwrap().frontier,
                second_atom_proposal.proposal_id,
                second_atom_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&second_atom_proposal.fingerprint),
                HumanProposalDecision::Accept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let second_atom_revision = view.proposals[&second_atom_proposal.proposal_id]
        .acceptance
        .as_ref()
        .unwrap()
        .accepted_atom()
        .unwrap()
        .1;
    let second_atom = view.atom_revisions[&second_atom_revision].clone();
    let mut merged_revision_refs = vec![first_atom.revision_id, second_atom_revision];
    merged_revision_refs.sort();
    let mut merge_draft = atom_draft(repository_id, &receipt, &observation);
    merge_draft.value = first_atom.value.clone();
    merge_draft.source_observation_refs = first_atom.source_observation_refs.clone();
    merge_draft.evidence_refs = first_atom.evidence_refs.clone();
    merge_draft.supports_revision_refs = first_atom.supports_revision_refs.clone();
    merge_draft.contradicts_revision_refs = first_atom.contradicts_revision_refs.clone();
    merge_draft.supersedes_revision_refs = merged_revision_refs.clone();
    let ProposalResolution::Revision {
        value: merge_proposal,
        command: merge_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(2),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: Some(ProposalTargetId::Atom(first_atom.atom_id)),
                base_revision_id: Some(first_atom.revision_id),
                operation: ProposalOperation::Merge,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Merge {
                    draft: merge_draft,
                    merged_revision_refs: merged_revision_refs.clone(),
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("merge proposal must be new")
    };
    handle.commit(merge_submit, 2).await.unwrap();
    let merge_frontier = handle.project().await.unwrap().frontier;
    let (_, merge_detail) = service
        .web_proposal_review(
            merge_proposal.proposal_id,
            merge_proposal.proposal_revision_id,
            merge_frontier,
            true,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(
        merge_detail
            .review
            .as_ref()
            .is_some_and(|review| !review.plain_accept_eligible
                && review.merge_and_accept_eligible)
    );
    assert!(matches!(&merge_detail.base.as_ref().unwrap().content,
        Some(evertrace_engine::HumanSemanticContent::Atom(atom))
        if Some(atom.revision_id) == merge_proposal.base_revision_id));
    let before_plain_merge = handle.project().await.unwrap().frontier;
    assert!(matches!(
        service
            .decide_proposal(
                RequestId::new_v7(),
                before_plain_merge,
                merge_proposal.proposal_id,
                merge_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&merge_proposal.fingerprint),
                HumanProposalDecision::Accept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Unavailable {
            reason: "atomic_plain_acceptance_unavailable"
        }
    ));
    assert_eq!(handle.project().await.unwrap().frontier, before_plain_merge);
    let merge_request = RequestId::new_v7();
    assert!(matches!(
        service
            .decide_proposal(
                merge_request,
                handle.project().await.unwrap().frontier,
                merge_proposal.proposal_id,
                merge_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&merge_proposal.fingerprint),
                HumanProposalDecision::MergeAndAccept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    let merge_command = handle
        .committed_command(CommandId::from_uuid(merge_request.as_uuid()).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        merge_command
            .payloads
            .iter()
            .any(|payload| matches!(payload, JournalPayload::SourceObservationRecorded(_)))
    );
    assert_eq!(
        merge_command
            .payloads
            .iter()
            .filter(|payload| matches!(payload, JournalPayload::AtomRecorded(_)))
            .count(),
        1
    );
    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let merged_atom = &view.atoms[&first_atom.atom_id];
    assert_eq!(merged_atom.parent_revision_id, Some(first_atom.revision_id));
    assert_eq!(merged_atom.kind, first_atom.kind);
    assert_eq!(merged_atom.value, first_atom.value);
    assert_eq!(merged_atom.scope, first_atom.scope);
    assert_eq!(
        merged_atom.applicability_expr,
        first_atom.applicability_expr
    );
    assert_eq!(merged_atom.validity_interval, first_atom.validity_interval);
    assert_eq!(merged_atom.supersedes_revision_refs, merged_revision_refs);
    assert_eq!(view.atoms[&second_atom.atom_id], second_atom);

    let historical_frontier = handle.project().await.unwrap().frontier;
    let revisions = evertrace_engine::EngineService::read_metadata_batch(
        handle.clone(),
        Box::new(evertrace_domain::query::MetadataBatchQuery {
            expected_frontier: Some(historical_frontier),
            expected_data_identity: None,
            items: vec![evertrace_domain::query::MetadataReadQuery::Revisions {
                reference: evertrace_domain::query::HumanRevisionRef {
                    stable_key: format!("object:atom:atom_revision:{}", first_atom.revision_id),
                    revision_ref: first_atom.revision_id.to_string(),
                },
                after: None,
                limit: 64,
            }],
        }),
        CONFIG,
        &Default::default(),
        report.clone(),
    )
    .await
    .unwrap();
    let evertrace_domain::query::MetadataReadOutcome::Page(revisions) = revisions else {
        panic!("same-watermark immutable history must be readable");
    };
    let evertrace_domain::query::MetadataReadPage::Revisions { page } = &revisions.items[0] else {
        panic!("metadata query must retain its kind");
    };
    assert_eq!(
        page.content_state,
        evertrace_domain::query::HumanContentState::Ready
    );
    assert!(page.records.len() >= 2);
    assert!(
        page.records
            .iter()
            .all(|row| row["object_id"] == first_atom.atom_id.to_string())
    );

    let mut invalid_draft = atom_draft(repository_id, &receipt, &observation);
    invalid_draft.value.text = "invalid merge".into();
    invalid_draft.supersedes_revision_refs = vec![merged_atom.revision_id];
    let mut invalid_refs = vec![merged_atom.revision_id, second_atom.revision_id];
    invalid_refs.sort();
    let ProposalResolution::Revision {
        value: invalid_merge,
        command: invalid_merge_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(2),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: Some(ProposalTargetId::Atom(merged_atom.atom_id)),
                base_revision_id: Some(merged_atom.revision_id),
                operation: ProposalOperation::Merge,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Merge {
                    draft: invalid_draft,
                    merged_revision_refs: invalid_refs,
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("invalid merge proposal must remain reviewable")
    };
    handle.commit(invalid_merge_submit, 2).await.unwrap();
    let before_invalid = handle.project().await.unwrap().frontier;
    assert!(matches!(
        service
            .decide_proposal(
                RequestId::new_v7(),
                before_invalid,
                invalid_merge.proposal_id,
                invalid_merge.proposal_revision_id,
                &evertrace_domain::evidence::hex(&invalid_merge.fingerprint),
                HumanProposalDecision::MergeAndAccept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Unavailable { .. }
    ));
    assert_eq!(handle.project().await.unwrap().frontier, before_invalid);

    let procedure = procedure_draft(repository_id, receipt.source_receipt_id.to_string());
    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: procedure_proposal,
        command: procedure_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(3),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft: procedure.clone(),
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("procedure proposal must be new")
    };
    let mut edited_create_draft = procedure.clone();
    edited_create_draft.summary = "edited procedure create".into();
    let procedure_create_edit = make_edit_candidate(
        &procedure_proposal,
        ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
            draft: edited_create_draft,
        })),
        4,
    );
    procedure_proposal
        .validate_edit_candidate(&procedure_create_edit)
        .unwrap();
    drop(procedure_create_edit);
    handle.commit(procedure_submit, 3).await.unwrap();
    let procedure_frontier = handle.project().await.unwrap().frontier;
    let (_, procedure_review) = service
        .web_proposal_review(
            procedure_proposal.proposal_id,
            procedure_proposal.proposal_revision_id,
            procedure_frontier,
            true,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(
        procedure_review
            .review
            .as_ref()
            .is_some_and(|review| review.plain_accept_eligible
                && matches!(&review.proposal.payload, ProposalPayload::Procedure(_)))
    );
    let procedure_frontier = handle.project().await.unwrap().frontier;
    let procedure_request = RequestId::new_v7();
    assert!(matches!(
        service
            .decide_proposal(
                procedure_request,
                procedure_frontier,
                procedure_proposal.proposal_id,
                procedure_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&procedure_proposal.fingerprint),
                HumanProposalDecision::Accept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    let procedure_command = handle
        .committed_command(CommandId::from_uuid(procedure_request.as_uuid()).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        procedure_command
            .payloads
            .iter()
            .any(|payload| matches!(payload, JournalPayload::SourceReceiptRecorded(_)))
    );
    assert!(
        procedure_command
            .payloads
            .iter()
            .any(|payload| matches!(payload, JournalPayload::ProcedureRevisionRecorded(_)))
    );
    let procedure_view =
        SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let accepted_procedure = procedure_view.proposals[&procedure_proposal.proposal_id]
        .acceptance
        .as_ref()
        .unwrap();
    let (procedure_id, procedure_revision_id) = match accepted_procedure.accepted_target {
        evertrace_domain::semantic::AcceptedProposalTarget::Procedure {
            procedure_id,
            procedure_revision_id,
            ..
        } => (procedure_id, procedure_revision_id),
        _ => panic!("procedure target expected"),
    };
    let evertrace_domain::query::MetadataReadOutcome::Page(readable_procedure) =
        evertrace_engine::EngineService::read_exact_record(
            handle.clone(),
            Box::new(evertrace_domain::query::ExactRecordQuery {
                reference: evertrace_domain::query::ExactRecordRef {
                    stable_key: procedure_id.to_string(),
                    revision_ref: Some(procedure_revision_id.to_string()),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            CONFIG,
            report.clone(),
            root.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("procedure record")
    };
    assert_eq!(
        readable_procedure.content_state,
        evertrace_domain::query::HumanContentState::Ready
    );
    assert!(procedure_command.payloads.iter().any(|payload| matches!(
        payload,
        JournalPayload::ProcedureRevisionRecorded(value)
            if value.revision_id == procedure_revision_id && value.draft == procedure
    )));
    let _ = procedure_id;

    let exported = service
        .export(vec![evertrace_engine::HumanExportSelection {
            object_ref: procedure_id.to_string(),
            expected_revision_ref: Some(procedure_revision_id.to_string()),
        }])
        .await;
    assert_eq!(
        exported.status,
        evertrace_engine::HumanExportStatus::Published,
        "{exported:?}"
    );
    let document = std::fs::read_to_string(
        std::path::Path::new(exported.path.as_ref().unwrap()).join("01-object.md"),
    )
    .unwrap();
    let full_payload = procedure_command
        .payloads
        .iter()
        .find(|payload| matches!(payload, JournalPayload::ProcedureRevisionRecorded(_)))
        .unwrap();
    let full_text = serde_json::to_string_pretty(full_payload)
        .unwrap()
        .lines()
        .map(|line| format!("    {line}\n"))
        .collect::<String>();
    assert!(
        document.contains(&full_text),
        "export must include complete Procedure actions and proof refs"
    );
    let rejected = service
        .export(vec![evertrace_engine::HumanExportSelection {
            object_ref: procedure_id.to_string(),
            expected_revision_ref: Some(RevisionId::new_v7().to_string()),
        }])
        .await;
    assert_eq!(
        rejected.status,
        evertrace_engine::HumanExportStatus::Conflict
    );
    assert!(rejected.path.is_none());

    let stale_proposal = service
        .export(vec![evertrace_engine::HumanExportSelection {
            object_ref: procedure_proposal.proposal_revision_id.to_string(),
            expected_revision_ref: None,
        }])
        .await;
    assert_eq!(
        stale_proposal.status,
        evertrace_engine::HumanExportStatus::Conflict
    );
    assert!(stale_proposal.path.is_none());
    let current_proposal = service
        .export(vec![evertrace_engine::HumanExportSelection {
            object_ref: procedure_proposal.proposal_id.to_string(),
            expected_revision_ref: Some(
                procedure_view.proposals[&procedure_proposal.proposal_id]
                    .proposal_revision_id
                    .to_string(),
            ),
        }])
        .await;
    assert_eq!(
        current_proposal.status,
        evertrace_engine::HumanExportStatus::Published,
        "{current_proposal:?}"
    );

    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let mut ack_loss_draft = atom_draft(repository_id, &receipt, &observation);
    ack_loss_draft.value.text = "preserve ack-loss evidence".into();
    let ProposalResolution::Revision {
        value: identical_proposal,
        command: identical_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(4),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: Some(ProposalTargetId::Procedure(procedure_id)),
                base_revision_id: Some(procedure_revision_id),
                operation: ProposalOperation::Replace,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Replace {
                    draft: procedure,
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("identical replacement proposal must be new")
    };
    handle.commit(identical_submit, 4).await.unwrap();
    let before_identical = handle.project().await.unwrap();
    assert!(before_identical.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("procedure_revision")
            && row.object_id.as_deref() == Some(&procedure_id.to_string())
            && row.current_revision_id.as_deref() == Some(&procedure_revision_id.to_string())
            && row.publication_state.as_deref() == Some("active_probationary")
    }));
    let existing_procedure_rows = before_identical
        .data_rows()
        .filter(|row| row.object_kind.as_deref() == Some("procedure_revision"))
        .count();
    let identical_request = RequestId::new_v7();
    assert!(matches!(
        service
            .decide_proposal(
                identical_request,
                before_identical.frontier,
                identical_proposal.proposal_id,
                identical_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&identical_proposal.fingerprint),
                HumanProposalDecision::Accept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    let identical_command = handle
        .committed_command(CommandId::from_uuid(identical_request.as_uuid()).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(!identical_command.payloads.iter().any(|payload| matches!(
        payload,
        JournalPayload::ProcedureRevisionRecorded(_) | JournalPayload::ProcedureStateRecorded(_)
    )));
    assert_eq!(
        handle
            .project()
            .await
            .unwrap()
            .data_rows()
            .filter(|row| row.object_kind.as_deref() == Some("procedure_revision"))
            .count(),
        existing_procedure_rows
    );

    let (
        procedure_edit_original_id,
        procedure_edit_candidate_id,
        edited_procedure_id,
        accepted_procedure_revision_id,
    ) = Box::pin(async {
        let base_procedure = procedure_command
            .payloads
            .iter()
            .find_map(|payload| match payload {
                JournalPayload::ProcedureRevisionRecorded(value) => Some(value.as_ref().clone()),
                _ => None,
            })
            .unwrap();
        let mut reviewed_procedure_draft = base_procedure.draft.clone();
        reviewed_procedure_draft.summary = "reviewed procedure before edit".into();
        let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
        let ProposalResolution::Revision {
            value: procedure_edit_original,
            command: procedure_edit_submit,
        } = proposals
            .submit(
                &view,
                proposal_context(11),
                SubmitProposalRequest {
                    target_kind: ProposalTargetKind::Procedure,
                    target_id: Some(ProposalTargetId::Procedure(base_procedure.procedure_id)),
                    base_revision_id: Some(base_procedure.revision_id),
                    operation: ProposalOperation::Replace,
                    payload: ProposalPayload::Procedure(Box::new(
                        ProcedureProposalPayload::Replace {
                            draft: reviewed_procedure_draft.clone(),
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
            panic!("procedure edit original must be new")
        };
        handle.commit(procedure_edit_submit, 11).await.unwrap();
        let mut edited_procedure_draft = reviewed_procedure_draft;
        edited_procedure_draft.summary = "procedure edited and accepted atomically".into();
        let edited_procedure_payload =
            ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Replace {
                draft: edited_procedure_draft.clone(),
            }));
        let procedure_edit_candidate = make_edit_candidate(
            &procedure_edit_original,
            edited_procedure_payload.clone(),
            12,
        );
        let mut forged_procedure_candidate = procedure_edit_candidate.clone();
        let ProposalPayload::Procedure(forged_payload) = &mut forged_procedure_candidate.payload
        else {
            unreachable!()
        };
        let ProcedureProposalPayload::Replace { draft } = forged_payload.as_mut() else {
            unreachable!()
        };
        draft
            .evidence_refs
            .push("source:forged-procedure-edit".into());
        draft.evidence_refs.sort();
        forged_procedure_candidate.fingerprint =
            forged_procedure_candidate.recompute_fingerprint().unwrap();
        assert!(
            procedure_edit_original
                .validate_edit_candidate(&forged_procedure_candidate)
                .is_err()
        );
        let procedure_edit_request = RequestId::new_v7();
        let procedure_edit_intent = procedure_edit_original
            .edit_intent_toml(&procedure_edit_candidate)
            .unwrap();
        let mut capture = evertrace_capture::CaptureRuntime::open(runtime.clone()).unwrap();
        drop(
            capture
                .capture_isolated(
                    isolated_acceptance_input(
                        &procedure_edit_original,
                        &procedure_edit_intent,
                        task_id,
                        repository_id,
                    ),
                    CommandId::from_uuid(procedure_edit_request.as_uuid()).unwrap(),
                    &format!(
                        "tui-{}",
                        procedure_edit_original.proposal_id.as_uuid().hyphenated()
                    ),
                )
                .unwrap(),
        );
        assert!(matches!(
            service
                .decide_proposal(
                    procedure_edit_request,
                    handle.project().await.unwrap().frontier,
                    procedure_edit_original.proposal_id,
                    procedure_edit_original.proposal_revision_id,
                    &evertrace_domain::evidence::hex(&procedure_edit_original.fingerprint),
                    HumanProposalDecision::EditAndAccept(Box::new(edited_procedure_payload)),
                )
                .await
                .unwrap(),
            evertrace_engine::HumanActionOutcome::Applied { .. }
        ));
        let procedure_edit_command = handle
            .committed_command(CommandId::from_uuid(procedure_edit_request.as_uuid()).unwrap())
            .await
            .unwrap()
            .unwrap();
        let accepted_procedure_edit = procedure_edit_command
            .payloads
            .iter()
            .find_map(|payload| match payload {
                JournalPayload::RevisionProposalRecorded(value)
                    if value.proposal_id == procedure_edit_candidate.proposal_id
                        && value.status == ProposalStatus::Accepted =>
                {
                    Some(value.as_ref().clone())
                }
                _ => None,
            })
            .unwrap();
        assert!(procedure_edit_command.payloads.iter().any(|payload| {
            matches!(payload, JournalPayload::RevisionProposalRecorded(value)
            if value.proposal_id == procedure_edit_original.proposal_id
                && value.status == ProposalStatus::Superseded)
        }));
        let accepted_procedure_revision_id = match accepted_procedure_edit
            .acceptance
            .as_ref()
            .unwrap()
            .accepted_target
        {
            evertrace_domain::semantic::AcceptedProposalTarget::Procedure {
                procedure_id: accepted_id,
                procedure_revision_id,
                ..
            } if accepted_id == base_procedure.procedure_id => procedure_revision_id,
            _ => panic!("edited procedure target expected"),
        };
        assert!(procedure_edit_command.payloads.iter().any(|payload| {
            matches!(payload, JournalPayload::ProcedureRevisionRecorded(value)
            if value.procedure_id == base_procedure.procedure_id
                && value.revision_id == accepted_procedure_revision_id
                && value.draft == edited_procedure_draft)
        }));
        (
            procedure_edit_original.proposal_id,
            procedure_edit_candidate.proposal_id,
            base_procedure.procedure_id,
            accepted_procedure_revision_id,
        )
    })
    .await;

    let current_procedure = procedure_command
        .payloads
        .iter()
        .find_map(|payload| match payload {
            JournalPayload::ProcedureRevisionRecorded(value) => Some(value.as_ref().clone()),
            _ => None,
        })
        .unwrap();
    let mut suspended_draft = current_procedure.draft.clone();
    suspended_draft.title = "Suspend an independent reviewed procedure".into();
    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: suspended_create_proposal,
        command: suspended_create_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(5),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Create {
                    draft: suspended_draft,
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("independent procedure proposal must be new")
    };
    handle.commit(suspended_create_submit, 5).await.unwrap();
    let suspended_create_request = RequestId::new_v7();
    assert!(matches!(
        service
            .decide_proposal(
                suspended_create_request,
                handle.project().await.unwrap().frontier,
                suspended_create_proposal.proposal_id,
                suspended_create_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&suspended_create_proposal.fingerprint),
                HumanProposalDecision::Accept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    let suspended_create_command = handle
        .committed_command(CommandId::from_uuid(suspended_create_request.as_uuid()).unwrap())
        .await
        .unwrap()
        .unwrap();
    let current_procedure = suspended_create_command
        .payloads
        .iter()
        .find_map(|payload| match payload {
            JournalPayload::ProcedureRevisionRecorded(value) => Some(value.as_ref().clone()),
            _ => None,
        })
        .unwrap();
    let suspended_procedure_id = current_procedure.procedure_id;
    let suspended_procedure_revision_id = current_procedure.revision_id;
    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: suspended_proposal,
        command: suspended_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(6),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Procedure,
                target_id: Some(ProposalTargetId::Procedure(suspended_procedure_id)),
                base_revision_id: Some(suspended_procedure_revision_id),
                operation: ProposalOperation::Replace,
                payload: ProposalPayload::Procedure(Box::new(ProcedureProposalPayload::Replace {
                    draft: current_procedure.draft.clone(),
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("suspended-target proposal must be new")
    };
    handle.commit(suspended_submit, 6).await.unwrap();
    let (suspended_receipt, suspended_observation) =
        typed_tui_source("suspended", &suspended_proposal, task_id, repository_id);
    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProcedureAcceptanceResolution::AcceptedExisting {
        command: stale_acceptance,
        ..
    } = accept_procedure(
        &view,
        ProposalCommandContext {
            command_id: CommandId::new_v7(),
            occurred_at_us: 8,
            effective_config_hash: CONFIG,
            algorithm_revision: "s31-test-v1".into(),
        },
        suspended_proposal.proposal_id,
        ProcedureAcceptanceContext::Manual(AtomAcceptanceContext::RepositoryTui {
            observation: Box::new(suspended_observation.clone()),
            receipt: Box::new(suspended_receipt.clone()),
        }),
        Some(&current_procedure),
        Some(evertrace_domain::procedure::ProcedurePublicationState::ActiveProbationary),
        &GlobalPromotionConfig {
            atom: PromotionLevel::Manual,
            procedure: PromotionLevel::Manual,
            core_membership: PromotionLevel::Manual,
        },
    )
    .unwrap()
    else {
        panic!("active exact target must build proposal-only acceptance")
    };
    let mut support_adulterated_events = vec![
        JournalPayload::SourceReceiptRecorded(Box::new(suspended_receipt.clone())),
        JournalPayload::SourceObservationRecorded(Box::new(suspended_observation.clone())),
        JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
            source_instance_id: suspended_receipt.source_instance_id.clone(),
            source_revision: suspended_receipt.source_revision.clone(),
            source_sequence: 1,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        }),
        JournalPayload::GlobalSupportValidationRecorded(Box::new(GlobalSupportValidationEvent {
            validation_revision_id: RevisionId::new_v7(),
            support_contract_ref: RevisionId::new_v7(),
            successor_ref: suspended_procedure_revision_id.to_string(),
            dependency_generation: 1,
            state: GlobalSupportState::RevalidationPending,
            provenance_degraded: false,
            surviving_support_refs: Vec::new(),
            invalid_or_missing_refs: Vec::new(),
            trigger_refs: Vec::new(),
            validator_revision: 1,
            created_at_us: 7,
        })),
    ]
    .into_iter()
    .map(|payload| JournalEventDraft::runtime(7, CONFIG, "s31-test-v1", payload))
    .collect::<Vec<_>>();
    support_adulterated_events.extend(stale_acceptance.events().iter().cloned());
    let support_adulterated =
        JournalCommand::new(stale_acceptance.command_id(), support_adulterated_events).unwrap();
    let before_support_adulteration = handle.project().await.unwrap().frontier;
    assert!(handle.commit(support_adulterated, 7).await.is_err());
    assert_eq!(
        handle.project().await.unwrap().frontier,
        before_support_adulteration
    );
    let suspended = publication_event(
        &current_procedure,
        evertrace_domain::procedure::ProcedurePublicationState::ActiveProbationary,
        evertrace_domain::procedure::ProcedurePublicationState::Suspended,
        ProcedureStateReason::Manual,
        None,
        vec![receipt.source_receipt_id.to_string()],
        7,
    )
    .unwrap();
    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    7,
                    CONFIG,
                    "s31-test-v1",
                    JournalPayload::ProcedureStateRecorded(Box::new(suspended)),
                )],
            )
            .unwrap(),
            7,
        )
        .await
        .unwrap();
    let mut stale_events = vec![
        JournalPayload::SourceReceiptRecorded(Box::new(suspended_receipt.clone())),
        JournalPayload::SourceObservationRecorded(Box::new(suspended_observation.clone())),
        JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
            source_instance_id: suspended_receipt.source_instance_id.clone(),
            source_revision: suspended_receipt.source_revision.clone(),
            source_sequence: 1,
            confirmed_prefix_digest: None,
            earlier_prefix: None,
        }),
    ]
    .into_iter()
    .map(|payload| JournalEventDraft::runtime(8, CONFIG, "s31-test-v1", payload))
    .collect::<Vec<_>>();
    stale_events.extend(stale_acceptance.events().iter().cloned());
    let stale_command = JournalCommand::new(stale_acceptance.command_id(), stale_events).unwrap();
    let before_stale_acceptance = handle.project().await.unwrap().frontier;
    assert!(handle.commit(stale_command, 8).await.is_err());
    assert_eq!(
        handle.project().await.unwrap().frontier,
        before_stale_acceptance
    );

    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: core_proposal,
        command: core_submit,
    } = proposals
        .submit(
            &view,
            proposal_context(10),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::CoreMembership,
                target_id: None,
                base_revision_id: None,
                operation: ProposalOperation::Create,
                payload: ProposalPayload::CoreMembership(Box::new(
                    CoreMembershipProposalPayload::Create {
                        atom_revision_id: accepted_atom_revision,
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
        panic!("core proposal must be new")
    };
    handle.commit(core_submit, 10).await.unwrap();
    let core_frontier = handle.project().await.unwrap().frontier;
    let (_, core_review) = service
        .web_proposal_review(
            core_proposal.proposal_id,
            core_proposal.proposal_revision_id,
            core_frontier,
            true,
        )
        .await
        .unwrap()
        .unwrap();
    assert!(
        core_review
            .review
            .as_ref()
            .is_some_and(|review| review.plain_accept_eligible
                && matches!(&review.proposal.payload, ProposalPayload::CoreMembership(_)))
    );
    assert!(matches!(
        service
            .decide_proposal(
                RequestId::new_v7(),
                core_frontier,
                core_proposal.proposal_id,
                core_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&core_proposal.fingerprint),
                HumanProposalDecision::EditAndAccept(Box::new(core_proposal.payload.clone())),
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Unavailable {
            reason: "atomic_edit_and_accept_unavailable"
        }
    ));
    assert_eq!(handle.project().await.unwrap().frontier, core_frontier);
    let core_request = RequestId::new_v7();
    assert!(matches!(
        service
            .decide_proposal(
                core_request,
                core_frontier,
                core_proposal.proposal_id,
                core_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&core_proposal.fingerprint),
                HumanProposalDecision::Accept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    let core_command = handle
        .committed_command(CommandId::from_uuid(core_request.as_uuid()).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(
        core_command
            .payloads
            .iter()
            .any(|payload| matches!(payload, JournalPayload::SourceReceiptRecorded(_)))
    );
    assert!(
        core_command
            .payloads
            .iter()
            .any(|payload| matches!(payload, JournalPayload::CoreMembershipRecorded(_)))
    );
    let core_valid = core_command
        .payloads
        .iter()
        .find_map(|payload| match payload {
            JournalPayload::GlobalSupportValidationRecorded(value) => Some(value.clone()),
            _ => None,
        })
        .unwrap();
    fn prove_core_support_replacement_unavailable<'a>(
        handle: &'a evertrace_engine::WriterHandle,
        service: &'a HumanGovernanceService,
        current: &'a GlobalSupportValidationEvent,
        edited_payload: ProposalPayload,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>> {
        Box::pin(async move {
            let payloads =
                mark_support_pending(current, vec!["support:core-edit".into()], CONFIG, 11)
                    .unwrap();
            let pending = payloads
                .iter()
                .find_map(|payload| match payload {
                    JournalPayload::GlobalSupportValidationRecorded(value) => Some(value.clone()),
                    _ => None,
                })
                .unwrap();
            handle
                .commit(
                    JournalCommand::new(
                        CommandId::new_v7(),
                        payloads
                            .into_iter()
                            .map(|payload| {
                                JournalEventDraft::runtime(11, CONFIG, "s31-test-v1", payload)
                            })
                            .collect(),
                    )
                    .unwrap(),
                    11,
                )
                .await
                .unwrap();
            let frontier = handle.project().await.unwrap().frontier;
            assert!(
                !service
                    .web_support_actions(frontier, pending.validation_revision_id)
                    .await
                    .unwrap()
                    .0
            );
            assert!(matches!(
                service
                    .submit_support_replacement(
                        RequestId::new_v7(),
                        frontier,
                        pending.validation_revision_id,
                        edited_payload,
                    )
                    .await
                    .unwrap(),
                evertrace_engine::HumanActionOutcome::Unavailable {
                    reason: "support_replacement_target_unavailable"
                }
            ));
            assert_eq!(handle.project().await.unwrap().frontier, frontier);
        })
    }
    prove_core_support_replacement_unavailable(
        &handle,
        &service,
        &core_valid,
        core_proposal.payload.clone(),
    )
    .await;
    let replay_frontier = handle.project().await.unwrap().frontier;
    assert!(matches!(
        service
            .decide_proposal(
                RequestId::new_v7(),
                replay_frontier,
                core_proposal.proposal_id,
                core_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&core_proposal.fingerprint),
                HumanProposalDecision::Accept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::NoDelta { .. }
    ));
    assert_eq!(handle.project().await.unwrap().frontier, replay_frontier);
    assert!(
        std::fs::read_dir(runtime.spool_dir.join("main"))
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("isolated-tui"))
    );

    let forged_request = RequestId::new_v7();
    let mut capture = evertrace_capture::CaptureRuntime::open(runtime.clone()).unwrap();
    drop(
        capture
            .capture_isolated(
                isolated_acceptance_input(
                    &core_proposal,
                    "forged canonical acceptance payload",
                    task_id,
                    repository_id,
                ),
                CommandId::from_uuid(forged_request.as_uuid()).unwrap(),
                &format!("tui-{}", core_proposal.proposal_id.as_uuid().hyphenated()),
            )
            .unwrap(),
    );
    assert!(service.reconcile_reserved_once().await.is_err());
    let spool =
        DurableSpool::open_read_only(runtime.spool_dir.clone(), runtime.spool_limits().unwrap())
            .unwrap();
    let forged_segments = spool.isolated_segments(16).unwrap();
    assert_eq!(forged_segments.len(), 1);
    for segment in forged_segments {
        spool.acknowledge_segment(segment, 1).unwrap();
    }

    let view = SemanticCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: ack_loss_proposal,
        command: ack_loss_submit,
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
                    draft: ack_loss_draft,
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("ack-loss proposal must be new")
    };
    handle.commit(ack_loss_submit, 6).await.unwrap();
    let ack_request = RequestId::new_v7();
    let canonical = tui_acceptance_event_payload(
        ack_loss_proposal.proposal_id,
        ack_loss_proposal.proposal_revision_id,
        &ack_loss_proposal.fingerprint,
    );
    let mut capture = evertrace_capture::CaptureRuntime::open(runtime.clone()).unwrap();
    let isolated = capture
        .capture_isolated(
            isolated_acceptance_input(&ack_loss_proposal, &canonical, task_id, repository_id),
            CommandId::from_uuid(ack_request.as_uuid()).unwrap(),
            &format!(
                "tui-{}",
                ack_loss_proposal.proposal_id.as_uuid().hyphenated()
            ),
        )
        .unwrap();
    let sealed_path = isolated.segment.path().to_path_buf();
    let sealed_bytes = std::fs::read(&sealed_path).unwrap();
    drop(isolated);
    assert!(matches!(
        service
            .decide_proposal(
                ack_request,
                handle.project().await.unwrap().frontier,
                ack_loss_proposal.proposal_id,
                ack_loss_proposal.proposal_revision_id,
                &evertrace_domain::evidence::hex(&ack_loss_proposal.fingerprint),
                HumanProposalDecision::Accept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::NoDelta { .. }
    ));
    assert!(!sealed_path.exists());
    let mut restored = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&sealed_path)
        .unwrap();
    restored.write_all(&sealed_bytes).unwrap();
    restored.sync_all().unwrap();
    drop(restored);

    let pending_reviews =
        evertrace_engine::EngineService::read_pending_reviews(handle.clone(), None, None, 64)
            .await
            .unwrap()
            .unwrap();
    assert!(!pending_reviews.records.iter().any(|row| {
        row.pending_proposal
            .as_ref()
            .is_some_and(|proposal| proposal.status == ProposalStatus::Accepted)
    }));
    let explorer_frontier = pending_reviews.frontier;
    let current_atom_proposal_revision =
        SemanticCurrentView::from_snapshot(&handle.project().await.unwrap())
            .unwrap()
            .proposals[&atom_proposal.proposal_id]
            .proposal_revision_id;
    let proposal_stable_key = format!(
        "object:revision_proposal:revision_proposal_revision:{current_atom_proposal_revision}"
    );
    let evertrace_domain::query::MetadataReadOutcome::Page(ref_batch) =
        evertrace_engine::EngineService::read_metadata_batch(
            handle.clone(),
            Box::new(evertrace_domain::query::MetadataBatchQuery {
                expected_frontier: Some(explorer_frontier),
                expected_data_identity: None,
                items: vec![evertrace_domain::query::MetadataReadQuery::References {
                    reference: evertrace_domain::query::ExactRecordRef {
                        stable_key: proposal_stable_key.clone(),
                        revision_ref: Some(current_atom_proposal_revision.to_string()),
                    },
                    after: None,
                    limit: 32,
                }],
            }),
            CONFIG,
            &Default::default(),
            report.clone(),
        )
        .await
        .unwrap()
    else {
        panic!("proposal references")
    };
    let evertrace_domain::query::MetadataReadPage::References {
        page: proposal_refs,
    } = &ref_batch.items[0]
    else {
        panic!("proposal references page")
    };
    assert!(proposal_refs.records.iter().any(|item| {
        item.metadata
            .as_ref()
            .and_then(|meta| meta.get("object_id"))
            .and_then(|v| v.as_str())
            == Some(receipt.source_receipt_id.to_string().as_str())
    }));
    let post_restore_snapshot = handle.project().await.unwrap();
    assert!(
        post_restore_snapshot
            .data_rows()
            .any(|row| { row.object_kind.as_deref() == Some("repository") })
    );
    assert!(
        post_restore_snapshot
            .data_rows()
            .any(|row| { row.object_kind.as_deref() == Some("task") })
    );
    let worktree_row = post_restore_snapshot
        .data_rows()
        .find(|row| row.object_kind.as_deref() == Some("worktree"))
        .unwrap();
    let evertrace_domain::query::MetadataReadOutcome::Page(worktree_detail) =
        evertrace_engine::EngineService::read_exact_record(
            handle.clone(),
            Box::new(evertrace_domain::query::ExactRecordQuery {
                reference: evertrace_domain::query::ExactRecordRef {
                    stable_key: worktree_row.row_id.clone(),
                    revision_ref: worktree_row.current_revision_id.clone(),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            CONFIG,
            report.clone(),
            root.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("worktree detail")
    };
    assert_eq!(
        worktree_detail.metadata.as_ref().unwrap()["row_id"],
        worktree_row.row_id
    );
    let _ = explorer_frontier;
    handle.shutdown().await.unwrap();
    writer_task.await.unwrap().unwrap();
    let cold_store = store.clone();
    let reopened = tokio::spawn(async move { open_writer(&cold_store).await.unwrap() })
        .await
        .unwrap();
    let (reopened_handle, reopened_task) = spawn_writer(reopened, 8).unwrap();
    let before_reconcile = reopened_handle.project().await.unwrap();
    let reopened_service = HumanGovernanceService::with_acceptance(
        reopened_handle.clone(),
        CONFIG,
        runtime.clone(),
        GlobalPromotionConfig {
            atom: PromotionLevel::Manual,
            procedure: PromotionLevel::Manual,
            core_membership: PromotionLevel::Manual,
        },
    )
    .with_session_report(report.clone());
    reopened_service.reconcile_reserved_once().await.unwrap();
    let rebuilt = reopened_handle.project().await.unwrap();
    assert_eq!(rebuilt.frontier, before_reconcile.frontier);
    assert_eq!(rebuilt.rows.len(), before_reconcile.rows.len());
    assert!(!sealed_path.exists());
    assert!(!edit_sealed_path.exists());
    let rebuilt_view = SemanticCurrentView::from_snapshot(&rebuilt).unwrap();
    assert_eq!(
        rebuilt_view.proposals[&atom_proposal.proposal_id].status,
        ProposalStatus::Accepted
    );
    assert_eq!(
        rebuilt_view.proposals[&procedure_proposal.proposal_id].status,
        ProposalStatus::Accepted
    );
    assert_eq!(
        rebuilt_view.proposals[&core_proposal.proposal_id].status,
        ProposalStatus::Accepted
    );
    assert_eq!(
        rebuilt_view.proposals[&ack_loss_proposal.proposal_id].status,
        ProposalStatus::Accepted
    );
    assert_eq!(
        rebuilt_view.proposals[&edit_proposal.proposal_id].status,
        ProposalStatus::Superseded
    );
    assert_eq!(
        rebuilt_view.proposals[&edit_candidate.proposal_id].status,
        ProposalStatus::Accepted
    );
    assert_eq!(
        rebuilt_view.proposals[&procedure_edit_original_id].status,
        ProposalStatus::Superseded
    );
    assert_eq!(
        rebuilt_view.proposals[&procedure_edit_candidate_id].status,
        ProposalStatus::Accepted
    );
    assert!(rebuilt.data_rows().any(|row| {
        row.object_kind.as_deref() == Some("procedure_revision")
            && row.object_id.as_deref() == Some(&edited_procedure_id.to_string())
            && row.current_revision_id.as_deref()
                == Some(&accepted_procedure_revision_id.to_string())
            && row.payload_json.as_deref().is_some_and(|payload| {
                matches!(
                    serde_json::from_str::<JournalPayload>(payload),
                    Ok(JournalPayload::ProcedureRevisionRecorded(value))
                        if value.draft.summary == "procedure edited and accepted atomically"
                )
            })
    }));

    let current_atom = rebuilt_view.atoms[&first_atom.atom_id].clone();
    let mut wrong_source_reviewed_draft = atom_draft(repository_id, &receipt, &observation);
    wrong_source_reviewed_draft.value.text = "wrong-source reviewed text".into();
    wrong_source_reviewed_draft.provenance = current_atom.provenance.clone();
    wrong_source_reviewed_draft.source_observation_refs =
        current_atom.source_observation_refs.clone();
    wrong_source_reviewed_draft.evidence_refs = current_atom.evidence_refs.clone();
    wrong_source_reviewed_draft.supersedes_revision_refs =
        current_atom.supersedes_revision_refs.clone();
    wrong_source_reviewed_draft.supports_revision_refs =
        current_atom.supports_revision_refs.clone();
    wrong_source_reviewed_draft.contradicts_revision_refs =
        current_atom.contradicts_revision_refs.clone();
    let ProposalResolution::Revision {
        value: wrong_source_original,
        command: wrong_source_original_command,
    } = proposals
        .submit(
            &rebuilt_view,
            proposal_context(20),
            SubmitProposalRequest {
                target_kind: ProposalTargetKind::Atom,
                target_id: Some(ProposalTargetId::Atom(current_atom.atom_id)),
                base_revision_id: Some(current_atom.revision_id),
                operation: ProposalOperation::Replace,
                payload: ProposalPayload::Atom(Box::new(AtomProposalPayload::Replace {
                    draft: wrong_source_reviewed_draft.clone(),
                })),
                evidence_refs: vec![receipt.source_receipt_id.to_string()],
                source_cohort_refs: vec![receipt.source_receipt_id.to_string()],
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::Agent,
            },
        )
        .unwrap()
    else {
        panic!("wrong-source original must be new")
    };
    reopened_handle
        .commit(wrong_source_original_command, 20)
        .await
        .unwrap();
    let mut wrong_source_edited_draft = wrong_source_reviewed_draft;
    wrong_source_edited_draft.value.text = "wrong-source accepted text".into();
    let wrong_source_payload = ProposalPayload::Atom(Box::new(AtomProposalPayload::Replace {
        draft: wrong_source_edited_draft,
    }));
    let view =
        SemanticCurrentView::from_snapshot(&reopened_handle.project().await.unwrap()).unwrap();
    let ProposalResolution::Revision {
        value: wrong_source_reviewed,
        command: wrong_source_reviewed_command,
    } = proposals
        .submit(
            &view,
            proposal_context(21),
            SubmitProposalRequest {
                target_kind: wrong_source_original.target_kind,
                target_id: wrong_source_original.target_id,
                base_revision_id: wrong_source_original.base_revision_id,
                operation: wrong_source_original.operation,
                payload: wrong_source_payload.clone(),
                evidence_refs: wrong_source_original.evidence_refs.clone(),
                source_cohort_refs: wrong_source_original.source_cohort_refs.clone(),
                eligibility: ProposalEligibility::ManualRequired,
                created_by: ProposalCreatedBy::User,
            },
        )
        .unwrap()
    else {
        panic!("wrong-source reviewed proposal must be new")
    };
    wrong_source_original
        .validate_edit_candidate(&wrong_source_reviewed)
        .unwrap();
    reopened_handle
        .commit(wrong_source_reviewed_command, 21)
        .await
        .unwrap();
    assert!(matches!(
        reopened_service
            .decide_proposal(
                RequestId::new_v7(),
                reopened_handle.project().await.unwrap().frontier,
                wrong_source_original.proposal_id,
                wrong_source_original.proposal_revision_id,
                &evertrace_domain::evidence::hex(&wrong_source_original.fingerprint),
                HumanProposalDecision::Reject,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    let wrong_source_accept_request = RequestId::new_v7();
    assert!(matches!(
        reopened_service
            .decide_proposal(
                wrong_source_accept_request,
                reopened_handle.project().await.unwrap().frontier,
                wrong_source_reviewed.proposal_id,
                wrong_source_reviewed.proposal_revision_id,
                &evertrace_domain::evidence::hex(&wrong_source_reviewed.fingerprint),
                HumanProposalDecision::Accept,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    let wrong_source_accept_command = reopened_handle
        .committed_command(CommandId::from_uuid(wrong_source_accept_request.as_uuid()).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(wrong_source_accept_command.payloads.iter().any(|payload| {
        matches!(payload, JournalPayload::SourceReceiptRecorded(value)
            if value.source_ref == wrong_source_reviewed.proposal_id.to_string()
                && value.source_ref != wrong_source_original.proposal_id.to_string())
    }));

    let wrong_source_intent = wrong_source_original
        .edit_intent_toml(&wrong_source_reviewed)
        .unwrap();
    let wrong_source_edit_request = RequestId::new_v7();
    let mut capture = evertrace_capture::CaptureRuntime::open(runtime.clone()).unwrap();
    let isolated = capture
        .capture_isolated(
            isolated_acceptance_input(
                &wrong_source_original,
                &wrong_source_intent,
                task_id,
                repository_id,
            ),
            CommandId::from_uuid(wrong_source_edit_request.as_uuid()).unwrap(),
            &format!(
                "tui-{}",
                wrong_source_original.proposal_id.as_uuid().hyphenated()
            ),
        )
        .unwrap();
    let stale_edit_path = isolated.segment.path().to_path_buf();
    drop(isolated);
    assert!(matches!(
        reopened_service
            .decide_proposal(
                wrong_source_edit_request,
                reopened_handle.project().await.unwrap().frontier,
                wrong_source_original.proposal_id,
                wrong_source_original.proposal_revision_id,
                &evertrace_domain::evidence::hex(&wrong_source_original.fingerprint),
                HumanProposalDecision::EditAndAccept(Box::new(wrong_source_payload)),
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Conflict { .. }
    ));
    assert!(stale_edit_path.exists());
    let before_stale_reconcile = reopened_handle.project().await.unwrap();
    reopened_service.reconcile_reserved_once().await.unwrap();
    let after_stale_reconcile = reopened_handle.project().await.unwrap();
    assert_eq!(
        after_stale_reconcile.frontier,
        before_stale_reconcile.frontier
    );
    assert!(!stale_edit_path.exists());
    // A global object's source repository must remain in the access closure.
    let global = SemanticCurrentView::from_snapshot(&reopened_handle.project().await.unwrap())
        .unwrap()
        .atoms
        .into_values()
        .find(|atom| atom.scope == AtomScope::Global)
        .unwrap();
    let evertrace_domain::query::MetadataReadOutcome::Page(global_read) =
        evertrace_engine::EngineService::read_exact_record(
            reopened_handle.clone(),
            Box::new(evertrace_domain::query::ExactRecordQuery {
                reference: evertrace_domain::query::ExactRecordRef {
                    stable_key: format!("object:atom:atom_revision:{}", global.revision_id),
                    revision_ref: Some(global.revision_id.to_string()),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            CONFIG,
            report.clone(),
            root.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("global atom record")
    };
    assert_eq!(
        global_read.content_state,
        evertrace_domain::query::HumanContentState::Ready
    );
    // This source's only repository scope is on its EvidenceSurface.
    let (mut surface_receipt, surface_observation) =
        self::source("surface-context-scope", task_id, repository_id);
    surface_receipt.task_id = None;
    surface_receipt.repository_instance_id = None;
    let surface_ref = surface_observation.source_observation_id.to_string();
    let surface_fact = evertrace_domain::evidence::EvidenceSurface {
        source_observation_revision_ref: surface_observation.source_observation_id,
        source_role: surface_observation.source_role,
        content_trust: surface_observation.content_trust,
        instruction_authority: evertrace_domain::evidence::InstructionAuthority::None,
        task_id: None,
        repository_instance_id: Some(repository_id),
        worktree_instance_id: None,
        event_time_us: 1,
        recorded_at_us: 1,
        source_sequence: 1,
        capture_completeness: surface_observation.capture_completeness,
        canonicalization_version: 1,
        span_hash: evertrace_domain::evidence::hex(
            &evertrace_domain::evidence::evidence_span_hash(
                surface_observation.source_observation_id,
                1,
                "reviewed evidence",
            )
            .unwrap(),
        ),
        projection_generation: 1,
        protected_text: "reviewed evidence".into(),
    };
    reopened_handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![
                    JournalPayload::SourceIngestWatermark(SourceIngestWatermark {
                        source_instance_id: surface_receipt.source_instance_id.clone(),
                        source_revision: surface_receipt.source_revision.clone(),
                        source_sequence: 1,
                        confirmed_prefix_digest: None,
                        earlier_prefix: None,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::EvidenceSurface,
                        target_id: surface_ref.clone(),
                        algorithm_revision: "s31-test-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::PhysicalNormalization,
                        target_id: surface_ref.clone(),
                        algorithm_revision: "s31-test-v1".into(),
                        source_watermark: 1,
                    }),
                    JournalPayload::SourceReceiptRecorded(Box::new(surface_receipt)),
                    JournalPayload::SourceObservationRecorded(Box::new(surface_observation)),
                    JournalPayload::EvidenceSurfaceRecorded(Box::new(surface_fact)),
                ]
                .into_iter()
                .map(|payload| JournalEventDraft::runtime(1, CONFIG, "s31-test-v1", payload))
                .collect(),
            )
            .unwrap(),
            1,
        )
        .await
        .unwrap();
    let reference = &surface_ref;
    let evertrace_domain::query::MetadataReadOutcome::Page(surface_allowed) =
        evertrace_engine::EngineService::read_exact_record(
            reopened_handle.clone(),
            Box::new(evertrace_domain::query::ExactRecordQuery {
                reference: evertrace_domain::query::ExactRecordRef {
                    stable_key: reference.clone(),
                    revision_ref: Some(reference.clone()),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            CONFIG,
            report.clone(),
            root.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("surface source facts")
    };
    assert_eq!(
        surface_allowed.content_state,
        evertrace_domain::query::HumanContentState::Ready
    );
    assert!(surface_allowed.info.is_some());
    // Trust revocation is durable; exercise it after the acceptance scenario.
    std::fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"untrusted\"\n",
            serde_json::to_string(&repository_path).unwrap()
        ),
    )
    .unwrap();
    let evertrace_domain::query::MetadataReadOutcome::Page(denied) =
        evertrace_engine::EngineService::read_exact_record(
            reopened_handle.clone(),
            Box::new(evertrace_domain::query::ExactRecordQuery {
                reference: evertrace_domain::query::ExactRecordRef {
                    stable_key: format!("object:atom:atom_revision:{}", first_atom.revision_id),
                    revision_ref: Some(first_atom.revision_id.to_string()),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            CONFIG,
            report.clone(),
            root.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("denied atom record")
    };
    assert_eq!(
        denied.content_state,
        evertrace_domain::query::HumanContentState::AccessDenied
    );
    let evertrace_domain::query::MetadataReadOutcome::Page(global_denied) =
        evertrace_engine::EngineService::read_exact_record(
            reopened_handle.clone(),
            Box::new(evertrace_domain::query::ExactRecordQuery {
                reference: evertrace_domain::query::ExactRecordRef {
                    stable_key: format!("object:atom:atom_revision:{}", global.revision_id),
                    revision_ref: Some(global.revision_id.to_string()),
                },
                field: None,
                range: None,
                expected_data_identity: None,
                expected_selection: None,
            }),
            CONFIG,
            report.clone(),
            root.path().join("cas"),
        )
        .await
        .unwrap()
    else {
        panic!("denied global atom record")
    };
    assert_eq!(
        global_denied.content_state,
        evertrace_domain::query::HumanContentState::AccessDenied
    );
    for reference in [&observation_ref, &surface_ref] {
        let evertrace_domain::query::MetadataReadOutcome::Page(source_denied) =
            evertrace_engine::EngineService::read_exact_record(
                reopened_handle.clone(),
                Box::new(evertrace_domain::query::ExactRecordQuery {
                    reference: evertrace_domain::query::ExactRecordRef {
                        stable_key: reference.clone(),
                        revision_ref: Some(reference.clone()),
                    },
                    field: None,
                    range: None,
                    expected_data_identity: None,
                    expected_selection: None,
                }),
                CONFIG,
                report.clone(),
                root.path().join("cas"),
            )
            .await
            .unwrap()
        else {
            panic!("source read")
        };
        assert_eq!(
            source_denied.content_state,
            evertrace_domain::query::HumanContentState::AccessDenied
        );
        assert!(source_denied.info.is_none() && source_denied.window.is_none());
    }
    let snapshot = reopened_handle.project().await.unwrap();
    let target = evertrace_domain::purge::ObjectDeletionTarget::Procedure { procedure_id };
    let preview = evertrace_store::object_deletion_preview(&snapshot, target).unwrap();
    assert!(matches!(
        reopened_service
            .forget_object(
                RequestId::new_v7(),
                snapshot.frontier,
                target,
                preview.exact_revision_ids,
                preview.deletion_generation,
            )
            .await
            .unwrap(),
        evertrace_engine::HumanActionOutcome::Applied { .. }
    ));
    let forgotten = reopened_service
        .export(vec![evertrace_engine::HumanExportSelection {
            object_ref: procedure_id.to_string(),
            expected_revision_ref: None,
        }])
        .await;
    assert!(
        matches!(
            forgotten.status,
            evertrace_engine::HumanExportStatus::Conflict
                | evertrace_engine::HumanExportStatus::Denied
        ),
        "{forgotten:?}"
    );
    assert!(forgotten.path.is_none());
    let after_forget_frontier = reopened_handle.project().await.unwrap().frontier;
    let evertrace_domain::query::MetadataReadOutcome::Page(memories_after_forget) =
        evertrace_engine::EngineService::read_metadata_batch(
            reopened_handle.clone(),
            Box::new(evertrace_domain::query::MetadataBatchQuery {
                expected_frontier: Some(after_forget_frontier),
                expected_data_identity: None,
                items: vec![evertrace_domain::query::MetadataReadQuery::Memories {
                    query: Box::new(evertrace_domain::query::MemoryBrowseQuery {
                        selection: evertrace_domain::query::MemoryScopeSelection::All,
                        include_global: false,
                        kind: evertrace_domain::query::MemoryReadingKind::All,
                        order: evertrace_domain::query::MemoryBrowseOrder::RecordedNewest,
                        epistemic_status: None,
                        authority: None,
                        atom_lifecycle: None,
                        time_range: None,
                    }),
                    after: None,
                    limit: 32,
                }],
            }),
            CONFIG,
            &Default::default(),
            report.clone(),
        )
        .await
        .unwrap()
    else {
        panic!("memories after forget")
    };
    assert!(!memories_after_forget.items.is_empty());
    reopened_handle.shutdown().await.unwrap();
    reopened_task.await.unwrap().unwrap();
}

async fn protected_archive_export(
    root: &Path,
    transcript: &Path,
    report: std::sync::Arc<tokio::sync::RwLock<Option<evertrace_codex::HostProbeReport>>>,
    session: &str,
) {
    // Exercise a source-only archive through the existing import pipeline.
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
        let progress = Box::pin(worker.process_checkpoint(
            &source,
            evertrace_engine::SessionImportBudget {
                max_bytes: 256 * 1024,
                max_records: 16,
                max_work_time: std::time::Duration::from_millis(250),
            },
        ))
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
                if evertrace_store::is_session_import_source(receipt.source_instance_id.as_str()))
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
    let archived_export = import_service.export(selection.clone()).await;
    assert_eq!(
        archived_export.status,
        evertrace_engine::HumanExportStatus::Published,
        "{archived_export:?}"
    );
    // A Task can mention another source without making that source authority
    // for the directly selected source's directory/session/time presentation.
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
    let header = serde_json::json!({"timestamp":"2026-09-09T00:00:00Z", "type":"session_meta", "payload":{"id":session,"session_id":session,"cwd":root.path()}});
    let mut records = format!("{header}\n");
    // Session metadata is itself an imported observation: fifteen messages
    // produce a full sixteen-row Capture page with real receipt cycles.
    for index in 1..=15 {
        let message = serde_json::json!({"timestamp":format!("2026-09-09T00:00:{index:02}Z"), "type":"event_msg", "payload":{"type":"user_message","message":format!("original removed, archive retained {index}")}});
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
    Box::pin(protected_archive_export(
        root.path(),
        &transcript,
        std::sync::Arc::new(tokio::sync::RwLock::new(Some(report))),
        session,
    ))
    .await;
}

#[tokio::test]
async fn plain_accept_uses_one_real_command_for_atom_procedure_and_core() {
    Box::pin(plain_accept_uses_one_real_command_for_atom_procedure_and_core_inner()).await;
}
