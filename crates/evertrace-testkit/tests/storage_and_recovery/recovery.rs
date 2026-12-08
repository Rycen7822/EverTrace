use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    str::FromStr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use evertrace_capture::{
    CaptureOutcome, CaptureRecordInput, CaptureRuntime, CasDigest, CasError, CasStore,
    DeviceKeyStore, DurableSpool, MaintenanceFence, RecoveryGateMode, RecoveryPreflightCandidate,
    RuntimeSnapshot, SpoolError, SpoolLimits, SpoolRecord,
};
use evertrace_codex::recovery::{
    DestructiveCommandInput, ProtectedPath, ProtectedPathKind, classify_codex_pretool_candidate,
    classify_destructive_command,
};
use evertrace_domain::{
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceSourceKind,
        HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceRevisionMode, SourceRole,
    },
    ids::{
        AttemptId, CaptureReceiptId, CasId, CommandId, CompetingAttemptGroupId, ExecutionLaneId,
        OperationId, RecoveryApplicationId, RecoveryCaptureRequestId, RepositoryId, ScopeEffectId,
        SourceObservationId, WorktreeId, WorktreeSnapshotId,
    },
    repository::{
        DestructiveClass, DestructiveDetectionStatus, FilesystemIdentity, GitObjectFormat,
        GitOperation, GitRegistrationState, OrderingIntegrity, PathObservation,
        RECOVERY_ANCHOR_VERIFIER_VERSION, RecoveryAnchorVerifierReceipt, RecoveryApplication,
        RecoveryApplicationKind, RecoveryApplicationStatus, RecoveryAttemptAnchorClaim,
        RecoveryCaptureRequest, RecoveryCaptureStatus, RecoveryConfinedFileIdentity,
        RecoveryInputDeliveryKind, RecoveryInputDeliveryState, RecoveryOmissionReason,
        RecoveryReasonCode, RecoveryRequestStatus, RecoveryVerificationOutcome,
        RecoveryVerifierReceipt, RepositoryInstance, SnapshotCaptureStatus, UntrackedCaptureScope,
        WorktreeInstance, WorktreeKind, WorktreeLifecycle, WorktreeSnapshot,
    },
    revision::RevisionId,
    work::{
        CompetingAttemptGroup, CompetingConflictKind, CompetingResolutionStatus, PhaseContract,
        PhaseKind, StrategyContract, Task, TaskIdentityConfidence, TaskLifecycle,
        TaskScopeMembership, Workstream, WorkstreamStatus,
    },
};
use evertrace_engine::{
    RecoveryBarrierService, RecoveryBudget, RecoveryCaptureFacts, RecoveryCaptureItem,
    RecoveryItemKind, capture_recovery_bundle_until, pending_request_command,
    publish_recovery_runtime,
    repository::{ProbeLimits, probe_recovery_capture_scoped_pinned},
    spawn_writer, terminal_capture_command,
    work::attempt::new_attempt,
};
use evertrace_protocol::{
    LocalServer, ServerOptions,
    command::RecoveryBarrierLocator,
    dto::{MAX_FRAME_SIZE, PROTOCOL_VERSION},
    envelope::{ClientEnvelope, ServerEnvelope},
    error::SyncProtocolError,
    frame::{read_frame_sync, write_frame_sync},
    handshake::HandshakeAck,
    request_recovery_barrier_sync,
    response::{RecoveryTerminalResponse, Response},
};
use evertrace_store::{
    EventScope, JournalCommand, JournalEventDraft, JournalPayload, JournalWriter, SourceKind,
    projections::{RecoveryCurrentState, RecoveryCurrentView},
};
use tempfile::TempDir;

fn revision() -> RevisionId {
    RevisionId::new_v7()
}

fn repository_id() -> RepositoryId {
    RepositoryId::from_uuid(revision().as_uuid()).unwrap()
}

fn worktree_id() -> WorktreeId {
    WorktreeId::from_uuid(revision().as_uuid()).unwrap()
}

fn snapshot_id() -> WorktreeSnapshotId {
    WorktreeSnapshotId::from_uuid(revision().as_uuid()).unwrap()
}

fn request_id() -> RecoveryCaptureRequestId {
    RecoveryCaptureRequestId::from_uuid(revision().as_uuid()).unwrap()
}

fn application_id() -> RecoveryApplicationId {
    RecoveryApplicationId::from_uuid(revision().as_uuid()).unwrap()
}

fn runtime_snapshot(
    root: &Path,
    generation: u64,
    limits: SpoolLimits,
    gate: RecoveryGateMode,
    timeout_ms: u32,
) -> RuntimeSnapshot {
    RuntimeSnapshot::for_data_dir(
        root,
        generation,
        limits,
        evertrace_capture::RecoverySnapshotSettings {
            gate,
            preflight_timeout_ms: timeout_ms,
            effective_config_hash: [7; 32],
            adapter_manifest_id: (gate == RecoveryGateMode::Active).then(|| "adapter-s16".into()),
            classifier_revision: evertrace_codex::recovery::RECOVERY_CLASSIFIER_REVISION,
            max_bundle_bytes: 4 << 20,
            max_untracked_file_bytes: 1 << 20,
            max_untracked_total_bytes: 2 << 20,
            recall_cue_gate: evertrace_capture::RecallCueGateMode::Disabled,
            recall_cue_adapter_manifest_id: None,
        },
    )
    .unwrap()
}

fn pending() -> RecoveryCaptureRequest {
    RecoveryCaptureRequest {
        recovery_capture_request_id: request_id(),
        request_revision_id: revision(),
        parent_request_revision_id: None,
        trigger_event_id: "tool-use-a".into(),
        repository_instance_id: repository_id(),
        worktree_instance_id: worktree_id(),
        pre_operation_snapshot_id: None,
        command_fingerprint: "ab".repeat(32),
        destructive_class: DestructiveClass::GitResetHard,
        untracked_capture_scope: UntrackedCaptureScope::Standard,
        detection_status: DestructiveDetectionStatus::Matched,
        request_status: RecoveryRequestStatus::Pending,
        recovery_bundle_id: None,
        reason_codes: Vec::new(),
        started_at_us: 10,
        finished_at_us: None,
        effective_config_hash: [7; 32],
    }
}

fn preflight(request: &RecoveryCaptureRequest, cwd: &Path) -> RecoveryPreflightCandidate {
    RecoveryPreflightCandidate {
        pending_command_id: CommandId::new_v7(),
        recovery_capture_request_id: request.recovery_capture_request_id,
        pending_revision_id: request.request_revision_id,
        observed_cwd: cwd.to_string_lossy().into_owned(),
        classifier_revision: evertrace_codex::recovery::RECOVERY_CLASSIFIER_REVISION,
        adapter_manifest_id: "adapter-s16".into(),
    }
}

fn repository_seed_command(request: &RecoveryCaptureRequest, path: &Path) -> JournalCommand {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let path = path.to_string_lossy().into_owned();
    let git_metadata = std::fs::metadata(format!("{path}/.git")).ok();
    let observation = |value: &str, evidence: &str| PathObservation {
        path: value.into(),
        first_observed_at_us: 1,
        last_observed_at_us: 1,
        evidence_refs: vec![evidence.into()],
    };
    let repository = RepositoryInstance {
        user_disabled: false,
        capability_state: None,
        repository_id: request.repository_instance_id,
        repository_revision: 1,
        predecessor_revision: None,
        current_path: path.clone(),
        path_history: vec![observation(&path, "repo-path")],
        git_common_dir_path: Some(format!("{path}/.git")),
        common_dir_filesystem: Some(FilesystemIdentity {
            #[cfg(unix)]
            device: git_metadata.as_ref().map_or(1, MetadataExt::dev),
            #[cfg(not(unix))]
            device: 1,
            #[cfg(unix)]
            inode: git_metadata.as_ref().map_or(1, MetadataExt::ino),
            #[cfg(not(unix))]
            inode: 1,
        }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec!["repo-identity".into()],
        recorded_at_us: 1,
    };
    let worktree = WorktreeInstance {
        worktree_instance_id: request.worktree_instance_id,
        worktree_revision: 1,
        predecessor_revision: None,
        repository_instance_id: request.repository_instance_id,
        kind: WorktreeKind::Main,
        lifecycle: WorktreeLifecycle::Active,
        current_path: Some(path.clone()),
        path_history: vec![observation(&path, "worktree-path")],
        git_admin_path_history: vec![observation(&format!("{path}/.git"), "worktree-admin")],
        git_registration_state: GitRegistrationState::Registered,
        current_snapshot_id: None,
        created_event_ref: "worktree-created".into(),
        terminal_event_ref: None,
        recreated_from_worktree_instance_id: None,
        recorded_at_us: 1,
    };
    let event = |payload| JournalEventDraft {
        occurred_at_us: 1,
        source_kind: SourceKind::System,
        scope: EventScope {
            repository_id: Some(request.repository_instance_id.to_string()),
            worktree_id: Some(request.worktree_instance_id.to_string()),
            ..EventScope::default()
        },
        causation_id: None,
        correlation_id: None,
        effective_config_hash: request.effective_config_hash,
        algorithm_revision: "s16-test-seed".into(),
        payload,
    };
    JournalCommand::new(
        CommandId::new_v7(),
        vec![
            event(JournalPayload::RepositoryInstanceRecorded(Box::new(
                repository,
            ))),
            event(JournalPayload::WorktreeInstanceRecorded(Box::new(worktree))),
        ],
    )
    .unwrap()
}

fn linked_worktree_seed_command(
    request: &RecoveryCaptureRequest,
    worktree_instance_id: WorktreeId,
    path: &Path,
    git_admin_path: &str,
) -> JournalCommand {
    let path = path.to_string_lossy().into_owned();
    let observation = |value: &str, evidence: &str| PathObservation {
        path: value.into(),
        first_observed_at_us: 2,
        last_observed_at_us: 2,
        evidence_refs: vec![evidence.into()],
    };
    let worktree = WorktreeInstance {
        worktree_instance_id,
        worktree_revision: 1,
        predecessor_revision: None,
        repository_instance_id: request.repository_instance_id,
        kind: WorktreeKind::Linked,
        lifecycle: WorktreeLifecycle::Active,
        current_path: Some(path.clone()),
        path_history: vec![observation(&path, "linked-worktree-path")],
        git_admin_path_history: vec![observation(git_admin_path, "linked-worktree-admin")],
        git_registration_state: GitRegistrationState::Registered,
        current_snapshot_id: None,
        created_event_ref: "linked-worktree-created".into(),
        terminal_event_ref: None,
        recreated_from_worktree_instance_id: None,
        recorded_at_us: 2,
    };
    JournalCommand::new(
        CommandId::new_v7(),
        vec![JournalEventDraft {
            occurred_at_us: 2,
            source_kind: SourceKind::System,
            scope: EventScope {
                repository_id: Some(request.repository_instance_id.to_string()),
                worktree_id: Some(worktree_instance_id.to_string()),
                ..EventScope::default()
            },
            causation_id: None,
            correlation_id: None,
            effective_config_hash: request.effective_config_hash,
            algorithm_revision: "s16-linked-seed".into(),
            payload: JournalPayload::WorktreeInstanceRecorded(Box::new(worktree)),
        }],
    )
    .unwrap()
}

fn snapshot(worktree_instance_id: WorktreeId) -> WorktreeSnapshot {
    WorktreeSnapshot {
        worktree_snapshot_id: snapshot_id(),
        worktree_instance_id,
        head_oid: None,
        tree_oid: None,
        branch_ref: None,
        detached_head: false,
        tracked_diff_digest: None,
        index_digest: None,
        untracked_manifest_digest: None,
        relevant_anchor_digests: Vec::new(),
        dependency_fingerprints: Vec::new(),
        toolchain_fingerprint: None,
        git_operation: GitOperation::None,
        captured_at_us: 20,
        evidence_refs: vec!["pre-operation-probe".into()],
        capture_status: SnapshotCaptureStatus::Complete,
        omission_reasons: Vec::new(),
    }
}

fn unavailable_correlation() -> HostCorrelationEvidence {
    HostCorrelationEvidence {
        occurrence_schema_version: 1,
        host_instance_id: None,
        host_trace_lineage_id: None,
        host_lane_key: None,
        canonical_event_family: None,
        native_request_id: None,
        physical_execution_ordinal: None,
        pairing_role: ObservationRole::Intent,
        field_provenance: Vec::new(),
        adapter_manifest_ref: "adapter-s16".into(),
        adapter_revision: 1,
        strong_gate_receipt_ref: None,
        admission: CorrelationAdmission::Unavailable,
        partial_correlation_ref: None,
        possible_duplicate_group_id: None,
    }
}

fn capture_input(request: &RecoveryCaptureRequest) -> CaptureRecordInput {
    CaptureRecordInput {
        source_local_evidence: None,
        spool_record_id: Some("physical-spool-record".into()),
        source_observation_id_hint: None,
        source_instance_id: "source-s16".into(),
        source_revision: "revision-1".into(),
        source_record_identity: Some("pretool-request-1".into()),
        identity_strength: Some(IdentityStrength::StableNative),
        source_kind: EvidenceSourceKind::CodexHook,
        identity_domain: "codex-hook-v1".into(),
        source_ref: "source-s16".into(),
        session_ref: "session-s16".into(),
        turn_ref: Some("turn-s16".into()),
        tool_ref: Some("tool-s16".into()),
        source_sequence: 1,
        source_sequence_origin: None,
        task_id: None,
        repository_instance_id: Some(request.repository_instance_id.to_string()),
        worktree_instance_id: Some(request.worktree_instance_id.to_string()),
        source_byte_range: None,
        source_revision_mode: SourceRevisionMode::Append,
        previous_source_revision: None,
        close_watermark: None,
        observation_role: ObservationRole::Intent,
        correlation: unavailable_correlation(),
        scope_effect_claims: Vec::new(),
        lifecycle: None,
        unsupported_record_classification: None,
        source_role: SourceRole::Tool,
        content_trust: ContentTrust::Observed,
        capture_completeness: CaptureCompleteness::Partial,
        surface_eligible: true,
        adapter_revision: 1,
        adapter_manifest_ref: "adapter-s16".into(),
        eligible_event_manifest_ref: "eligible-s16".into(),
        parser_revision: 1,
        canonicalization_revision: 1,
        event_time_us: Some(10),
        event_time_provenance: None,
        raw_payload: br#"{"program":"git","args":["reset","--hard"],"cwd":"/tmp/worktree"}"#
            .to_vec(),
    }
}

fn capture_input_at(request: &RecoveryCaptureRequest, cwd: &Path) -> CaptureRecordInput {
    capture_input_for_git(request, cwd, &["reset", "--hard"])
}

fn capture_input_for_git(
    request: &RecoveryCaptureRequest,
    cwd: &Path,
    args: &[&str],
) -> CaptureRecordInput {
    let mut input = capture_input(request);
    input.raw_payload = serde_json::to_vec(&serde_json::json!({
        "program": "git",
        "args": args,
        "cwd": cwd.to_string_lossy(),
    }))
    .unwrap();
    input
}

fn active_attempt_seed_command(
    request: &RecoveryCaptureRequest,
) -> (AttemptId, CompetingAttemptGroupId, JournalCommand) {
    let task = Task {
        task_id: evertrace_domain::ids::TaskId::new_v7(),
        revision_id: revision(),
        predecessor_revision_id: None,
        request_root_refs: vec!["request:s17-anchor".into()],
        canonical_goal: "preserve active attempt state".into(),
        scope_memberships: vec![TaskScopeMembership {
            repository_instance_id: Some(request.repository_instance_id),
            worktree_instance_ids: vec![request.worktree_instance_id],
        }],
        identity_confidence: TaskIdentityConfidence::Explicit,
        lifecycle: TaskLifecycle::Active,
        continuation_of_task_id: None,
        split_from_task_id: None,
        split_into_task_ids: vec![],
        merged_from_task_ids: vec![],
        merged_into_task_id: None,
        created_at_us: 2,
        closed_at_us: None,
        source_watermark: 2,
    };
    let stream = Workstream {
        workstream_id: evertrace_domain::ids::WorkstreamId::new_v7(),
        revision_id: revision(),
        predecessor_revision_id: None,
        task_id: task.task_id,
        repository_instance_id: Some(request.repository_instance_id),
        worktree_instance_ids: vec![request.worktree_instance_id],
        active_worktree_instance_id: Some(request.worktree_instance_id),
        worktree_lineage_refs: vec!["lineage:s17-anchor".into()],
        parent_workstream_id: None,
        dependency_workstream_ids: vec![],
        status: WorkstreamStatus::Active,
        root_goal: "preserve active attempt state".into(),
        workstream_goal: "capture one typed patch anchor".into(),
        target_family: "recovery".into(),
        hypothesis_or_failure_family: "patch".into(),
        acceptance_boundary: "typed patch verifier".into(),
        phase_contract: PhaseContract {
            local_goal: "capture anchor".into(),
            phase_kind: PhaseKind::Implement,
            phase_label: "s17".into(),
            primary_targets: vec!["tracked.txt".into()],
            entry_conditions: vec!["active worktree".into()],
            acceptance_boundary: "typed patch verifier".into(),
            expected_state_transition: "recovery bundle".into(),
        },
        active_episode_id: None,
        execution_lane_ids: vec![],
        source_watermark: 3,
    };
    let contract = StrategyContract {
        hypothesis: "preserve local patch".into(),
        intervention: "apply exact patch".into(),
        intervention_family: "recovery".into(),
        search_policy_ref: None,
        objective_ref: Some("objective:restore".into()),
        expected_effect: "tracked state restored".into(),
        target_refs: vec![],
        acceptance_boundary_ref: "acceptance:fixed-patch-verifier".into(),
    };
    let group_id = CompetingAttemptGroupId::new_v7();
    let mut attempt = new_attempt(
        task.task_id,
        stream.workstream_id,
        Some(request.repository_instance_id),
        vec![request.worktree_instance_id],
        vec![],
        contract.clone(),
        4,
    )
    .unwrap();
    attempt.local_outcome_refs = vec![format!(
        "artifact:{}",
        evertrace_domain::ids::WorkArtifactId::new_v7()
    )];
    attempt.competing_group_ids = vec![group_id];
    attempt.validate().unwrap();
    let attempt_id = attempt.attempt_id;
    let mut abandoned = new_attempt(
        task.task_id,
        stream.workstream_id,
        Some(request.repository_instance_id),
        vec![request.worktree_instance_id],
        vec![],
        contract.clone(),
        4,
    )
    .unwrap();
    abandoned.execution_status = evertrace_domain::work::AttemptExecutionStatus::Abandoned;
    abandoned.explicit_abandon_refs = vec!["typed:abandoned".into()];
    abandoned.competing_group_ids = vec![group_id];
    abandoned.validate().unwrap();
    let abandoned_id = abandoned.attempt_id;
    let mut superseded = new_attempt(
        task.task_id,
        stream.workstream_id,
        Some(request.repository_instance_id),
        vec![request.worktree_instance_id],
        vec![],
        contract,
        4,
    )
    .unwrap();
    superseded.lifecycle_status = evertrace_domain::work::AttemptLifecycleStatus::Superseded;
    superseded.supersede_evidence_refs = vec!["typed:superseded".into()];
    superseded.validate().unwrap();
    let mut member_attempt_ids = vec![attempt_id, abandoned_id];
    member_attempt_ids.sort();
    let group = CompetingAttemptGroup {
        competing_group_id: group_id,
        revision_id: revision(),
        predecessor_revision_id: None,
        revision_generation: 1,
        task_id: task.task_id,
        decision_boundary_ref: "recovery-anchor-current-acceptance".into(),
        comparison_contract_ref: None,
        origin_workstream_id: Some(stream.workstream_id),
        origin_episode_id: None,
        member_workstream_ids: vec![stream.workstream_id],
        member_attempt_ids,
        candidate_snapshot_refs: vec![],
        target_refs: vec![],
        conflict_kind: CompetingConflictKind::AlternativeStrategy,
        resolution_status: CompetingResolutionStatus::Open,
        selected_attempt_id: None,
        partially_integrated_attempt_ids: vec![],
        resolution_evidence_refs: vec![],
        source_watermark: 5,
    };
    group.validate().unwrap();
    let command = JournalCommand::new(
        CommandId::new_v7(),
        [
            JournalPayload::TaskRecorded(Box::new(task)),
            JournalPayload::WorkstreamRecorded(Box::new(stream)),
            JournalPayload::AttemptRecorded(Box::new(attempt)),
            JournalPayload::AttemptRecorded(Box::new(abandoned)),
            JournalPayload::AttemptRecorded(Box::new(superseded)),
            JournalPayload::CompetingAttemptGroupRecorded(Box::new(group)),
        ]
        .into_iter()
        .map(|payload| JournalEventDraft::runtime(2, [7; 32], "s17-anchor-v1", payload))
        .collect(),
    )
    .unwrap();
    (attempt_id, group_id, command)
}

#[tokio::test]
async fn clean_scopes_flow_through_barrier_into_exact_protected_cas_payloads() {
    let scenarios = [
        (
            vec!["clean", "-fd"],
            vec![("ordinary.txt", b"ordinary".as_slice())],
        ),
        (
            vec!["clean", "-fdx"],
            vec![
                ("ordinary.txt", b"ordinary".as_slice()),
                ("ignored.txt", b"ignored".as_slice()),
            ],
        ),
        (
            vec!["clean", "-fdX"],
            vec![("ignored.txt", b"ignored".as_slice())],
        ),
    ];
    for (args, expected) in scenarios {
        let root = TempDir::new().unwrap();
        let data = root.path().join("data");
        std::fs::create_dir(&data).unwrap();
        std::fs::set_permissions(&data, PermissionsExt::from_mode(0o700)).unwrap();
        DeviceKeyStore::new(data.join("keys"))
            .load_or_create()
            .unwrap();
        let worktree = root.path().join("worktree");
        std::fs::create_dir(&worktree).unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(&worktree)
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(worktree.join(".gitignore"), b"ignored.txt\n").unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["add", ".gitignore"])
                .current_dir(&worktree)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=EverTrace",
                    "-c",
                    "user.email=evertrace@example.invalid",
                    "commit",
                    "--quiet",
                    "-m",
                    "base",
                ])
                .current_dir(&worktree)
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(worktree.join("ordinary.txt"), b"ordinary").unwrap();
        std::fs::write(worktree.join("ignored.txt"), b"ignored").unwrap();

        let snapshot = runtime_snapshot(
            &data,
            1,
            SpoolLimits {
                high_watermark_bytes: 1 << 20,
                low_watermark_bytes: 1,
                max_main_files: 4,
                emergency_slots: 1,
            },
            RecoveryGateMode::Active,
            10_000,
        );
        let mut request = pending();
        request.started_at_us = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros(),
        )
        .unwrap();
        let input = capture_input_for_git(&request, &worktree, &args);
        let mut runtime = CaptureRuntime::open(snapshot.clone()).unwrap();
        let outcome = runtime
            .capture_with_recovery_preflight(input, preflight(&request, &worktree))
            .unwrap();
        let CaptureOutcome::Durable {
            spool_record_id,
            recovery_preflight: Some(locator),
            ..
        } = outcome
        else {
            panic!("clean preflight must be durable")
        };
        drop(runtime);
        let mut writer = JournalWriter::open(&data).await.unwrap();
        writer
            .commit(&repository_seed_command(&request, &worktree), 1)
            .await
            .unwrap();
        let (handle, task) = spawn_writer(writer, 8).unwrap();
        let recovery = RecoveryBarrierService::new(snapshot, handle.clone());
        let recovery_finished = AtomicBool::new(false);
        let recover = async {
            let result = recovery
                .handle(evertrace_engine::RecoveryBarrierLocator {
                    spool_record_id,
                    recovery_capture_request_id: locator.request_id,
                    pending_revision_id: locator.pending_revision_id,
                })
                .await;
            recovery_finished.store(true, Ordering::Release);
            result
        };
        let observe_exclusive_fence = async {
            let fence = MaintenanceFence::open(&data).unwrap();
            loop {
                if recovery_finished.load(Ordering::Acquire) {
                    return false;
                }
                match fence.exclusive() {
                    Err(CasError::LockBusy) => return true,
                    Ok(guard) => drop(guard),
                    Err(error) => panic!("unexpected maintenance fence error: {error:?}"),
                }
                tokio::task::yield_now().await;
            }
        };
        let (ack, observed_exclusive_busy) = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(recover, observe_exclusive_fence)
        })
        .await
        .expect("Recovery fence observation must terminate");
        let ack = ack.unwrap();
        assert!(
            observed_exclusive_busy,
            "Recovery CAS production must exclude physical purge"
        );
        let fence_deadline = std::time::Instant::now() + Duration::from_millis(200);
        let exclusive = loop {
            match MaintenanceFence::open(&data).unwrap().exclusive() {
                Ok(guard) => break guard,
                Err(CasError::LockBusy) if std::time::Instant::now() < fence_deadline => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(error) => panic!("expected released maintenance fence, got {error:?}"),
            }
        };
        drop(exclusive);
        assert_eq!(ack.status, RecoveryRequestStatus::Complete);
        let current = RecoveryCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
        let bundle = &current.state.bundles[&ack.recovery_bundle_id.unwrap()];
        assert!(bundle.attempt_anchor_ids.is_empty());
        assert!(bundle.untracked_work_artifact_refs.is_empty());
        assert!(bundle.metadata_only_work_artifact_refs.is_empty());
        assert!(bundle.config_and_run_refs.is_empty());
        assert!(!serde_json::to_string(bundle).unwrap().contains("/proc/"));
        assert!(
            !serde_json::to_string(current.terminal_request(locator.request_id).unwrap())
                .unwrap()
                .contains("/proc/")
        );
        let cas = CasStore::open(data.join("cas")).unwrap();
        let mut restored = bundle
            .untracked_file_blob_refs
            .iter()
            .map(|reference| {
                let path = cas
                    .read(
                        &CasDigest::from_str(
                            &reference.protected_relative_path.as_ref().unwrap().cas_ref,
                        )
                        .unwrap(),
                    )
                    .unwrap();
                let payload = cas
                    .read(&CasDigest::from_str(&reference.payload.cas_ref).unwrap())
                    .unwrap();
                (String::from_utf8(path).unwrap(), payload)
            })
            .collect::<Vec<_>>();
        restored.sort_by(|left, right| left.0.cmp(&right.0));
        let mut expected = expected
            .into_iter()
            .map(|(path, payload)| (path.to_owned(), payload.to_vec()))
            .collect::<Vec<_>>();
        expected.sort_by(|left, right| left.0.cmp(&right.0));
        assert_eq!(restored, expected, "args={args:?}");
        handle.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn active_attempt_anchor_is_produced_only_from_a_real_single_path_patch_capture() {
    let root = TempDir::new().unwrap();
    std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o700)).unwrap();
    DeviceKeyStore::new(root.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worktree = root.path().join("worktree");
    std::fs::create_dir(&worktree).unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(&worktree)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(worktree.join("tracked.txt"), b"before\n").unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["add", "tracked.txt"])
            .current_dir(&worktree)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("git")
            .args([
                "-c",
                "user.name=EverTrace",
                "-c",
                "user.email=evertrace@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "base",
            ])
            .current_dir(&worktree)
            .status()
            .unwrap()
            .success()
    );
    let target_path = root.path().join("target-worktree");
    assert!(
        std::process::Command::new("git")
            .args(["branch", "recovery-target"])
            .current_dir(&worktree)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("git")
            .args([
                "worktree",
                "add",
                "--quiet",
                target_path.to_str().unwrap(),
                "recovery-target",
            ])
            .current_dir(&worktree)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(worktree.join("tracked.txt"), b"after\n").unwrap();
    let limits = SpoolLimits {
        high_watermark_bytes: 1 << 20,
        low_watermark_bytes: 1,
        max_main_files: 4,
        emergency_slots: 1,
    };
    let snapshot = runtime_snapshot(root.path(), 1, limits, RecoveryGateMode::Active, 10_000);
    let mut request = pending();
    request.started_at_us = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros(),
    )
    .unwrap();
    let input = capture_input_at(&request, &worktree);
    let mut runtime = CaptureRuntime::open(snapshot.clone()).unwrap();
    let CaptureOutcome::Durable {
        spool_record_id,
        recovery_preflight: Some(locator),
        ..
    } = runtime
        .capture_with_recovery_preflight(input, preflight(&request, &worktree))
        .unwrap()
    else {
        panic!("typed recovery preflight must be durable")
    };
    drop(runtime);
    let mut writer = JournalWriter::open(root.path()).await.unwrap();
    writer
        .commit(&repository_seed_command(&request, &worktree), 1)
        .await
        .unwrap();
    let target_worktree_id = WorktreeId::new_v7();
    let target_snapshot_id = WorktreeSnapshotId::new_v7();
    let target_root = std::fs::canonicalize(&target_path).unwrap();
    let target_root_text = target_root.to_string_lossy().into_owned();
    let target_git_file = std::fs::read_to_string(target_root.join(".git")).unwrap();
    let target_git_dir = target_git_file
        .trim()
        .strip_prefix("gitdir: ")
        .unwrap()
        .to_owned();
    let target_observation = PathObservation {
        path: target_root_text.clone(),
        first_observed_at_us: 1,
        last_observed_at_us: 1,
        evidence_refs: vec!["s17-anchor-target-path".into()],
    };
    let target_worktree = WorktreeInstance {
        worktree_instance_id: target_worktree_id,
        worktree_revision: 1,
        predecessor_revision: None,
        repository_instance_id: request.repository_instance_id,
        kind: WorktreeKind::Linked,
        lifecycle: WorktreeLifecycle::Active,
        current_path: Some(target_root_text.clone()),
        path_history: vec![target_observation.clone()],
        git_admin_path_history: vec![PathObservation {
            path: target_git_dir,
            evidence_refs: vec!["s17-anchor-target-admin".into()],
            ..target_observation
        }],
        git_registration_state: GitRegistrationState::Registered,
        current_snapshot_id: Some(target_snapshot_id),
        created_event_ref: "s17-anchor-target-created".into(),
        terminal_event_ref: None,
        recreated_from_worktree_instance_id: None,
        recorded_at_us: 2,
    };
    let target_snapshot = WorktreeSnapshot {
        worktree_snapshot_id: target_snapshot_id,
        worktree_instance_id: target_worktree_id,
        head_oid: Some(
            std::process::Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&target_root)
                .output()
                .map(|output| String::from_utf8(output.stdout).unwrap().trim().to_owned())
                .unwrap(),
        ),
        tree_oid: Some(
            std::process::Command::new("git")
                .args(["rev-parse", "HEAD^{tree}"])
                .current_dir(&target_root)
                .output()
                .map(|output| String::from_utf8(output.stdout).unwrap().trim().to_owned())
                .unwrap(),
        ),
        branch_ref: Some("refs/heads/recovery-target".into()),
        detached_head: false,
        tracked_diff_digest: None,
        index_digest: None,
        untracked_manifest_digest: None,
        relevant_anchor_digests: vec![],
        dependency_fingerprints: vec![],
        toolchain_fingerprint: None,
        git_operation: GitOperation::None,
        captured_at_us: 2,
        evidence_refs: vec!["s17-anchor-target-snapshot".into()],
        capture_status: SnapshotCaptureStatus::Complete,
        omission_reasons: vec![],
    };
    writer
        .commit(
            &JournalCommand::new(
                CommandId::new_v7(),
                [
                    JournalPayload::WorktreeInstanceRecorded(Box::new(target_worktree)),
                    JournalPayload::WorktreeSnapshotRecorded(Box::new(target_snapshot)),
                ]
                .into_iter()
                .map(|payload| JournalEventDraft::runtime(2, [7; 32], "s17-anchor-v1", payload))
                .collect(),
            )
            .unwrap(),
            2,
        )
        .await
        .unwrap();
    let (attempt_id, _group_id, attempt_command) = active_attempt_seed_command(&request);
    writer.commit(&attempt_command, 2).await.unwrap();
    let (handle, task) = spawn_writer(writer, 8).unwrap();
    let barrier = RecoveryBarrierService::new(snapshot.clone(), handle.clone());
    let ack = barrier
        .handle(evertrace_engine::RecoveryBarrierLocator {
            spool_record_id,
            recovery_capture_request_id: locator.request_id,
            pending_revision_id: locator.pending_revision_id,
        })
        .await
        .unwrap();
    assert_eq!(ack.status, RecoveryRequestStatus::Complete);
    let current = RecoveryCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let bundle = &current.state.bundles[&ack.recovery_bundle_id.unwrap()];
    assert_eq!(bundle.attempt_anchor_ids, vec![attempt_id]);
    assert!(bundle.untracked_work_artifact_refs.is_empty());
    assert!(bundle.metadata_only_work_artifact_refs.is_empty());
    let [claim] = bundle.attempt_anchor_claims.as_slice() else {
        panic!("single-path patch must produce one exact active Attempt anchor")
    };
    assert_eq!(claim.attempt_id, attempt_id);
    assert_eq!(claim.source_snapshot_id, bundle.source_snapshot_id);
    let cas = CasStore::open(root.path().join("cas")).unwrap();
    assert_eq!(
        cas.read(&CasDigest::from_str(&claim.affected_relative_path.cas_ref).unwrap())
            .unwrap(),
        b"tracked.txt"
    );
    let mut candidate_only = bundle.clone();
    candidate_only.captured_bytes -= claim.affected_relative_path.protected_length;
    candidate_only.attempt_anchor_claims.clear();
    candidate_only.validate().unwrap();
    let mut richer = bundle.clone();
    richer.config_and_run_refs = vec!["run:non-authoritative-extra".into()];
    assert!(richer.validate().is_err());
    let mut impossible_identity = claim.clone();
    impossible_identity.source_file_identity.device = 0;
    assert!(impossible_identity.validate().is_err());
    let adapter = root.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/09");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::set_permissions(&adapter, PermissionsExt::from_mode(0o700)).unwrap();
    let session = "019d0000-0000-7000-8000-000000000116";
    let transcript = dated.join(format!("rollout-2026-09-09T00-00-00-{session}.jsonl"));
    std::fs::write(
        &transcript,
        format!(
            "{}\n",
            serde_json::json!({
                "ordinal":0,"timestamp":"2026-09-09T00:00:00Z","type":"session_meta",
                "payload":{"id":session,"session_id":session,"cwd":target_root,
                "originator":"codex_cli_rs","model_provider":"test","git":null}
            })
        ),
    )
    .unwrap();
    std::fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(worktree.to_str().unwrap()).unwrap(),
            serde_json::to_string(target_root.to_str().unwrap()).unwrap()
        ),
    )
    .unwrap();
    let report = std::sync::Arc::new(tokio::sync::RwLock::new(Some(
        evertrace_engine::repository::observe_session_catalog_report(
            transcript.to_str(),
            session,
            "tool",
            None,
        )
        .unwrap(),
    )));
    let action = evertrace_engine::RecoveryActionService::new(
        snapshot.clone(),
        handle.clone(),
        barrier.mutation_fence(),
    )
    .with_session_report(report.clone());
    let action_request = evertrace_engine::RecoveryRequest {
        request_id: evertrace_domain::ids::RequestId::new_v7(),
        recovery_bundle_id: bundle.recovery_bundle_id,
        target_worktree_instance_id: target_worktree_id,
        application_kind: RecoveryApplicationKind::Patch,
    };
    let outcome = action.handle(action_request).await.unwrap();
    let evertrace_engine::RecoveryActionOutcome::Application {
        recovery_application_id,
        application_status,
        ..
    } = outcome
    else {
        panic!("single-path typed anchor recovery must create an application")
    };
    assert_eq!(application_status, RecoveryApplicationStatus::Applied);
    assert_eq!(
        std::fs::read(target_root.join("tracked.txt")).unwrap(),
        b"after\n"
    );
    let applied_projection = handle.project().await.unwrap();
    let applied_current = RecoveryCurrentView::from_snapshot(&applied_projection).unwrap();
    let applied = &applied_current.state.applications[&recovery_application_id];
    assert_eq!(
        applied.application_status,
        RecoveryApplicationStatus::Applied
    );
    assert!(applied.post_application_snapshot_id.is_some());
    assert!(applied.operation_id.is_none());
    let frontier = applied_projection.frontier;
    let replay = action.handle(action_request).await.unwrap();
    assert!(matches!(
        replay,
        evertrace_engine::RecoveryActionOutcome::Application {
            recovery_application_id: id,
            replayed: true,
            ..
        } if id == recovery_application_id
    ));
    assert_eq!(handle.project().await.unwrap().frontier, frontier);
    action.shutdown_and_drain().await;
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    let restarted = JournalWriter::open(root.path()).await.unwrap();
    let full = restarted.full_projection().await.unwrap();
    let full_current = RecoveryCurrentView::from_snapshot(&full).unwrap();
    assert_eq!(
        full_current.state.applications[&recovery_application_id].application_status,
        RecoveryApplicationStatus::Applied
    );
    assert_eq!(
        full_current.state.applications[&recovery_application_id].post_application_snapshot_id,
        applied.post_application_snapshot_id
    );
    let (restart_handle, restart_task) = spawn_writer(restarted, 8).unwrap();
    let restart_projection = restart_handle.project().await.unwrap();
    assert_eq!(restart_projection, full);
    let restart_action = evertrace_engine::RecoveryActionService::new(
        snapshot,
        restart_handle.clone(),
        barrier.mutation_fence(),
    )
    .with_session_report(report);
    let restarted_replay = restart_action.handle(action_request).await.unwrap();
    assert!(matches!(
        restarted_replay,
        evertrace_engine::RecoveryActionOutcome::Application {
            recovery_application_id: id,
            replayed: true,
            ..
        } if id == recovery_application_id
    ));
    assert_eq!(
        restart_handle.project().await.unwrap().frontier,
        full.frontier
    );
    restart_action.shutdown_and_drain().await;
    restart_handle.shutdown().await.unwrap();
    restart_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn worktree_remove_from_source_subdir_binds_and_captures_the_linked_target() {
    let root = TempDir::new().unwrap();
    std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o700)).unwrap();
    DeviceKeyStore::new(root.path().join("keys"))
        .load_or_create()
        .unwrap();
    let source = root.path().join("source");
    std::fs::create_dir(&source).unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(&source)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(source.join(".gitignore"), b"ignored.txt\n").unwrap();
    std::fs::write(source.join("tracked.txt"), b"base\n").unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["add", ".gitignore", "tracked.txt"])
            .current_dir(&source)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("git")
            .args([
                "-c",
                "user.name=EverTrace",
                "-c",
                "user.email=evertrace@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "base",
            ])
            .current_dir(&source)
            .status()
            .unwrap()
            .success()
    );
    let target = source.join("other");
    assert!(
        std::process::Command::new("git")
            .args(["worktree", "add", "--quiet", "-b", "linked", "other"])
            .current_dir(&source)
            .status()
            .unwrap()
            .success()
    );
    let command_cwd = source.join("subdir");
    std::fs::create_dir(&command_cwd).unwrap();
    std::fs::write(target.join("tracked.txt"), b"modified before remove\n").unwrap();
    std::fs::write(target.join("indexed.txt"), b"indexed before remove\n").unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["add", "indexed.txt"])
            .current_dir(&target)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(target.join("ordinary.txt"), b"ordinary target payload").unwrap();
    std::fs::write(target.join("ignored.txt"), b"ignored target payload").unwrap();
    let git_admin_path = String::from_utf8(
        std::process::Command::new("git")
            .args(["rev-parse", "--absolute-git-dir"])
            .current_dir(&target)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let snapshot = runtime_snapshot(
        root.path(),
        1,
        SpoolLimits {
            high_watermark_bytes: 1 << 20,
            low_watermark_bytes: 1,
            max_main_files: 4,
            emergency_slots: 1,
        },
        RecoveryGateMode::Active,
        10_000,
    );
    let mut request = pending();
    request.started_at_us = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros(),
    )
    .unwrap();
    let target_worktree_id = WorktreeId::new_v7();
    let input = capture_input_for_git(&request, &command_cwd, &["worktree", "remove", "../other"]);
    let mut runtime = CaptureRuntime::open(snapshot.clone()).unwrap();
    let outcome = runtime
        .capture_with_recovery_preflight(input, preflight(&request, &command_cwd))
        .unwrap();
    let CaptureOutcome::Durable {
        spool_record_id,
        recovery_preflight: Some(locator),
        ..
    } = outcome
    else {
        panic!("worktree-remove preflight must be durable")
    };
    drop(runtime);
    let mut writer = JournalWriter::open(root.path()).await.unwrap();
    writer
        .commit(&repository_seed_command(&request, &source), 1)
        .await
        .unwrap();
    writer
        .commit(
            &linked_worktree_seed_command(&request, target_worktree_id, &target, &git_admin_path),
            2,
        )
        .await
        .unwrap();
    let (handle, task) = spawn_writer(writer, 8).unwrap();
    let ack = RecoveryBarrierService::new(snapshot, handle.clone())
        .handle(evertrace_engine::RecoveryBarrierLocator {
            spool_record_id,
            recovery_capture_request_id: locator.request_id,
            pending_revision_id: locator.pending_revision_id,
        })
        .await
        .unwrap();
    assert_eq!(ack.status, RecoveryRequestStatus::Complete);
    let current = RecoveryCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let terminal = current
        .terminal_request(locator.request_id)
        .expect("terminal request");
    assert_eq!(terminal.worktree_instance_id, target_worktree_id);
    assert_ne!(terminal.worktree_instance_id, request.worktree_instance_id);
    assert_eq!(
        terminal.untracked_capture_scope,
        UntrackedCaptureScope::StandardAndIgnored
    );
    let bundle = &current.state.bundles[&ack.recovery_bundle_id.unwrap()];
    assert_eq!(bundle.source_worktree_instance_id, target_worktree_id);
    assert!(!bundle.tracked_diff_blob_refs.is_empty());
    assert!(!bundle.index_state_refs.is_empty());
    let cas = CasStore::open(root.path().join("cas")).unwrap();
    let restored = bundle
        .untracked_file_blob_refs
        .iter()
        .map(|reference| {
            let path = cas
                .read(
                    &CasDigest::from_str(
                        &reference.protected_relative_path.as_ref().unwrap().cas_ref,
                    )
                    .unwrap(),
                )
                .unwrap();
            let payload = cas
                .read(&CasDigest::from_str(&reference.payload.cas_ref).unwrap())
                .unwrap();
            (String::from_utf8(path).unwrap(), payload)
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(restored["ordinary.txt"], b"ordinary target payload");
    assert_eq!(restored["ignored.txt"], b"ignored target payload");
    assert!(
        target.exists(),
        "recovery must not execute worktree removal"
    );
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[test]
fn classifier_is_closed_and_requires_an_explicit_worktree() {
    let root = Path::new("/tmp/evertrace-s16-worktree").to_path_buf();
    let classify = |program: &str, args: &[&str]| {
        classify_destructive_command(&DestructiveCommandInput {
            program: program.into(),
            args: args.iter().map(|value| (*value).into()).collect(),
            cwd: root.clone(),
            worktree_root: root.clone(),
            known_worktree_roots: vec![root.clone()],
            protected_paths: vec![ProtectedPath {
                path: root.join("tracked.txt"),
                kind: ProtectedPathKind::Tracked,
            }],
        })
    };
    let hard = classify("git", &["reset", "--hard"]);
    assert_eq!(hard.detection_status, DestructiveDetectionStatus::Matched);
    assert_eq!(hard.destructive_class, Some(DestructiveClass::GitResetHard));
    assert_eq!(hard.command_fingerprint.len(), 64);
    assert_eq!(
        classify("git", &["clean", "-fdx"]).untracked_capture_scope,
        Some(UntrackedCaptureScope::StandardAndIgnored)
    );
    assert_eq!(
        classify("git", &["clean", "-fX"]).untracked_capture_scope,
        Some(UntrackedCaptureScope::IgnoredOnly)
    );
    assert_eq!(
        classify("git", &["clean", "-fd"]).untracked_capture_scope,
        Some(UntrackedCaptureScope::Standard)
    );
    assert_eq!(
        classify("git", &["clean", "-fd", "pathspec"]).detection_status,
        DestructiveDetectionStatus::Unsupported
    );
    assert_eq!(
        classify("git", &["status"]).detection_status,
        DestructiveDetectionStatus::Unsupported
    );
    for args in [
        &["--work-tree=/tmp/victim", "clean", "-fdx"][..],
        &["--git-dir=/tmp/other.git", "reset", "--hard"][..],
        &["-C", "/tmp/victim", "clean", "-f"][..],
    ] {
        assert_eq!(
            classify("git", args).detection_status,
            DestructiveDetectionStatus::Unsupported
        );
    }
    let hook_global = serde_json::json!({
        "program": "git",
        "args": ["--work-tree=/tmp/victim", "clean", "-fdx"],
        "cwd": root,
    });
    assert_eq!(
        classify_codex_pretool_candidate(&hook_global.to_string(), &root).detection_status,
        DestructiveDetectionStatus::Unsupported
    );
    let other = root.parent().unwrap().join("evertrace-s16-other");
    let worktree_remove = classify_destructive_command(&DestructiveCommandInput {
        program: "git".into(),
        args: vec![
            "worktree".into(),
            "remove".into(),
            "../evertrace-s16-other".into(),
        ],
        cwd: root.clone(),
        worktree_root: root.clone(),
        known_worktree_roots: vec![root.clone(), other.clone()],
        protected_paths: Vec::new(),
    });
    assert_eq!(worktree_remove.target_worktree, Some(other));
    assert_eq!(
        classify(
            "git",
            &["worktree", "remove", "-ff", "../evertrace-s16-other"]
        )
        .detection_status,
        DestructiveDetectionStatus::Unsupported
    );
    assert_eq!(
        classify("bash", &["-lc", "git reset --hard"]).detection_status,
        DestructiveDetectionStatus::Unknown
    );
    assert_eq!(
        classify("rm", &["../outside"]).detection_status,
        DestructiveDetectionStatus::Unknown
    );
    assert_eq!(
        classify("rm", &["link/../victim"]).detection_status,
        DestructiveDetectionStatus::Unknown
    );
    assert_eq!(
        classify("rm", &["tracked.txt"]).destructive_class,
        Some(DestructiveClass::TrackedFileRemove)
    );
}

#[test]
fn recovery_probe_enumerates_the_closed_git_clean_scopes() {
    let root = TempDir::new().unwrap();
    let worktree = root.path();
    assert!(
        std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(worktree)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(worktree.join(".gitignore"), b"ignored.txt\n").unwrap();
    std::fs::write(worktree.join("ordinary.txt"), b"ordinary").unwrap();
    std::fs::write(worktree.join("ignored.txt"), b"ignored").unwrap();
    let limits = ProbeLimits::default();
    let confined = evertrace_capture::ConfinedRoot::open(worktree).unwrap();
    let cwd = confined.proc_cwd_path().unwrap();
    let identity = FilesystemIdentity {
        device: confined.identity().device,
        inode: confined.identity().inode,
    };
    let standard = probe_recovery_capture_scoped_pinned(
        &cwd,
        identity,
        &limits,
        UntrackedCaptureScope::Standard,
    )
    .unwrap();
    let all = probe_recovery_capture_scoped_pinned(
        &cwd,
        identity,
        &limits,
        UntrackedCaptureScope::StandardAndIgnored,
    )
    .unwrap();
    let ignored = probe_recovery_capture_scoped_pinned(
        &cwd,
        identity,
        &limits,
        UntrackedCaptureScope::IgnoredOnly,
    )
    .unwrap();
    assert!(
        standard
            .untracked_paths
            .contains(&PathBuf::from("ordinary.txt"))
    );
    assert!(
        !standard
            .untracked_paths
            .contains(&PathBuf::from("ignored.txt"))
    );
    assert!(all.untracked_paths.contains(&PathBuf::from("ordinary.txt")));
    assert!(all.untracked_paths.contains(&PathBuf::from("ignored.txt")));
    assert_eq!(ignored.untracked_paths, vec![PathBuf::from("ignored.txt")]);
    assert_ne!(standard.fingerprint, all.fingerprint);
}

#[test]
fn recovery_reason_codes_are_closed_on_the_authoritative_payload() {
    let mut value = serde_json::to_value(pending()).unwrap();
    value["request_status"] = serde_json::json!("failed");
    value["parent_request_revision_id"] = serde_json::json!(RevisionId::new_v7());
    value["finished_at_us"] = serde_json::json!(20);
    value["reason_codes"] = serde_json::json!(["caller_defined_reason"]);
    assert!(serde_json::from_value::<RecoveryCaptureRequest>(value).is_err());
}

#[test]
fn mutation_fingerprint_covers_diff_bytes_and_is_unavailable_on_probe_omission() {
    let root = TempDir::new().unwrap();
    let worktree = root.path();
    assert!(
        std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(worktree)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(worktree.join("tracked.txt"), b"base\n").unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["add", "tracked.txt"])
            .current_dir(worktree)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("git")
            .args([
                "-c",
                "user.name=EverTrace",
                "-c",
                "user.email=evertrace@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "base",
            ])
            .current_dir(worktree)
            .status()
            .unwrap()
            .success()
    );
    let limits = ProbeLimits::default();
    let confined = evertrace_capture::ConfinedRoot::open(worktree).unwrap();
    let cwd = confined.proc_cwd_path().unwrap();
    let identity = FilesystemIdentity {
        device: confined.identity().device,
        inode: confined.identity().inode,
    };
    std::fs::write(worktree.join("tracked.txt"), b"aaaa\n").unwrap();
    let first = probe_recovery_capture_scoped_pinned(
        &cwd,
        identity,
        &limits,
        UntrackedCaptureScope::Standard,
    )
    .unwrap();
    std::fs::write(worktree.join("tracked.txt"), b"bbbb\n").unwrap();
    let second = probe_recovery_capture_scoped_pinned(
        &cwd,
        identity,
        &limits,
        UntrackedCaptureScope::Standard,
    )
    .unwrap();
    assert_eq!(first.index_entries, second.index_entries);
    assert_ne!(first.tracked_diff, second.tracked_diff);
    assert_ne!(first.fingerprint, second.fingerprint);

    let omitted = probe_recovery_capture_scoped_pinned(
        &cwd,
        identity,
        &ProbeLimits {
            max_diff_bytes: 1,
            ..limits
        },
        UntrackedCaptureScope::Standard,
    )
    .unwrap();
    assert!(omitted.tracked_diff.is_none());
    assert!(omitted.fingerprint.is_none());
}

#[test]
fn protected_bundle_is_bounded_secret_safe_and_race_downgrades() {
    let root = TempDir::new().unwrap();
    let keys = DeviceKeyStore::new(root.path().join("keys"));
    keys.load_or_create().unwrap();
    let cas = CasStore::open(root.path().join("cas")).unwrap();
    let request = pending();
    let facts = RecoveryCaptureFacts {
        snapshot: snapshot(request.worktree_instance_id),
        request_id: request.recovery_capture_request_id,
        adapter_manifest_id: "adapter-s16".into(),
        mutation_manifest_version: 1,
        before_fingerprint: Some("before".into()),
        after_fingerprint: Some("after".into()),
        items: vec![
            RecoveryCaptureItem {
                item_ref: "git:diff".into(),
                kind: RecoveryItemKind::TrackedDiff,
                bytes: b"api_key=abcdefgh".to_vec(),
                relative_path: None,
                critical: true,
                metadata_only: false,
            },
            RecoveryCaptureItem {
                item_ref: "large.bin".into(),
                kind: RecoveryItemKind::UntrackedFile,
                bytes: vec![1; 32],
                relative_path: Some(b"large.bin".to_vec()),
                critical: false,
                metadata_only: false,
            },
        ],
        omissions: Vec::new(),
        artifact_refs: Vec::new(),
        metadata_artifact_refs: Vec::new(),
        config_and_run_refs: Vec::new(),
        attempt_anchor_ids: Vec::new(),
        captured_at_us: 30,
    };
    let unavailable_facts = RecoveryCaptureFacts {
        before_fingerprint: None,
        after_fingerprint: Some("after".into()),
        items: vec![RecoveryCaptureItem {
            item_ref: "git:diff-unavailable-fence".into(),
            kind: RecoveryItemKind::TrackedDiff,
            bytes: b"bounded diff".to_vec(),
            relative_path: None,
            critical: true,
            metadata_only: false,
        }],
        ..facts.clone()
    };
    let bundle = capture_recovery_bundle_until(
        facts,
        RecoveryBudget {
            max_item_bytes: 24,
            max_untracked_item_bytes: 24,
            max_bundle_bytes: 128,
        },
        &cas,
        &keys,
        None,
    )
    .unwrap();
    assert_eq!(bundle.capture_status, RecoveryCaptureStatus::Partial);
    assert_eq!(bundle.ordering_integrity, OrderingIntegrity::Raced);
    assert!(
        bundle.tracked_diff_blob_refs[0]
            .payload
            .protected_secret_digest
            .is_some()
    );
    assert!(
        bundle
            .omissions
            .iter()
            .any(|value| value.item_ref == "large.bin")
    );
    let bytes = cas
        .read(&CasDigest::from_str(&bundle.tracked_diff_blob_refs[0].payload.cas_ref).unwrap())
        .unwrap();
    assert!(!bytes.windows(8).any(|window| window == b"abcdefgh"));
    let mut forged_path_on_diff = bundle.clone();
    forged_path_on_diff.tracked_diff_blob_refs[0].protected_relative_path = Some(
        forged_path_on_diff.tracked_diff_blob_refs[0]
            .payload
            .clone(),
    );
    forged_path_on_diff.captured_bytes += forged_path_on_diff.tracked_diff_blob_refs[0]
        .payload
        .protected_length;
    assert!(forged_path_on_diff.validate().is_err());
    let mut empty_diff = bundle.clone();
    empty_diff.captured_bytes -= empty_diff.tracked_diff_blob_refs[0]
        .payload
        .protected_length;
    empty_diff.tracked_diff_blob_refs[0]
        .payload
        .protected_length = 0;
    empty_diff.tracked_diff_blob_refs[0].payload.original_length = 0;
    empty_diff.tracked_diff_blob_refs[0]
        .payload
        .protected_secret_digest = None;
    empty_diff.tracked_diff_blob_refs[0].payload.redaction_spans = 0;
    assert!(empty_diff.validate().is_err());

    let unavailable = capture_recovery_bundle_until(
        unavailable_facts,
        RecoveryBudget {
            max_item_bytes: 24,
            max_untracked_item_bytes: 24,
            max_bundle_bytes: 128,
        },
        &cas,
        &keys,
        None,
    )
    .unwrap();
    assert_eq!(
        unavailable.ordering_integrity,
        OrderingIntegrity::BestEffort
    );
    assert_eq!(unavailable.capture_status, RecoveryCaptureStatus::Partial);
    assert!(
        unavailable
            .omissions
            .iter()
            .any(|value| value.item_ref == "worktree_mutation_fence")
    );

    let mut forged_complete = bundle.clone();
    forged_complete.capture_status = RecoveryCaptureStatus::Complete;
    forged_complete.ordering_integrity = OrderingIntegrity::Complete;
    assert!(forged_complete.validate().is_err());
    let mut empty_complete = bundle;
    empty_complete.tracked_diff_blob_refs.clear();
    empty_complete.omissions.clear();
    empty_complete.captured_bytes = 0;
    empty_complete.capture_status = RecoveryCaptureStatus::Complete;
    empty_complete.ordering_integrity = OrderingIntegrity::Complete;
    assert!(empty_complete.validate().is_err());
}

#[test]
fn admission_failure_leaves_no_recovery_locator_and_inactive_gate_is_explicit() {
    let root = TempDir::new().unwrap();
    let limits = SpoolLimits {
        high_watermark_bytes: 1,
        low_watermark_bytes: 1,
        max_main_files: 1,
        emergency_slots: 1,
    };
    DeviceKeyStore::new(root.path().join("keys"))
        .load_or_create()
        .unwrap();
    let runtime_snapshot =
        runtime_snapshot(root.path(), 1, limits, RecoveryGateMode::Active, 10_000);
    let mut runtime = CaptureRuntime::open(runtime_snapshot).unwrap();
    let request = pending();
    let outcome = runtime
        .capture_with_recovery_preflight(
            capture_input(&request),
            preflight(&request, Path::new("/tmp/worktree")),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        CaptureOutcome::GapRecorded { .. } | CaptureOutcome::CompletenessLost
    ));

    let config = evertrace_domain::config::EffectiveConfig::new(
        evertrace_domain::config::ConfigFile::default(),
    )
    .unwrap();
    let published = publish_recovery_runtime(root.path(), &config, None).unwrap();
    assert_eq!(published.recovery_gate, RecoveryGateMode::Disabled);
}

#[test]
fn unsupported_recovery_classification_does_not_drop_the_ordinary_capture() {
    let root = TempDir::new().unwrap();
    let limits = SpoolLimits {
        high_watermark_bytes: 1 << 20,
        low_watermark_bytes: 1 << 19,
        max_main_files: 4,
        emergency_slots: 1,
    };
    DeviceKeyStore::new(root.path().join("keys"))
        .load_or_create()
        .unwrap();
    let classification = classify_codex_pretool_candidate(
        r#"{"program":"bash","args":["-c","rm tracked.txt"],"cwd":"/tmp/worktree"}"#,
        Path::new("/tmp/worktree"),
    );
    assert_eq!(
        classification.detection_status,
        DestructiveDetectionStatus::Unknown
    );
    let snapshot = runtime_snapshot(root.path(), 1, limits, RecoveryGateMode::Active, 100);
    let mut runtime = CaptureRuntime::open(snapshot).unwrap();
    let outcome = runtime.capture(capture_input(&pending())).unwrap();
    assert!(matches!(
        outcome,
        CaptureOutcome::Durable {
            recovery_preflight: None,
            ..
        }
    ));
}

#[tokio::test]
async fn untracked_capture_is_confined_secret_safe_and_clean_is_skipped() {
    let scenarios = [
        None,
        Some((
            b"ordinary.txt".to_vec(),
            b"ordinary recovery bytes".to_vec(),
            false,
        )),
        Some((b"empty.txt".to_vec(), Vec::new(), false)),
        Some((
            b"Authorization: Bearer pathsecretabcdefgh".to_vec(),
            b"Authorization: Bearer contentsecretabcdefgh".to_vec(),
            true,
        )),
        Some((
            b"nonutf8-\xff.bin".to_vec(),
            b"non utf8 path payload".to_vec(),
            false,
        )),
    ];
    for untracked in scenarios {
        let root = TempDir::new().unwrap();
        std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o700)).unwrap();
        let limits = SpoolLimits {
            high_watermark_bytes: 1 << 20,
            low_watermark_bytes: 1,
            max_main_files: 4,
            emergency_slots: 1,
        };
        DeviceKeyStore::new(root.path().join("keys"))
            .load_or_create()
            .unwrap();
        let worktree = root.path().join("worktree");
        std::fs::create_dir(&worktree).unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(&worktree)
                .status()
                .unwrap()
                .success()
        );
        let command_cwd = worktree.join("nested");
        std::fs::create_dir(&command_cwd).unwrap();
        if let Some((path, content, _)) = untracked.as_ref() {
            use std::os::unix::ffi::OsStringExt;
            std::fs::write(
                worktree.join(std::ffi::OsString::from_vec(path.clone())),
                content,
            )
            .unwrap();
        }
        let runtime_snapshot =
            runtime_snapshot(root.path(), 1, limits, RecoveryGateMode::Active, 10_000);
        let mut pending = pending();
        pending.started_at_us = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros(),
        )
        .unwrap();
        let input = capture_input_at(&pending, &command_cwd);
        pending.command_fingerprint = classify_codex_pretool_candidate(
            std::str::from_utf8(&input.raw_payload).unwrap(),
            &command_cwd,
        )
        .command_fingerprint;
        let mut runtime = CaptureRuntime::open(runtime_snapshot.clone()).unwrap();
        let outcome = runtime
            .capture_with_recovery_preflight(
                capture_input_at(&pending, &command_cwd),
                preflight(&pending, &command_cwd),
            )
            .unwrap();
        let CaptureOutcome::Durable {
            spool_record_id,
            recovery_preflight: Some(locator),
            ..
        } = outcome
        else {
            panic!("recovery pending must be durable");
        };
        drop(runtime);
        let mut writer = JournalWriter::open(root.path()).await.unwrap();
        writer
            .commit(&repository_seed_command(&pending, &worktree), 1)
            .await
            .unwrap();
        let (handle, task) = spawn_writer(writer, 8).unwrap();
        let service = RecoveryBarrierService::new(runtime_snapshot, handle.clone());
        let barrier_locator = evertrace_engine::RecoveryBarrierLocator {
            spool_record_id,
            recovery_capture_request_id: locator.request_id,
            pending_revision_id: locator.pending_revision_id,
        };
        let ack = service.handle(barrier_locator.clone()).await.unwrap();
        let projected = handle.project().await.unwrap();
        let current = RecoveryCurrentView::from_snapshot(&projected).unwrap();
        if let Some((path, content, secret)) = untracked.as_ref() {
            assert_eq!(
                ack.status,
                if *secret {
                    RecoveryRequestStatus::Partial
                } else {
                    RecoveryRequestStatus::Complete
                }
            );
            let bundle_id = ack.recovery_bundle_id.expect("untracked recovery bundle");
            let bundle = &current.state.bundles[&bundle_id];
            assert_eq!(
                bundle.capture_status,
                if *secret {
                    RecoveryCaptureStatus::Partial
                } else {
                    RecoveryCaptureStatus::Complete
                }
            );
            assert!(bundle.captured_bytes > 0 || content.is_empty());
            assert_eq!(bundle.untracked_file_blob_refs.len(), 1);
            let encoded = serde_json::to_string(bundle).unwrap();
            assert!(
                !encoded
                    .as_bytes()
                    .windows(path.len())
                    .any(|value| value == path)
            );
            assert!(
                !encoded
                    .as_bytes()
                    .windows(content.len().max(1))
                    .any(|value| { !content.is_empty() && value == content })
            );
            let reference = &bundle.untracked_file_blob_refs[0];
            let mut missing_path = bundle.clone();
            missing_path.untracked_file_blob_refs[0].protected_relative_path = None;
            assert!(missing_path.validate().is_err());
            let cas = CasStore::open(root.path().join("cas")).unwrap();
            let restored_payload = cas
                .read(&CasDigest::from_str(&reference.payload.cas_ref).unwrap())
                .unwrap();
            let restored_path = cas
                .read(
                    &CasDigest::from_str(
                        &reference
                            .protected_relative_path
                            .as_ref()
                            .expect("file path ref")
                            .cas_ref,
                    )
                    .unwrap(),
                )
                .unwrap();
            if *secret {
                assert_ne!(&restored_payload, content);
                assert_ne!(&restored_path, path);
                assert!(
                    !restored_payload
                        .windows(content.len())
                        .any(|value| value == content)
                );
                assert!(!restored_path.windows(path.len()).any(|value| value == path));
                let mut directories = vec![root.path().join("cas")];
                while let Some(directory) = directories.pop() {
                    for entry in std::fs::read_dir(directory).unwrap() {
                        let entry = entry.unwrap();
                        if entry.file_type().unwrap().is_dir() {
                            directories.push(entry.path());
                        } else if entry.file_type().unwrap().is_file() {
                            let envelope = std::fs::read(entry.path()).unwrap();
                            assert!(
                                !envelope
                                    .windows(content.len())
                                    .any(|value| value == content)
                            );
                            assert!(!envelope.windows(path.len()).any(|value| value == path));
                        }
                    }
                }
            } else {
                assert_eq!(&restored_payload, content);
                assert_eq!(&restored_path, path);
            }
            assert_eq!(
                bundle
                    .omissions
                    .iter()
                    .any(|value| { value.reason == RecoveryOmissionReason::SecretRedacted }),
                *secret
            );
        } else {
            assert_eq!(ack.status, RecoveryRequestStatus::Skipped);
            assert!(ack.recovery_bundle_id.is_none());
            assert!(current.state.bundles.is_empty());
            let displaced = root.path().join("displaced-worktree");
            std::fs::rename(&worktree, &displaced).unwrap();
            std::fs::create_dir(&worktree).unwrap();
            let replay = service.handle(barrier_locator).await.unwrap();
            assert_eq!(replay, ack);
            assert_eq!(projected, handle.project().await.unwrap());
        }
        handle.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn expired_preflight_returns_deadline_and_creates_no_logical_request() {
    let root = TempDir::new().unwrap();
    std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o700)).unwrap();
    DeviceKeyStore::new(root.path().join("keys"))
        .load_or_create()
        .unwrap();
    let worktree = root.path().join("worktree");
    std::fs::create_dir(&worktree).unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(&worktree)
            .status()
            .unwrap()
            .success()
    );
    let runtime_snapshot = runtime_snapshot(
        root.path(),
        1,
        SpoolLimits {
            high_watermark_bytes: 1 << 20,
            low_watermark_bytes: 1,
            max_main_files: 4,
            emergency_slots: 1,
        },
        RecoveryGateMode::Active,
        1,
    );
    let mut pending = pending();
    pending.started_at_us = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros(),
    )
    .unwrap()
    .saturating_sub(1_000_000);
    let input = capture_input_at(&pending, &worktree);
    pending.command_fingerprint = classify_codex_pretool_candidate(
        std::str::from_utf8(&input.raw_payload).unwrap(),
        &worktree,
    )
    .command_fingerprint;
    let mut runtime = CaptureRuntime::open(runtime_snapshot.clone()).unwrap();
    let outcome = runtime
        .capture_with_recovery_preflight(
            capture_input_at(&pending, &worktree),
            preflight(&pending, &worktree),
        )
        .unwrap();
    let CaptureOutcome::Durable {
        spool_record_id,
        recovery_preflight: Some(locator),
        ..
    } = outcome
    else {
        panic!("pending must be durable")
    };
    drop(runtime);
    let mut writer = JournalWriter::open(root.path()).await.unwrap();
    writer
        .commit(&repository_seed_command(&pending, &worktree), 1)
        .await
        .unwrap();
    let (handle, task) = spawn_writer(writer, 8).unwrap();
    let result = RecoveryBarrierService::new(runtime_snapshot, handle.clone())
        .handle(evertrace_engine::RecoveryBarrierLocator {
            spool_record_id,
            recovery_capture_request_id: locator.request_id,
            pending_revision_id: locator.pending_revision_id,
        })
        .await;
    assert_eq!(result, Err(evertrace_engine::RecoveryError::Deadline));
    let current = RecoveryCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert!(current.state.requests.is_empty());
    assert!(current.state.bundles.is_empty());
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_deadline_after_spool_capture_returns_deadline_error() {
    let root = TempDir::new().unwrap();
    std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o700)).unwrap();
    let data = root.path().join("data");
    let worktree = root.path().join("worktree");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(worktree.join(".git")).unwrap();
    std::fs::set_permissions(&data, PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&worktree, PermissionsExt::from_mode(0o700)).unwrap();

    let snapshot = runtime_snapshot(
        &data,
        1,
        SpoolLimits {
            high_watermark_bytes: 1 << 20,
            low_watermark_bytes: 1,
            max_main_files: 4,
            emergency_slots: 1,
        },
        RecoveryGateMode::Active,
        10_000,
    );
    let req = pending();
    let key = DeviceKeyStore::new(&snapshot.device_key_dir)
        .load_or_create()
        .unwrap();
    let cas = CasStore::open(snapshot.cas_dir.clone()).unwrap();
    let spool_record_id = "expired-barrier-record".to_owned();
    let mut input = capture_input_at(&req, &worktree);
    input.spool_record_id = Some(spool_record_id.clone());
    input.source_record_identity = Some("pretool-deadline-1".into());
    let mut spool_record =
        evertrace_capture::prepare_direct_record(&snapshot, &cas, &key, input, CommandId::new_v7())
            .unwrap();
    let mut body = evertrace_capture::decode_record_body(&spool_record.record_body).unwrap();
    let now_us = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros(),
    )
    .unwrap();
    body.recorded_at_us = now_us.saturating_sub(60_000_000).max(10);
    body.event_time_us = 10;
    body.recovery_preflight = Some(preflight(&req, &worktree));
    spool_record.record_body = evertrace_capture::encode_record_body(&body).unwrap();
    let (mut spool, _) =
        DurableSpool::open(snapshot.spool_dir.clone(), snapshot.spool_limits().unwrap()).unwrap();
    spool.append(&spool_record).unwrap();
    drop(spool);

    let mut writer = JournalWriter::open(&data).await.unwrap();
    writer
        .commit(&repository_seed_command(&req, &worktree), 1)
        .await
        .unwrap();
    let (handle, task) = spawn_writer(writer, 8).unwrap();
    let result = RecoveryBarrierService::new(snapshot, handle.clone())
        .handle(evertrace_engine::RecoveryBarrierLocator {
            spool_record_id,
            recovery_capture_request_id: req.recovery_capture_request_id,
            pending_revision_id: req.request_revision_id,
        })
        .await;
    assert_eq!(result, Err(evertrace_engine::RecoveryError::Deadline));

    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn immutable_pending_timeout_replays_and_rebuilds_from_fresh_current_view() {
    let root = TempDir::new().unwrap();
    std::fs::set_permissions(
        root.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let mut writer = JournalWriter::open(root.path()).await.unwrap();
    let pending = pending();
    writer
        .commit(
            &repository_seed_command(&pending, Path::new("/tmp/worktree")),
            1,
        )
        .await
        .unwrap();
    let command = pending_request_command(CommandId::new_v7(), pending.clone()).unwrap();
    writer.commit(&command, 10).await.unwrap();
    drop(writer);
    DeviceKeyStore::new(root.path().join("keys"))
        .load_or_create()
        .unwrap();
    let writer = JournalWriter::open(root.path()).await.unwrap();
    let (handle, task) = spawn_writer(writer, 8).unwrap();
    let service = RecoveryBarrierService::new(
        runtime_snapshot(
            root.path(),
            1,
            SpoolLimits {
                high_watermark_bytes: 1 << 20,
                low_watermark_bytes: 1,
                max_main_files: 4,
                emergency_slots: 1,
            },
            RecoveryGateMode::Active,
            10_000,
        ),
        handle.clone(),
    );
    service.reconcile_pending_on_startup().await.unwrap();
    let first = handle.project().await.unwrap();
    let current = RecoveryCurrentView::from_snapshot(&first).unwrap();
    let facts = evertrace_store::projections::CurrentFacts::try_from(first.clone()).unwrap();
    assert_eq!(current, RecoveryCurrentView::from_current(&facts).unwrap());
    let terminal = current
        .terminal_request(pending.recovery_capture_request_id)
        .unwrap();
    assert_eq!(terminal.request_status, RecoveryRequestStatus::TimedOut);
    assert_eq!(
        terminal.parent_request_revision_id,
        Some(pending.request_revision_id)
    );
    service.reconcile_pending_on_startup().await.unwrap();
    assert_eq!(first, handle.project().await.unwrap());
    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn durable_complete_wins_over_late_timeout_proposal_without_a_revision_fork() {
    let root = TempDir::new().unwrap();
    std::fs::set_permissions(
        root.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    DeviceKeyStore::new(root.path().join("keys"))
        .load_or_create()
        .unwrap();
    let cas = CasStore::open(root.path().join("cas")).unwrap();
    let mut writer = JournalWriter::open(root.path()).await.unwrap();
    let pending = pending();
    writer
        .commit(
            &repository_seed_command(&pending, Path::new("/tmp/worktree")),
            1,
        )
        .await
        .unwrap();
    writer
        .commit(
            &pending_request_command(CommandId::new_v7(), pending.clone()).unwrap(),
            10,
        )
        .await
        .unwrap();
    let current = RecoveryCurrentView::from_snapshot(&writer.project().await.unwrap()).unwrap();
    let source_snapshot = snapshot(pending.worktree_instance_id);
    let bundle = capture_recovery_bundle_until(
        RecoveryCaptureFacts {
            snapshot: source_snapshot.clone(),
            request_id: pending.recovery_capture_request_id,
            adapter_manifest_id: "adapter-s16".into(),
            mutation_manifest_version: 1,
            before_fingerprint: Some("same".into()),
            after_fingerprint: Some("same".into()),
            items: vec![RecoveryCaptureItem {
                item_ref: "git:tracked_diff".into(),
                kind: RecoveryItemKind::TrackedDiff,
                bytes: b"bounded tracked patch".to_vec(),
                relative_path: None,
                critical: true,
                metadata_only: false,
            }],
            omissions: Vec::new(),
            artifact_refs: Vec::new(),
            metadata_artifact_refs: Vec::new(),
            config_and_run_refs: Vec::new(),
            attempt_anchor_ids: Vec::new(),
            captured_at_us: 20,
        },
        RecoveryBudget {
            max_item_bytes: 1024,
            max_untracked_item_bytes: 1024,
            max_bundle_bytes: 4096,
        },
        &cas,
        &DeviceKeyStore::new(root.path().join("keys")),
        None,
    )
    .unwrap();
    let complete = RecoveryCaptureRequest {
        request_revision_id: revision(),
        parent_request_revision_id: Some(pending.request_revision_id),
        pre_operation_snapshot_id: Some(source_snapshot.worktree_snapshot_id),
        request_status: RecoveryRequestStatus::Complete,
        recovery_bundle_id: Some(bundle.recovery_bundle_id),
        reason_codes: vec![RecoveryReasonCode::CaptureComplete],
        finished_at_us: Some(20),
        ..pending.clone()
    };
    complete.validate().unwrap();
    bundle.validate().unwrap();
    let terminal_current = RecoveryCurrentView {
        frontier: current.frontier + 1,
        state: RecoveryCurrentState {
            requests: [(complete.recovery_capture_request_id, complete.clone())]
                .into_iter()
                .collect(),
            bundles: [(bundle.recovery_bundle_id, bundle)].into_iter().collect(),
            applications: BTreeMap::new(),
        },
    };
    let late_timeout = RecoveryCaptureRequest {
        request_revision_id: revision(),
        parent_request_revision_id: Some(pending.request_revision_id),
        request_status: RecoveryRequestStatus::TimedOut,
        recovery_bundle_id: None,
        pre_operation_snapshot_id: None,
        reason_codes: vec![RecoveryReasonCode::LateTimeout],
        finished_at_us: Some(30),
        ..pending
    };
    assert!(
        terminal_capture_command(
            CommandId::new_v7(),
            &terminal_current,
            late_timeout,
            None,
            None,
        )
        .is_err()
    );
    assert_eq!(
        terminal_current
            .terminal_request(complete.recovery_capture_request_id)
            .unwrap()
            .request_revision_id,
        complete.request_revision_id
    );
}

#[test]
fn application_successors_and_lineage_transfer_are_fail_closed() {
    let result_observation = SourceObservationId::from_digest([0x33; 32]);
    let post_snapshot = snapshot_id();
    let current = RecoveryApplication {
        recovery_application_id: application_id(),
        revision_id: revision(),
        parent_revision_id: None,
        recovery_bundle_id: evertrace_domain::ids::RecoveryBundleId::new_v7(),
        target_worktree_instance_id: worktree_id(),
        pre_application_snapshot_id: snapshot_id(),
        post_application_snapshot_id: None,
        application_kind: RecoveryApplicationKind::Patch,
        ticket_claims_version: 1,
        selected_cas_refs: vec![CasId::from_digest([0x22; 32])],
        input_delivery_kind: RecoveryInputDeliveryKind::PatchStdin,
        input_delivery_state: RecoveryInputDeliveryState::Admitted,
        operation_id: None,
        operation_revision: None,
        execution_lane_id: None,
        capture_receipt_revision_id: None,
        scope_effect_ids: vec![],
        input_source_observation_ids: vec![],
        result_source_observation_ids: vec![],
        verifier_receipts: vec![],
        relevant_attempt_anchor_ids: vec![],
        attempt_anchor_claims: vec![],
        anchor_verifier_receipts: vec![],
        application_status: RecoveryApplicationStatus::Unknown,
        created_at_us: 10,
    };
    current.validate().unwrap();
    let mut candidate_only_application = current.clone();
    candidate_only_application.relevant_attempt_anchor_ids = vec![AttemptId::new_v7()];
    candidate_only_application.validate().unwrap();
    let no_evidence_progress = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(current.revision_id),
        created_at_us: 20,
        ..current.clone()
    };
    assert!(!no_evidence_progress.is_successor_of(&current));
    let partial = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(current.revision_id),
        post_application_snapshot_id: Some(post_snapshot),
        input_delivery_state: RecoveryInputDeliveryState::Delivered,
        operation_id: Some(OperationId::new_v7()),
        operation_revision: Some(1),
        execution_lane_id: Some(ExecutionLaneId::new_v7()),
        capture_receipt_revision_id: Some(CaptureReceiptId::new_v7()),
        scope_effect_ids: vec![ScopeEffectId::new_v7()],
        input_source_observation_ids: vec![SourceObservationId::from_digest([0x32; 32])],
        result_source_observation_ids: vec![result_observation],
        verifier_receipts: vec![RecoveryVerifierReceipt {
            verification_revision: 1,
            verifier_version: 1,
            result_source_observation_id: result_observation,
            post_application_snapshot_id: post_snapshot,
            outcome: RecoveryVerificationOutcome::PartiallyApplied,
        }],
        application_status: RecoveryApplicationStatus::PartiallyApplied,
        created_at_us: 20,
        ..current.clone()
    };
    assert!(partial.is_successor_of(&current));
    let mut skipped_receipts = partial.verifier_receipts.clone();
    skipped_receipts.push(RecoveryVerifierReceipt {
        verification_revision: 2,
        verifier_version: 1,
        result_source_observation_id: result_observation,
        post_application_snapshot_id: post_snapshot,
        outcome: RecoveryVerificationOutcome::Applied,
    });
    let skipped_from_empty_history = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(current.revision_id),
        verifier_receipts: skipped_receipts.clone(),
        application_status: RecoveryApplicationStatus::Applied,
        created_at_us: 30,
        ..partial.clone()
    };
    assert!(!skipped_from_empty_history.is_successor_of(&current));
    let mut applied_receipts = partial.verifier_receipts.clone();
    applied_receipts.push(RecoveryVerifierReceipt {
        verification_revision: 2,
        verifier_version: 1,
        result_source_observation_id: result_observation,
        post_application_snapshot_id: post_snapshot,
        outcome: RecoveryVerificationOutcome::Applied,
    });
    let applied = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(partial.revision_id),
        verifier_receipts: applied_receipts,
        application_status: RecoveryApplicationStatus::Applied,
        created_at_us: 30,
        ..partial.clone()
    };
    assert!(applied.is_successor_of(&partial));
    let mut applied_verification_receipts = applied.verifier_receipts.clone();
    applied_verification_receipts.push(RecoveryVerifierReceipt {
        verification_revision: 3,
        verifier_version: 1,
        result_source_observation_id: result_observation,
        post_application_snapshot_id: post_snapshot,
        outcome: RecoveryVerificationOutcome::Applied,
    });
    let applied_verification = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(applied.revision_id),
        verifier_receipts: applied_verification_receipts,
        created_at_us: 40,
        ..applied.clone()
    };
    assert!(applied_verification.is_successor_of(&applied));
    let skipped_from_partial = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(partial.revision_id),
        verifier_receipts: applied_verification.verifier_receipts.clone(),
        application_status: RecoveryApplicationStatus::Applied,
        created_at_us: 40,
        ..partial.clone()
    };
    assert!(!skipped_from_partial.is_successor_of(&partial));
    let mut failed_receipts = partial.verifier_receipts.clone();
    failed_receipts.push(RecoveryVerifierReceipt {
        verification_revision: 2,
        verifier_version: 1,
        result_source_observation_id: result_observation,
        post_application_snapshot_id: post_snapshot,
        outcome: RecoveryVerificationOutcome::NotApplied,
    });
    let failed = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(partial.revision_id),
        verifier_receipts: failed_receipts,
        application_status: RecoveryApplicationStatus::Failed,
        created_at_us: 30,
        ..partial.clone()
    };
    assert!(failed.is_successor_of(&partial));
    let no_terminal_verification = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(failed.revision_id),
        created_at_us: 40,
        ..failed.clone()
    };
    assert!(!no_terminal_verification.is_successor_of(&failed));
    let mut verification_receipts = failed.verifier_receipts.clone();
    verification_receipts.push(RecoveryVerifierReceipt {
        verification_revision: 3,
        verifier_version: 1,
        result_source_observation_id: result_observation,
        post_application_snapshot_id: post_snapshot,
        outcome: RecoveryVerificationOutcome::NotApplied,
    });
    let verified_terminal = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(failed.revision_id),
        verifier_receipts: verification_receipts,
        created_at_us: 40,
        ..failed.clone()
    };
    assert!(verified_terminal.is_successor_of(&failed));
    let mut duplicate_identity_receipts = verified_terminal.verifier_receipts.clone();
    duplicate_identity_receipts.push(RecoveryVerifierReceipt {
        verification_revision: 4,
        verifier_version: 1,
        result_source_observation_id: result_observation,
        post_application_snapshot_id: post_snapshot,
        outcome: RecoveryVerificationOutcome::Applied,
    });
    let duplicate_identity = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(verified_terminal.revision_id),
        verifier_receipts: duplicate_identity_receipts,
        created_at_us: 50,
        ..verified_terminal.clone()
    };
    assert!(!duplicate_identity.is_successor_of(&verified_terminal));
    let mut missing_revision_receipts = verified_terminal.verifier_receipts.clone();
    missing_revision_receipts.push(RecoveryVerifierReceipt {
        verification_revision: 5,
        verifier_version: 1,
        result_source_observation_id: result_observation,
        post_application_snapshot_id: post_snapshot,
        outcome: RecoveryVerificationOutcome::NotApplied,
    });
    let missing_revision = RecoveryApplication {
        revision_id: revision(),
        parent_revision_id: Some(verified_terminal.revision_id),
        verifier_receipts: missing_revision_receipts,
        created_at_us: 50,
        ..verified_terminal.clone()
    };
    assert!(missing_revision.validate().is_err());
    let mut forged = partial;
    forged.recovery_bundle_id = evertrace_domain::ids::RecoveryBundleId::new_v7();
    assert!(!forged.is_successor_of(&current));
    assert!(
        serde_json::to_string(&JournalPayload::RecoveryApplicationRecorded(Box::new(
            current
        )))
        .is_ok()
    );

    let anchor_id = evertrace_domain::ids::AttemptId::new_v7();
    let source_repository = RepositoryId::new_v7();
    let source_worktree = WorktreeId::from_str("wt:01890f47-6a4a-7cc1-98b9-01890f476a11").unwrap();
    let source_snapshot = WorktreeSnapshotId::new_v7();
    let path_ref = evertrace_domain::repository::RecoveryProtectedRef {
        cas_ref: "44".repeat(32),
        protected_length: 11,
        original_length: 11,
        protected_secret_digest: None,
        redaction_spans: 0,
    };
    let claim = RecoveryAttemptAnchorClaim {
        attempt_id: anchor_id,
        attempt_revision_id: revision(),
        strategy_contract_fingerprint: [0x55; 32],
        source_repository_instance_id: source_repository,
        source_worktree_instance_id: source_worktree,
        source_snapshot_id: source_snapshot,
        affected_relative_path: path_ref.clone(),
        source_file_identity: RecoveryConfinedFileIdentity {
            device: 1,
            inode: 2,
            size: 3,
            mtime_seconds: 4,
            mtime_nanoseconds: 5,
            ctime_seconds: 6,
            ctime_nanoseconds: 7,
        },
        competing_groups: vec![],
    };
    let mut transferable = applied;
    transferable.relevant_attempt_anchor_ids = vec![anchor_id];
    transferable.attempt_anchor_claims = vec![claim.clone()];
    transferable.anchor_verifier_receipts = vec![RecoveryAnchorVerifierReceipt {
        verifier_version: RECOVERY_ANCHOR_VERIFIER_VERSION,
        attempt_id: anchor_id,
        source_attempt_revision_id: claim.attempt_revision_id,
        revalidated_attempt_revision_id: claim.attempt_revision_id,
        strategy_contract_fingerprint: claim.strategy_contract_fingerprint,
        source_repository_instance_id: source_repository,
        source_worktree_instance_id: source_worktree,
        source_snapshot_id: source_snapshot,
        target_repository_instance_id: source_repository,
        target_worktree_instance_id: transferable.target_worktree_instance_id,
        post_application_snapshot_id: transferable.post_application_snapshot_id.unwrap(),
        affected_relative_path: path_ref,
        competing_groups: vec![],
        revalidated_competing_groups: vec![],
        operation_id: transferable.operation_id.unwrap(),
        operation_revision: transferable.operation_revision.unwrap(),
        execution_lane_id: transferable.execution_lane_id.unwrap(),
        capture_receipt_revision_id: transferable.capture_receipt_revision_id.unwrap(),
        scope_effect_ids: transferable.scope_effect_ids.clone(),
        result_source_observation_id: result_observation,
        recovery_verification_revision: 2,
    }];
    transferable.validate().unwrap();
    assert!(transferable.has_complete_recorded_lineage_transfer_receipts());
    let mut source_group_id = CompetingAttemptGroupId::new_v7();
    let mut later_group_id = CompetingAttemptGroupId::new_v7();
    if later_group_id < source_group_id {
        std::mem::swap(&mut source_group_id, &mut later_group_id);
    }
    let source_group = evertrace_domain::repository::RecoveryCompetingGroupClaim {
        competing_group_id: source_group_id,
        revision_id: revision(),
        resolution_status: CompetingResolutionStatus::Selected,
    };
    let later_group = evertrace_domain::repository::RecoveryCompetingGroupClaim {
        competing_group_id: later_group_id,
        revision_id: revision(),
        resolution_status: CompetingResolutionStatus::Selected,
    };
    let mut compatible_group_superset = transferable.clone();
    compatible_group_superset.attempt_anchor_claims[0].competing_groups =
        vec![source_group.clone()];
    compatible_group_superset.anchor_verifier_receipts[0].competing_groups =
        vec![source_group.clone()];
    compatible_group_superset.anchor_verifier_receipts[0].revalidated_competing_groups =
        vec![source_group, later_group];
    compatible_group_superset.validate().unwrap();
    assert!(compatible_group_superset.has_complete_recorded_lineage_transfer_receipts());
    let mut rejected_all = compatible_group_superset.clone();
    rejected_all.anchor_verifier_receipts[0].revalidated_competing_groups[0].resolution_status =
        CompetingResolutionStatus::RejectedAll;
    assert!(rejected_all.validate().is_err());
    let mut revalidated = compatible_group_superset.clone();
    revalidated.revision_id = revision();
    revalidated.parent_revision_id = Some(compatible_group_superset.revision_id);
    revalidated.anchor_verifier_receipts[0].revalidated_attempt_revision_id = revision();
    revalidated.anchor_verifier_receipts[0].revalidated_competing_groups[0].revision_id =
        revision();
    revalidated.created_at_us += 1;
    assert!(revalidated.is_successor_of(&compatible_group_superset));
    let mut no_revalidation_progress = compatible_group_superset.clone();
    no_revalidation_progress.revision_id = revision();
    no_revalidation_progress.parent_revision_id = Some(compatible_group_superset.revision_id);
    no_revalidation_progress.created_at_us += 1;
    assert!(!no_revalidation_progress.is_successor_of(&compatible_group_superset));
    let mut deleted_receipt = compatible_group_superset.clone();
    deleted_receipt.revision_id = revision();
    deleted_receipt.parent_revision_id = Some(compatible_group_superset.revision_id);
    deleted_receipt.anchor_verifier_receipts.clear();
    deleted_receipt.created_at_us += 1;
    assert!(!deleted_receipt.is_successor_of(&compatible_group_superset));
    let mut missing = transferable.clone();
    missing.anchor_verifier_receipts.clear();
    assert!(!missing.has_complete_recorded_lineage_transfer_receipts());
    let mut cross_repository = transferable.clone();
    cross_repository.anchor_verifier_receipts[0].target_repository_instance_id =
        RepositoryId::new_v7();
    assert!(!cross_repository.has_complete_recorded_lineage_transfer_receipts());
    let mut same_worktree = transferable.clone();
    same_worktree.anchor_verifier_receipts[0].target_worktree_instance_id = source_worktree;
    assert!(!same_worktree.has_complete_recorded_lineage_transfer_receipts());
    let mut strategy_drift = transferable;
    strategy_drift.anchor_verifier_receipts[0].strategy_contract_fingerprint = [0x77; 32];
    assert!(!strategy_drift.has_complete_recorded_lineage_transfer_receipts());
}
#[test]
fn runtime_snapshot_layout_and_spool_lookup_fail_closed() {
    let root = TempDir::new().unwrap();
    let limits = SpoolLimits {
        high_watermark_bytes: 1 << 20,
        low_watermark_bytes: 1 << 19,
        max_main_files: 8,
        emergency_slots: 2,
    };
    let snapshot = runtime_snapshot(root.path(), 1, limits, RecoveryGateMode::Disabled, 100);
    assert_eq!(snapshot.data_dir().unwrap(), root.path());
    let path = RuntimeSnapshot::snapshot_path(root.path());
    snapshot.publish(&path).unwrap();
    let mut old = std::fs::read(&path).unwrap();
    old[8..10].copy_from_slice(&1_u16.to_be_bytes());
    std::fs::write(&path, old).unwrap();
    assert!(RuntimeSnapshot::load(&path).is_err());

    let (mut spool, _) = DurableSpool::open(root.path().join("spool"), limits).unwrap();
    let record = SpoolRecord {
        spool_generation: 1,
        spool_record_id: "locator-a".into(),
        source_observation_id: "observation-a".into(),
        cas_refs: vec![CasDigest::for_protected_bytes(b"body").as_hex()],
        record_body: b"body".to_vec(),
    };
    spool.append(&record).unwrap();
    assert_eq!(
        spool.find_durable_record("locator-a", 2, 1 << 20).unwrap(),
        Some(record.clone())
    );
    assert_eq!(
        spool.find_durable_record("locator-a", 2, 1).unwrap_err(),
        SpoolError::ResourceExhausted
    );
    spool.seal_active(1).unwrap();
    assert_eq!(
        spool.find_durable_record("locator-a", 2, 1 << 20).unwrap(),
        Some(record.clone())
    );
    spool.append(&record).unwrap();
    assert_eq!(
        spool
            .find_durable_record("locator-a", 2, 1 << 20)
            .unwrap_err(),
        SpoolError::DuplicateRecord
    );
}

#[test]
fn sync_hook_barrier_rejects_malicious_ack_and_obeys_deadline() {
    let locator = RecoveryBarrierLocator {
        spool_record_id: "spool-s16".into(),
        recovery_capture_request_id: RecoveryCaptureRequestId::new_v7(),
        pending_revision_id: RevisionId::new_v7(),
    };
    for (invalid_ack, expected) in [
        (true, SyncProtocolError::Negotiation),
        (false, SyncProtocolError::Timeout),
    ] {
        let root = TempDir::new().unwrap();
        let socket = root.path().join("evertraced-v1.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, PermissionsExt::from_mode(0o600)).unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _: ClientEnvelope = read_frame_sync(&mut stream, MAX_FRAME_SIZE).unwrap();
            if invalid_ack {
                write_frame_sync(
                    &mut stream,
                    &ServerEnvelope::HandshakeAck(HandshakeAck {
                        protocol_version: PROTOCOL_VERSION,
                        build_id: String::new(),
                        max_frame: MAX_FRAME_SIZE as u32,
                    }),
                    MAX_FRAME_SIZE,
                )
                .unwrap();
            } else {
                std::thread::sleep(Duration::from_millis(75));
            }
        });
        let result = request_recovery_barrier_sync(
            &socket,
            "s16-test",
            locator.clone(),
            Duration::from_millis(20),
        );
        assert_eq!(result.unwrap_err(), expected);
        worker.join().unwrap();
    }
}

#[test]
fn sync_hook_barrier_detects_socket_replacement_after_connect() {
    let root = TempDir::new().unwrap();
    let socket = root.path().join("evertraced-v1.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, PermissionsExt::from_mode(0o600)).unwrap();
    let locator = RecoveryBarrierLocator {
        spool_record_id: "spool-s16".into(),
        recovery_capture_request_id: RecoveryCaptureRequestId::new_v7(),
        pending_revision_id: RevisionId::new_v7(),
    };
    let terminal_revision_id = RevisionId::new_v7();
    let server_locator = locator.clone();
    let server_socket = socket.clone();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _: ClientEnvelope = read_frame_sync(&mut stream, MAX_FRAME_SIZE).unwrap();
        std::fs::remove_file(&server_socket).unwrap();
        let replacement = std::os::unix::net::UnixListener::bind(&server_socket).unwrap();
        std::fs::set_permissions(&server_socket, PermissionsExt::from_mode(0o600)).unwrap();
        write_frame_sync(
            &mut stream,
            &ServerEnvelope::HandshakeAck(HandshakeAck {
                protocol_version: PROTOCOL_VERSION,
                build_id: "daemon-s16".into(),
                max_frame: MAX_FRAME_SIZE as u32,
            }),
            MAX_FRAME_SIZE,
        )
        .unwrap();
        let command: ClientEnvelope = read_frame_sync(&mut stream, MAX_FRAME_SIZE).unwrap();
        let ClientEnvelope::Command(command) = command else {
            panic!("expected recovery command");
        };
        write_frame_sync(
            &mut stream,
            &ServerEnvelope::Response(evertrace_protocol::response::ResponseEnvelope {
                request_id: command.request_id,
                response: evertrace_protocol::response::Response::RecoveryTerminal(
                    evertrace_protocol::response::RecoveryTerminalResponse {
                        recovery_capture_request_id: server_locator.recovery_capture_request_id,
                        pending_revision_id: server_locator.pending_revision_id,
                        terminal_revision_id,
                        status: RecoveryRequestStatus::TimedOut,
                        recovery_bundle_id: None,
                        durable_terminal_proven: true,
                    },
                ),
            }),
            MAX_FRAME_SIZE,
        )
        .unwrap();
        drop(replacement);
    });
    assert_eq!(
        request_recovery_barrier_sync(&socket, "s16-test", locator, Duration::from_secs(1),)
            .unwrap_err(),
        SyncProtocolError::Connect
    );
    worker.join().unwrap();
}

#[tokio::test]
async fn typed_async_dispatcher_serves_the_bounded_sync_hook_client_over_uds() {
    let root = TempDir::new().unwrap();
    std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o700)).unwrap();
    let server = LocalServer::bind(root.path(), ServerOptions::new("daemon-s16")).unwrap();
    let socket = server.socket_path().to_path_buf();
    let locator = RecoveryBarrierLocator {
        spool_record_id: "spool-s16".into(),
        recovery_capture_request_id: RecoveryCaptureRequestId::new_v7(),
        pending_revision_id: RevisionId::new_v7(),
    };
    let terminal_revision_id = RevisionId::new_v7();
    let expected = locator.clone();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server_task = tokio::spawn(server.run_dispatch_with_context(
        shutdown_rx,
        move |_context, _request_id, command| {
            let expected = expected.clone();
            async move {
                match command {
                    evertrace_protocol::command::Command::RecoveryBarrier(value)
                        if value == expected =>
                    {
                        Ok(Response::RecoveryTerminal(RecoveryTerminalResponse {
                            recovery_capture_request_id: value.recovery_capture_request_id,
                            pending_revision_id: value.pending_revision_id,
                            terminal_revision_id,
                            status: RecoveryRequestStatus::TimedOut,
                            recovery_bundle_id: None,
                            durable_terminal_proven: true,
                        }))
                    }
                    _ => Err(evertrace_domain::error::ErrorCode::InvalidInput),
                }
            }
        },
    ));
    let response = tokio::task::spawn_blocking(move || {
        request_recovery_barrier_sync(&socket, "hook-s16", locator, Duration::from_secs(1))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.terminal_revision_id, terminal_revision_id);
    shutdown_tx.send(true).unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn pi_bash_recovery_barrier_captures_single_and_chained_and_rejects_complex_shell() {
    let root = TempDir::new().unwrap();
    std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o700)).unwrap();
    let data = root.path().join("data");
    let worktree = root.path().join("worktree");
    let sub = worktree.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::set_permissions(&worktree, PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&sub, PermissionsExt::from_mode(0o700)).unwrap();

    let git = |args: &[&str]| {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(&worktree)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed");
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "evertrace@example.test"]);
    git(&["config", "user.name", "EverTrace"]);
    std::fs::write(sub.join("tracked.txt"), b"baseline\n").unwrap();
    git(&["add", "sub/tracked.txt"]);
    git(&["commit", "-q", "-m", "baseline"]);
    std::fs::write(sub.join("tracked.txt"), b"dirty tracked change\n").unwrap();
    std::fs::write(worktree.join("untracked.txt"), b"untracked note\n").unwrap();

    let snapshot = runtime_snapshot(
        &data,
        1,
        SpoolLimits {
            high_watermark_bytes: 1 << 20,
            low_watermark_bytes: 1,
            max_main_files: 4,
            emergency_slots: 1,
        },
        RecoveryGateMode::Active,
        10_000,
    );
    let seed_req = pending();
    let mut writer = JournalWriter::open(&data).await.unwrap();
    DeviceKeyStore::new(&snapshot.device_key_dir)
        .load_or_create()
        .unwrap();
    writer
        .commit(&repository_seed_command(&seed_req, &worktree), 1)
        .await
        .unwrap();
    let (handle, task) = spawn_writer(writer, 8).unwrap();
    let barrier = RecoveryBarrierService::new(snapshot.clone(), handle.clone());

    let make_pi_input = |seq: u64, cmd: &str, with_ids: bool| {
        let mut req = pending();
        req.repository_instance_id = seed_req.repository_instance_id;
        req.worktree_instance_id = seed_req.worktree_instance_id;
        req.started_at_us = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_micros(),
        )
        .unwrap();
        let mut input = capture_input(&req);
        input.spool_record_id = Some(format!("pi-spool-record-{seq}"));
        input.source_record_identity = Some(format!("pi-pretool-{seq}"));
        input.source_kind = EvidenceSourceKind::PiHook;
        input.identity_domain = "pi-hook-delivery-v1".into();
        input.eligible_event_manifest_ref = "pi_host_events_v1".into();
        input.source_sequence = seq;
        if !with_ids {
            input.repository_instance_id = None;
            input.worktree_instance_id = None;
        }
        input.raw_payload = serde_json::to_vec(&serde_json::json!({
            "host_kind": "pi",
            "cwd": worktree.to_string_lossy(),
            "hook_event_name": "PreToolUse",
            "model": "claude-sonnet-4-5",
            "permission_mode": "default",
            "session_id": "pi-recovery-session",
            "tool_name": "bash",
            "tool_use_id": format!("call_{seq}"),
            "tool_input": { "command": cmd },
            "transcript_path": null,
            "turn_id": "turn-1",
        }))
        .unwrap();
        (req, input)
    };

    // 1. Single destructive command (NativeToolUse with repository/worktree resolved from store).
    let (req1, input1) = make_pi_input(1, "git reset --hard", false);
    let mut rt = CaptureRuntime::open(snapshot.clone()).unwrap();
    let CaptureOutcome::Durable {
        spool_record_id: spool1,
        recovery_preflight: Some(loc1),
        ..
    } = rt
        .capture_with_recovery_preflight(input1, preflight(&req1, &worktree))
        .unwrap()
    else {
        panic!("expected durable preflight for single Pi bash command");
    };
    drop(rt);
    let ack1 = barrier
        .handle(evertrace_engine::RecoveryBarrierLocator {
            spool_record_id: spool1,
            recovery_capture_request_id: loc1.request_id,
            pending_revision_id: loc1.pending_revision_id,
        })
        .await
        .unwrap();
    assert_eq!(ack1.status, RecoveryRequestStatus::Complete);
    assert!(ack1.recovery_bundle_id.is_some());

    // 2. Chained `cd sub && git reset --hard` captures Complete recovery bundle.
    let (req2, input2) = make_pi_input(2, "cd sub && git reset --hard", false);
    let mut rt = CaptureRuntime::open(snapshot.clone()).unwrap();
    let CaptureOutcome::Durable {
        spool_record_id: spool2,
        recovery_preflight: Some(loc2),
        ..
    } = rt
        .capture_with_recovery_preflight(input2, preflight(&req2, &worktree))
        .unwrap()
    else {
        panic!("expected durable preflight for chained Pi bash command");
    };
    drop(rt);
    let ack2 = barrier
        .handle(evertrace_engine::RecoveryBarrierLocator {
            spool_record_id: spool2,
            recovery_capture_request_id: loc2.request_id,
            pending_revision_id: loc2.pending_revision_id,
        })
        .await
        .unwrap();
    assert_eq!(ack2.status, RecoveryRequestStatus::Complete);
    let current = RecoveryCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    let bundle2 = &current.state.bundles[&ack2.recovery_bundle_id.unwrap()];
    assert!(!bundle2.tracked_diff_blob_refs.is_empty());

    // 3. Chained `rm sub/tracked.txt && cargo test` matches tracked file via store git index.
    let (req3, input3) = make_pi_input(3, "rm sub/tracked.txt && cargo test", false);
    let mut rt = CaptureRuntime::open(snapshot.clone()).unwrap();
    let CaptureOutcome::Durable {
        spool_record_id: spool3,
        recovery_preflight: Some(loc3),
        ..
    } = rt
        .capture_with_recovery_preflight(input3, preflight(&req3, &worktree))
        .unwrap()
    else {
        panic!("expected durable preflight for rm chain");
    };
    drop(rt);
    let ack3 = barrier
        .handle(evertrace_engine::RecoveryBarrierLocator {
            spool_record_id: spool3,
            recovery_capture_request_id: loc3.request_id,
            pending_revision_id: loc3.pending_revision_id,
        })
        .await
        .unwrap();
    assert_eq!(ack3.status, RecoveryRequestStatus::Complete);
    let current3 = RecoveryCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert_eq!(
        current3
            .terminal_request(loc3.request_id)
            .unwrap()
            .destructive_class,
        DestructiveClass::TrackedFileRemove
    );

    // 4. Complex shell ($var / dynamic cd / pipe) classifies Unknown and is rejected NotAdmitted by daemon.
    for (seq, complex_cmd) in [
        (4_u64, "cd $DIR && git reset --hard"),
        (5_u64, "cat sub/tracked.txt | git reset --hard"),
        (6_u64, "rm -rf $TARGET"),
    ] {
        let (req, input) = make_pi_input(seq, complex_cmd, false);
        let mut rt = CaptureRuntime::open(snapshot.clone()).unwrap();
        let CaptureOutcome::Durable {
            spool_record_id,
            recovery_preflight: Some(loc),
            ..
        } = rt
            .capture_with_recovery_preflight(input, preflight(&req, &worktree))
            .unwrap()
        else {
            panic!("expected durable spool record");
        };
        drop(rt);
        let err = barrier
            .handle(evertrace_engine::RecoveryBarrierLocator {
                spool_record_id,
                recovery_capture_request_id: loc.request_id,
                pending_revision_id: loc.pending_revision_id,
            })
            .await
            .unwrap_err();
        assert_eq!(err, evertrace_engine::RecoveryError::NotAdmitted);
    }

    // 5. Truncated `git ls-files --stage` probe (tiny bundle cap) fails with Probe, NOT NotAdmitted.
    let mut tiny_snapshot = snapshot.clone();
    tiny_snapshot.recovery_max_bundle_bytes = 16;
    tiny_snapshot.recovery_max_untracked_total_bytes = 16;
    tiny_snapshot.recovery_max_untracked_file_bytes = 16;
    let tiny_barrier = RecoveryBarrierService::new(tiny_snapshot.clone(), handle.clone());
    let (req_trunc, input_trunc) = make_pi_input(7_u64, "git reset --hard", false);
    let mut rt = CaptureRuntime::open(tiny_snapshot).unwrap();
    let CaptureOutcome::Durable {
        spool_record_id: spool_trunc,
        recovery_preflight: Some(loc_trunc),
        ..
    } = rt
        .capture_with_recovery_preflight(input_trunc, preflight(&req_trunc, &worktree))
        .unwrap()
    else {
        panic!("expected durable preflight for truncated probe test");
    };
    drop(rt);
    let trunc_err = tiny_barrier
        .handle(evertrace_engine::RecoveryBarrierLocator {
            spool_record_id: spool_trunc,
            recovery_capture_request_id: loc_trunc.request_id,
            pending_revision_id: loc_trunc.pending_revision_id,
        })
        .await
        .unwrap_err();
    assert_eq!(trunc_err, evertrace_engine::RecoveryError::Probe);

    // 6. Non-read-only Pi custom tool captures a Complete recovery bundle; read-only `read` is NotAdmitted.
    let (req_custom, mut input_custom) = make_pi_input(8_u64, "", false);
    input_custom.raw_payload = serde_json::to_vec(&serde_json::json!({
        "host_kind": "pi",
        "cwd": worktree.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "model": "claude-sonnet-4-5",
        "permission_mode": "default",
        "session_id": "pi-recovery-session",
        "tool_name": "deploy_patch",
        "tool_use_id": "call_8",
        "tool_input": { "path": "sub/tracked.txt" },
        "transcript_path": null,
        "turn_id": "turn-1",
    }))
    .unwrap();
    let mut rt = CaptureRuntime::open(snapshot.clone()).unwrap();
    let CaptureOutcome::Durable {
        spool_record_id: spool_custom,
        recovery_preflight: Some(loc_custom),
        ..
    } = rt
        .capture_with_recovery_preflight(input_custom, preflight(&req_custom, &worktree))
        .unwrap()
    else {
        panic!("expected durable preflight for custom Pi tool");
    };
    drop(rt);
    let ack_custom = barrier
        .handle(evertrace_engine::RecoveryBarrierLocator {
            spool_record_id: spool_custom,
            recovery_capture_request_id: loc_custom.request_id,
            pending_revision_id: loc_custom.pending_revision_id,
        })
        .await
        .unwrap();
    assert_eq!(ack_custom.status, RecoveryRequestStatus::Complete);
    let current_custom =
        RecoveryCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert_eq!(
        current_custom
            .terminal_request(loc_custom.request_id)
            .unwrap()
            .destructive_class,
        DestructiveClass::UnclassifiedToolMutation
    );

    let (req_ro, mut input_ro) = make_pi_input(9_u64, "", false);
    input_ro.raw_payload = serde_json::to_vec(&serde_json::json!({
        "host_kind": "pi",
        "cwd": worktree.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "model": "claude-sonnet-4-5",
        "permission_mode": "default",
        "session_id": "pi-recovery-session",
        "tool_name": "read",
        "tool_use_id": "call_9",
        "tool_input": { "path": "sub/tracked.txt" },
        "transcript_path": null,
        "turn_id": "turn-1",
    }))
    .unwrap();
    let mut rt = CaptureRuntime::open(snapshot.clone()).unwrap();
    let CaptureOutcome::Durable {
        spool_record_id: spool_ro,
        recovery_preflight: Some(loc_ro),
        ..
    } = rt
        .capture_with_recovery_preflight(input_ro, preflight(&req_ro, &worktree))
        .unwrap()
    else {
        panic!("expected durable preflight for read-only Pi tool");
    };
    drop(rt);
    let ro_err = barrier
        .handle(evertrace_engine::RecoveryBarrierLocator {
            spool_record_id: spool_ro,
            recovery_capture_request_id: loc_ro.request_id,
            pending_revision_id: loc_ro.pending_revision_id,
        })
        .await
        .unwrap_err();
    assert_eq!(ro_err, evertrace_engine::RecoveryError::NotAdmitted);

    drop(tiny_barrier);
    drop(barrier);
    drop(handle);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn agy_recovery_barrier_handles_new_write_file_shell_worktree_and_identity_mismatch() {
    let root = TempDir::new().unwrap();
    std::fs::set_permissions(root.path(), PermissionsExt::from_mode(0o700)).unwrap();
    let data = root.path().join("data");
    let wt_a = root.path().join("wt-a");
    let wt_b = root.path().join("wt-b");
    let init_repo = |dir: &Path, dirty_note: &str| {
        evertrace_testkit::git::init_repo(dir);
        std::fs::set_permissions(dir, PermissionsExt::from_mode(0o700)).unwrap();
        evertrace_testkit::git::commit_file(dir, "tracked.txt", "baseline\n");
        std::fs::write(dir.join("tracked.txt"), dirty_note.as_bytes()).unwrap();
    };
    init_repo(&wt_a, "dirty-a\n");
    init_repo(&wt_b, "dirty-b\n");

    let snapshot = runtime_snapshot(
        &data,
        1,
        SpoolLimits {
            high_watermark_bytes: 1 << 20,
            low_watermark_bytes: 1,
            max_main_files: 4,
            emergency_slots: 1,
        },
        RecoveryGateMode::Active,
        10_000,
    );
    let seed_a = pending();
    let seed_b = pending();
    let mut writer = JournalWriter::open(&data).await.unwrap();
    DeviceKeyStore::new(&snapshot.device_key_dir)
        .load_or_create()
        .unwrap();
    writer
        .commit(&repository_seed_command(&seed_a, &wt_a), 1)
        .await
        .unwrap();
    writer
        .commit(&repository_seed_command(&seed_b, &wt_b), 2)
        .await
        .unwrap();
    let (handle, task) = spawn_writer(writer, 8).unwrap();
    let barrier = RecoveryBarrierService::new(snapshot.clone(), handle.clone());

    let run_agy_barrier =
        |seq: u64, envelope_cwd: &Path, tool_name: &str, args: serde_json::Value| {
            let mut req = pending();
            req.repository_instance_id = seed_a.repository_instance_id;
            req.worktree_instance_id = seed_a.worktree_instance_id;
            req.started_at_us = i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_micros(),
            )
            .unwrap();
            let mut input = capture_input(&req);
            input.spool_record_id = Some(format!("agy-spool-{seq}"));
            input.source_record_identity = Some(format!("agy-pretool-{seq}"));
            input.source_kind = EvidenceSourceKind::AgyHook;
            input.identity_domain = evertrace_agy::AGY_IDENTITY_DOMAIN.into();
            input.eligible_event_manifest_ref = "agy_host_events_v1".into();
            input.source_sequence = seq;
            input.repository_instance_id = None;
            input.worktree_instance_id = None;
            input.raw_payload = serde_json::to_vec(&serde_json::json!({
                "host_kind": "agy",
                "cwd": envelope_cwd.to_string_lossy(),
                "hook_event_name": "PreToolUse",
                "model": "gemini-3",
                "permission_mode": "default",
                "session_id": "1ef42da6-2578-4c43-856c-b2f85c301c23",
                "tool_name": tool_name,
                "tool_use_id": format!("call_agy_{seq}"),
                "tool_input": args,
                "transcript_path": null,
                "turn_id": format!("step-{seq}"),
            }))
            .unwrap();
            let mut rt = CaptureRuntime::open(snapshot.clone()).unwrap();
            let CaptureOutcome::Durable {
                spool_record_id,
                recovery_preflight: Some(loc),
                ..
            } = rt
                .capture_with_recovery_preflight(input, preflight(&req, envelope_cwd))
                .unwrap()
            else {
                panic!("expected durable preflight for AGY seq {seq}");
            };
            drop(rt);
            evertrace_engine::RecoveryBarrierLocator {
                spool_record_id,
                recovery_capture_request_id: loc.request_id,
                pending_revision_id: loc.pending_revision_id,
            }
        };

    // B7: write_file targeting a brand-new absent file under wt_a succeeds (Complete/Skipped, not Failed).
    let loc_new = run_agy_barrier(
        1,
        &wt_a,
        "write_file",
        serde_json::json!({"Path": wt_a.join("brand_new.txt").to_string_lossy(), "Content": "hi"}),
    );
    let ack_new = barrier.handle(loc_new).await.unwrap();
    assert!(matches!(
        ack_new.status,
        RecoveryRequestStatus::Complete | RecoveryRequestStatus::Skipped
    ));

    // B6: run_command with args.Cwd targeting wt_b captures wt_b even when envelope cwd is wt_a.
    let loc_cwd_b = run_agy_barrier(
        2,
        &wt_a,
        "run_command",
        serde_json::json!({
            "CommandLine": "git reset --hard",
            "Cwd": wt_b.to_string_lossy()
        }),
    );
    let ack_cwd_b = barrier.handle(loc_cwd_b.clone()).await.unwrap();
    assert_eq!(ack_cwd_b.status, RecoveryRequestStatus::Complete);
    let cur_b = RecoveryCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert_eq!(
        cur_b
            .terminal_request(loc_cwd_b.recovery_capture_request_id)
            .unwrap()
            .worktree_instance_id,
        seed_b.worktree_instance_id
    );

    // B8: `cd <wt_b> && git reset --hard` from wt_a captures wt_b; read-only `cd <wt_b> && git status` is NotAdmitted;
    // multi-worktree destructive chain fails closed with Probe.
    let loc_cd_b = run_agy_barrier(
        3,
        &wt_a,
        "run_command",
        serde_json::json!({
            "CommandLine": format!("cd {} && git reset --hard", wt_b.to_string_lossy())
        }),
    );
    let ack_cd_b = barrier.handle(loc_cd_b.clone()).await.unwrap();
    assert_eq!(ack_cd_b.status, RecoveryRequestStatus::Complete);
    let cur_cd = RecoveryCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert_eq!(
        cur_cd
            .terminal_request(loc_cd_b.recovery_capture_request_id)
            .unwrap()
            .worktree_instance_id,
        seed_b.worktree_instance_id
    );

    let loc_ro = run_agy_barrier(
        4,
        &wt_a,
        "run_command",
        serde_json::json!({
            "CommandLine": format!("cd {} && git status", wt_b.to_string_lossy())
        }),
    );
    assert_eq!(
        barrier.handle(loc_ro).await.unwrap_err(),
        evertrace_engine::RecoveryError::NotAdmitted
    );

    let loc_multi = run_agy_barrier(
        5,
        &wt_a,
        "run_command",
        serde_json::json!({
            "CommandLine": format!(
                "cd {} && git reset --hard && cd {} && git reset --hard",
                wt_a.to_string_lossy(),
                wt_b.to_string_lossy()
            )
        }),
    );
    assert_eq!(
        barrier.handle(loc_multi).await.unwrap_err(),
        evertrace_engine::RecoveryError::Probe
    );

    // T18: Absolute Cwd symlink pointing to a tracked worktree reaches capture for its physical root.
    let wt_b_link = root.path().join("wt-b-link");
    std::os::unix::fs::symlink(&wt_b, &wt_b_link).unwrap();
    let loc_symlink_cwd = run_agy_barrier(
        6,
        &wt_a,
        "run_command",
        serde_json::json!({
            "CommandLine": "git reset --hard",
            "Cwd": wt_b_link.to_string_lossy()
        }),
    );
    let symlink_ack = barrier.handle(loc_symlink_cwd.clone()).await.unwrap();
    assert!(matches!(
        symlink_ack.status,
        RecoveryRequestStatus::Complete | RecoveryRequestStatus::Skipped
    ));
    let cur_symlink = RecoveryCurrentView::from_snapshot(&handle.project().await.unwrap()).unwrap();
    assert_eq!(
        cur_symlink
            .terminal_request(loc_symlink_cwd.recovery_capture_request_id)
            .unwrap()
            .worktree_instance_id,
        seed_b.worktree_instance_id
    );

    // B9 & T26: Rename wt_b before recreating it so the old .git inode stays allocated and cannot
    // be reused, ensuring validate_recovery_target fails closed with Probe rather than NotAdmitted.
    let retired_wt_b = root.path().join("wt-b-retired");
    std::fs::rename(&wt_b, &retired_wt_b).unwrap();
    init_repo(&wt_b, "replaced-b\n");
    let loc_mismatch = run_agy_barrier(
        7,
        &wt_b,
        "run_command",
        serde_json::json!({"CommandLine": "git reset --hard"}),
    );
    assert_eq!(
        barrier.handle(loc_mismatch).await.unwrap_err(),
        evertrace_engine::RecoveryError::Probe
    );
    assert!(retired_wt_b.exists());

    drop(barrier);
    drop(handle);
    task.await.unwrap().unwrap();
}
