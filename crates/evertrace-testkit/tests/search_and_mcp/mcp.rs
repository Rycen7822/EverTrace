use std::{collections::BTreeSet, path::Path, sync::Arc, time::Duration};

use evertrace_capture::{CaptureRecordInput, CaptureRuntime, DeviceKeyStore, RuntimeSnapshot};
use evertrace_codex::binding::{BINDING_PROTOCOL_REVISION, CanonicalBindingCall, PublicWorkspace};
use evertrace_domain::{
    evidence::{
        CaptureCompleteness, ContentTrust, CorrelationAdmission, EvidenceSourceKind,
        HostCorrelationEvidence, IdentityStrength, ObservationRole, SourceInstanceId,
        SourceRecordIdentity, SourceRevision, SourceRevisionMode, SourceRole,
        source_observation_id,
    },
    ids::{CommandId, RepositoryId, RequestId, TaskId},
    query::{
        FacetParseStatus, LifecycleBoundary, Polarity, QuantityConstraint, QueryFacetSet,
        RetrievalBudget, SearchContext, SearchIntent, SuppressionSnapshot, TemporalMode,
    },
    repository::{FilesystemIdentity, GitObjectFormat, PathObservation, RepositoryInstance},
    revision::RevisionId,
    semantic::{
        ApplicabilityExpr, AtomDraft, AtomKind, AtomProvenance, AtomScope, AtomValue,
        ConstraintExpr, ConstraintField, EpistemicStatus, SemanticQualifier, ValidityInterval,
    },
    work::{Task, TaskIdentityConfidence, TaskLifecycle, TaskScopeMembership},
};
use evertrace_engine::{
    EvidenceIngestor, McpActionService, McpBindingAuthority, McpBindingIssue, McpScopeMechanism,
    McpServiceAction, McpServiceRequest, McpServiceStatus, open_writer,
    search::ProductionSearch,
    semantic::{AtomAuthorityBasis, AtomMaterialization, materialize_atom},
    spawn_writer,
    work::{WorkCommandContext, task::create_task},
};
use evertrace_protocol::{
    LocalServer, ServerOptions,
    command::{Command, McpBindingIssueCommand},
    dto::ClientKind,
    error::ErrorCode,
    mcp::{
        MCP_PROTOCOL_VERSION, MCP_TOOL_DESCRIPTION, MCP_TOOL_NAME, McpAction, McpToolInput,
        tool_definition,
    },
    request_mcp_binding_sync,
    response::{McpBindingIssuedResponse, Response},
};
use evertrace_store::{
    DirtyTarget, DirtyTargetKind, JournalCommand, JournalEventDraft, JournalPayload, SearchIndex,
};
use tempfile::TempDir;
use tokio::sync::watch;

fn call(workspace: &str, input: &str, refs: &[&str]) -> CanonicalBindingCall {
    CanonicalBindingCall {
        action: "search".into(),
        workspace: workspace.into(),
        input: input.into(),
        refs: refs.iter().map(|value| (*value).into()).collect(),
    }
}

fn issue(call: &CanonicalBindingCall, session: &str) -> McpBindingIssue {
    McpBindingIssue {
        session_id: session.into(),
        turn_id: "turn".into(),
        tool_use_id: "tool".into(),
        agent_id: None,
        bound_cwd: None,
        action: call.action.clone(),
        workspace: call.workspace.clone(),
        input: call.input.clone(),
        refs: call.refs.clone(),
        launcher_protocol_revision: BINDING_PROTOCOL_REVISION,
    }
}

fn authority(root: &std::path::Path) -> McpBindingAuthority {
    McpBindingAuthority::new(DeviceKeyStore::new(root).load_or_create().unwrap())
}

fn tool_input(call: &CanonicalBindingCall) -> McpToolInput {
    McpToolInput {
        action: McpAction::Search,
        workspace: call.workspace.clone(),
        input: call.input.clone(),
        refs: call.refs.clone(),
    }
}

fn runtime_snapshot(root: &Path) -> RuntimeSnapshot {
    evertrace_testkit::harness::runtime_snapshot(root, [0x20; 32])
}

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
            evidence_refs: vec!["repo-evidence".into()],
        }],
        git_common_dir_path: Some(format!("{path}/.git")),
        common_dir_filesystem: Some(FilesystemIdentity {
            device: 1,
            inode: 1,
        }),
        object_format: Some(GitObjectFormat::Sha1),
        remote_fingerprints: Vec::new(),
        derived_from: None,
        identity_evidence_refs: vec!["repo-identity".into()],
        recorded_at_us: 1,
    }
}

fn task(id: TaskId, repository_id: RepositoryId) -> Task {
    Task {
        task_id: id,
        revision_id: RevisionId::new_v7(),
        predecessor_revision_id: None,
        request_root_refs: vec!["request:s20".into()],
        canonical_goal: "task-route needle-s20".into(),
        scope_memberships: vec![TaskScopeMembership {
            repository_instance_id: Some(repository_id),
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
    }
}

fn atom_command(
    label: &str,
    text: &str,
    scope: AtomScope,
    occurred_at_us: i64,
) -> (JournalCommand, RevisionId) {
    let observation = source_observation_id(
        &SourceInstanceId::parse("source-s20").unwrap(),
        &SourceRevision::parse("revision-s20").unwrap(),
        &SourceRecordIdentity::parse(label).unwrap(),
    )
    .unwrap();
    let atom = materialize_atom(
        AtomMaterialization {
            draft: AtomDraft {
                kind: AtomKind::Claim,
                epistemic_status: EpistemicStatus::Unverified,
                value: AtomValue {
                    text: text.into(),
                    subject: "s20".into(),
                    predicate: "records".into(),
                    object: None,
                    qualifiers: vec![SemanticQualifier {
                        name: "suite".into(),
                        value: "s20".into(),
                    }],
                    critical_revision_refs: Vec::new(),
                },
                scope,
                applicability_expr: ApplicabilityExpr::Constraint(ConstraintExpr::Exists {
                    field: ConstraintField::Phase,
                }),
                future_cue_lifecycle_exprs: None,
                validity_interval: ValidityInterval {
                    valid_from_us: 1,
                    valid_until_us: None,
                },
                provenance: vec![AtomProvenance::AgentClaimed],
                source_observation_refs: vec![observation],
                evidence_refs: vec![observation.to_string()],
                supersedes_revision_refs: Vec::new(),
                supports_revision_refs: Vec::new(),
                contradicts_revision_refs: Vec::new(),
            },
            authority_basis: AtomAuthorityBasis::AgentInferred,
            accepted_proposal_id: None,
            accepted_proposal_revision_id: None,
            created_at_us: occurred_at_us,
        },
        None,
    )
    .unwrap();
    let revision = atom.revision_id;
    (
        JournalCommand::new(
            CommandId::new_v7(),
            vec![JournalEventDraft::runtime(
                occurred_at_us,
                [0x20; 32],
                "s20-test-v1",
                JournalPayload::AtomRecorded(Box::new(atom)),
            )],
        )
        .unwrap(),
        revision,
    )
}

fn capture_input(
    label: &str,
    sequence: u64,
    task_id: Option<TaskId>,
    repository_id: Option<RepositoryId>,
) -> CaptureRecordInput {
    CaptureRecordInput {
        source_local_evidence: None,
        spool_record_id: Some(format!("s20-{label}")),
        source_observation_id_hint: None,
        source_instance_id: "source-s20".into(),
        source_revision: "revision-s20".into(),
        source_record_identity: Some(label.into()),
        identity_strength: Some(IdentityStrength::StableNative),
        source_kind: EvidenceSourceKind::Other,
        identity_domain: "s20-test".into(),
        source_ref: "source-s20".into(),
        session_ref: "session-s20".into(),
        turn_ref: Some(format!("turn-{sequence}")),
        tool_ref: None,
        source_sequence: sequence,
        source_sequence_origin: Some(1),
        task_id: task_id.map(|value| value.to_string()),
        repository_instance_id: repository_id.map(|value| value.to_string()),
        worktree_instance_id: None,
        source_byte_range: None,
        source_revision_mode: SourceRevisionMode::Append,
        previous_source_revision: None,
        close_watermark: None,
        observation_role: ObservationRole::Result,
        correlation: HostCorrelationEvidence {
            occurrence_schema_version: 1,
            host_instance_id: None,
            host_trace_lineage_id: None,
            host_lane_key: None,
            canonical_event_family: None,
            native_request_id: None,
            physical_execution_ordinal: None,
            pairing_role: ObservationRole::Result,
            field_provenance: Vec::new(),
            adapter_manifest_ref: "s20-test".into(),
            adapter_revision: 1,
            strong_gate_receipt_ref: None,
            admission: CorrelationAdmission::Unavailable,
            partial_correlation_ref: None,
            possible_duplicate_group_id: None,
        },
        scope_effect_claims: Vec::new(),
        lifecycle: None,
        unsupported_record_classification: None,
        source_role: SourceRole::Assistant,
        content_trust: ContentTrust::AgentClaim,
        capture_completeness: CaptureCompleteness::Complete,
        surface_eligible: true,
        adapter_revision: 1,
        adapter_manifest_ref: "s20-test".into(),
        eligible_event_manifest_ref: "s20-test".into(),
        parser_revision: 1,
        canonicalization_revision: 1,
        event_time_us: Some(i64::try_from(sequence).unwrap()),
        event_time_provenance: None,
        raw_payload: format!("needle-s20 {label}").into_bytes(),
    }
}

#[test]
fn one_tool_schema_and_workspace_forms_are_closed() {
    assert_eq!(MCP_PROTOCOL_VERSION, "2025-11-25");
    let tool = tool_definition();
    assert_eq!(tool["name"], MCP_TOOL_NAME);
    assert_eq!(tool["description"], MCP_TOOL_DESCRIPTION);
    assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    assert_eq!(
        tool["inputSchema"]["properties"]["input"]["maxLength"],
        4096
    );
    assert_eq!(tool["inputSchema"]["properties"]["refs"]["maxItems"], 32);
    assert!(
        serde_json::from_value::<McpToolInput>(serde_json::json!({
            "action": "Forget", "workspace": "@active", "input": "x"
        }))
        .is_err()
    );
    assert!(PublicWorkspace::parse("@active").is_ok());
    assert!(PublicWorkspace::parse("path_hint:/trusted/workspace").is_ok());
    assert!(PublicWorkspace::parse("/trusted/workspace").is_ok());
    assert!(PublicWorkspace::parse("path_hint:relative").is_err());
    assert!(PublicWorkspace::parse("relative/path").is_err());
    assert!(PublicWorkspace::parse("@bound:v1:01234567890123456789012345678901").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_bootstrap_rechecks_claim_trust_and_forgotten_submission() {
    use evertrace_engine::repository::{
        HostTrustDecision, ProbeLimits, RepositoryResolveInput, observe_session_catalog_report,
        probe_repository, resolve_repository,
    };
    use evertrace_store::repository::RepositoryCurrentView;
    use std::{fs, os::unix::fs::PermissionsExt};

    let temp = TempDir::new().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let repository_path = temp.path().join("repository");
    fs::create_dir(&repository_path).unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "--quiet"])
            .arg(&repository_path)
            .status()
            .unwrap()
            .success()
    );
    let evidence = probe_repository(
        &repository_path,
        HostTrustDecision::Trusted,
        &["test:work-permissions".into()],
        1,
        &ProbeLimits::default(),
        &[],
        &[],
    )
    .unwrap();
    let resolution = resolve_repository(&RepositoryResolveInput {
        view: &RepositoryCurrentView::default(),
        evidence: &evidence,
        derived_from_hint: None,
    })
    .unwrap();
    let repository_id = resolution.repositories[0].repository_id;
    let adapter = temp.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/09");
    fs::create_dir_all(&dated).unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
    let session = "019d0000-0000-7000-8000-000000000020";
    let transcript = dated.join(format!("rollout-2026-09-09T00-00-00-{session}.jsonl"));
    fs::write(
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
    let config = adapter.join("config.toml");
    let trust = |level: &str| {
        format!(
            "[projects.{}]\ntrust_level = \"{level}\"\n",
            serde_json::to_string(repository_path.to_str().unwrap()).unwrap()
        )
    };
    fs::write(&config, trust("trusted")).unwrap();
    let report = Arc::new(
        observe_session_catalog_report(transcript.to_str(), session, "tool", None).unwrap(),
    );
    let store = temp.path().join("data");
    let runtime = runtime_snapshot(&store);
    let (handle, writer_task) = spawn_writer(open_writer(&store).await.unwrap(), 8).unwrap();
    handle
        .commit(
            resolution
                .journal_command(1, [0x20; 32], "s20-test-v1")
                .unwrap()
                .unwrap(),
            1,
        )
        .await
        .unwrap();
    let mut input = capture_input("work-permissions", 1, None, Some(repository_id));
    input.session_ref = session.into();
    input.source_kind = EvidenceSourceKind::CodexHook;
    input.observation_role = ObservationRole::Message;
    input.correlation.pairing_role = ObservationRole::Message;
    input.source_role = SourceRole::Host;
    input.content_trust = ContentTrust::Observed;
    input.capture_completeness = CaptureCompleteness::Partial;
    DeviceKeyStore::new(&runtime.device_key_dir)
        .load_or_create()
        .unwrap();
    let mut capture = CaptureRuntime::open(runtime.clone()).unwrap();
    capture.capture(input).unwrap();
    drop(capture);
    EvidenceIngestor::new(runtime.clone(), handle.clone(), [0x20; 32], "s20-test-v1")
        .unwrap()
        .drain_once()
        .await
        .unwrap();
    let reference = source_observation_id(
        &SourceInstanceId::parse("source-s20").unwrap(),
        &SourceRevision::parse("revision-s20").unwrap(),
        &SourceRecordIdentity::parse("work-permissions").unwrap(),
    )
    .unwrap()
    .to_string();
    let bindings = authority(&runtime.device_key_dir);
    let service = McpActionService::open(bindings.clone(), &store, handle.clone(), runtime)
        .await
        .unwrap();
    for (index, revoke) in [false, true].into_iter().enumerate() {
        let original = call("@active", "submission", &[&reference]);
        let grant = bindings
            .issue_with_report(issue(&original, session), Some(Arc::clone(&report)))
            .unwrap();
        if revoke {
            fs::write(&config, trust("untrusted")).unwrap();
        }
        let before = handle.project().await.unwrap();
        let result = service
            .handle(
                &format!("work-read-{index}"),
                McpServiceRequest {
                    request_id: RequestId::new_v7(),
                    action: McpServiceAction::Search,
                    workspace: grant.bound_workspace,
                    input: original.input,
                    refs: original.refs,
                    client_cwd: repository_path.to_str().unwrap().into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            result
                .items
                .iter()
                .any(|item| item.object_ref.as_deref() == Some(&reference)),
            !revoke,
            "{result:?}"
        );
        assert_eq!(handle.project().await.unwrap(), before);
    }
    fs::write(&config, trust("trusted")).unwrap();
    let declaration = serde_json::json!({"kind":"work_annotation","choice":"root",
        "task_id":TaskId::new_v7(),"goal":"new work"})
    .to_string();
    let mut original = call("@active", &declaration, &[&reference]);
    original.action = "add".into();
    let grant = bindings
        .issue_with_report(issue(&original, session), Some(Arc::clone(&report)))
        .unwrap();
    fs::write(&config, trust("untrusted")).unwrap();
    let before = handle.project().await.unwrap();
    let result = service
        .handle(
            "work-revoked",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Add,
                workspace: grant.bound_workspace,
                input: declaration,
                refs: original.refs,
                client_cwd: repository_path.to_str().unwrap().into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(result.status, McpServiceStatus::InvalidInput);
    assert_eq!(
        handle.project().await.unwrap(),
        before,
        "revoked claim wrote Work"
    );
    fs::write(&config, trust("trusted")).unwrap();
    let (atom, _) = atom_command(
        "work-permissions",
        "submitted claim",
        AtomScope::Repository {
            repository_instance_id: repository_id,
        },
        4,
    );
    let JournalPayload::AtomRecorded(value) = &atom.events()[0].payload else {
        panic!()
    };
    let target = evertrace_domain::purge::ObjectDeletionTarget::Atom {
        atom_id: value.atom_id,
    };
    handle.commit(atom, 4).await.unwrap();
    let snapshot = handle.project().await.unwrap();
    let preview = evertrace_store::object_deletion_preview(&snapshot, target).unwrap();
    assert!(!preview.default_retrieval_suppression_ref_hashes.is_empty());
    let forget = evertrace_engine::purge::pending_object_forget_command(
        RequestId::new_v7(),
        &preview,
        &preview.exact_revision_ids,
        preview.deletion_generation,
        5,
        snapshot.frontier,
        [0x20; 32],
    )
    .unwrap();
    handle.commit(forget, 5).await.unwrap();
    assert!(
        handle
            .project()
            .await
            .unwrap()
            .data_rows()
            .any(
                |row| row.object_kind.as_deref() == Some("source_observation")
                    && row.object_id.as_deref() == Some(&reference)
            )
    );
    for action in [McpServiceAction::Search, McpServiceAction::Add] {
        let input = if action == McpServiceAction::Add {
            serde_json::json!({"kind":"work_annotation","choice":"root",
                "task_id":TaskId::new_v7(),"goal":"new work"})
            .to_string()
        } else {
            "submission".into()
        };
        let mut original = call("@active", &input, &[&reference]);
        original.action = if action == McpServiceAction::Add {
            "add"
        } else {
            "search"
        }
        .into();
        let grant = bindings
            .issue_with_report(issue(&original, session), Some(Arc::clone(&report)))
            .unwrap();
        let before = handle.project().await.unwrap();
        let result = service
            .handle(
                "work-suppressed",
                McpServiceRequest {
                    request_id: RequestId::new_v7(),
                    action,
                    workspace: grant.bound_workspace,
                    input,
                    refs: original.refs,
                    client_cwd: repository_path.to_str().unwrap().into(),
                },
            )
            .await
            .unwrap();
        assert!(
            !result
                .items
                .iter()
                .any(|item| item.object_ref.as_deref() == Some(&reference))
        );
        if action == McpServiceAction::Add {
            assert_eq!(result.status, McpServiceStatus::InvalidInput);
        }
        assert_eq!(
            handle.project().await.unwrap(),
            before,
            "rejected source wrote Work"
        );
    }
    drop(service);
    handle.shutdown().await.unwrap();
    writer_task.await.unwrap().unwrap();
}

#[test]
fn claim_is_atomic_exact_replay_safe_and_leaves_no_connection_authority() {
    let temp = TempDir::new().unwrap();
    let authority = Arc::new(authority(&temp.path().join("device")));
    let original = call("@active", "query", &["atom:a", "atom:b"]);
    let grant = authority.issue(issue(&original, "session-a")).unwrap();
    let bound = call(&grant.bound_workspace, "query", &["atom:a", "atom:b"]);
    let left = Arc::clone(&authority);
    let left_call = bound.clone();
    let right = Arc::clone(&authority);
    let right_call = bound.clone();
    let first = std::thread::spawn(move || left.resolve(&left_call));
    let second = std::thread::spawn(move || right.resolve(&right_call));
    let outcomes = [first.join().unwrap(), second.join().unwrap()];
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        authority
            .resolve(&call("@active", "next", &[]))
            .unwrap()
            .mechanism,
        McpScopeMechanism::CwdOnly
    );
    assert_eq!(
        authority
            .resolve(&call("@active", "next", &[]))
            .unwrap()
            .mechanism,
        McpScopeMechanism::CwdOnly
    );

    let reordered = authority.issue(issue(&original, "session-b")).unwrap();
    assert!(
        authority
            .resolve(&call(
                &reordered.bound_workspace,
                "query",
                &["atom:b", "atom:a"]
            ))
            .is_err()
    );
    assert!(
        authority
            .resolve(&call(
                &reordered.bound_workspace,
                "query",
                &["atom:a", "atom:b"]
            ))
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hook_sync_issue_uses_existing_uds_handshake_and_hook_client_kind() {
    let temp = TempDir::new().unwrap();
    let authority = authority(&temp.path().join("device"));
    let server = LocalServer::bind(temp.path(), ServerOptions::new("s20-test")).unwrap();
    let socket = server.socket_path().to_path_buf();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_authority = authority.clone();
    let task = tokio::spawn(server.run_dispatch_with_context(
        shutdown_rx,
        move |context, _request_id, command| {
            let authority = server_authority.clone();
            async move {
                if context.client_kind != ClientKind::Hook {
                    return Err(ErrorCode::Untrusted);
                }
                let Command::IssueMcpBinding(issue) = command else {
                    return Err(ErrorCode::InvalidInput);
                };
                let grant = authority
                    .issue(McpBindingIssue {
                        session_id: issue.session_id,
                        turn_id: issue.turn_id,
                        tool_use_id: issue.tool_use_id,
                        agent_id: issue.agent_id,
                        bound_cwd: issue.bound_cwd,
                        action: issue.original_input.action.as_str().into(),
                        workspace: issue.original_input.workspace,
                        input: issue.original_input.input,
                        refs: issue.original_input.refs,
                        launcher_protocol_revision: issue.launcher_protocol_revision,
                    })
                    .map_err(|_| ErrorCode::Untrusted)?;
                Ok(Response::McpBindingIssued(McpBindingIssuedResponse {
                    bound_workspace: grant.bound_workspace,
                    expires_at_us: grant.expires_at_us,
                }))
            }
        },
    ));
    let original = call("@active", "query", &[]);
    let wire_issue = McpBindingIssueCommand {
        session_id: "session-wire".into(),
        turn_id: "turn-wire".into(),
        tool_use_id: "tool-wire".into(),
        agent_id: None,
        transcript_path: None,
        bound_cwd: None,
        original_input: tool_input(&original),
        launcher_protocol_revision: BINDING_PROTOCOL_REVISION,
    };
    let response = tokio::task::spawn_blocking(move || {
        request_mcp_binding_sync(&socket, "s20-hook", wire_issue, Duration::from_secs(1))
    })
    .await
    .unwrap()
    .unwrap();
    assert!(response.bound_workspace.starts_with("@bound:v1:"));
    assert!(
        authority
            .resolve(&call(&response.bound_workspace, "query", &[]))
            .is_ok()
    );
    shutdown_tx.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_store_scope_union_and_four_actions_preserve_authority_boundaries() {
    use std::os::unix::fs::PermissionsExt;
    let temp = TempDir::new().unwrap();
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let repository_path = temp.path().join("repository").display().to_string();
    let other_path = temp.path().join("other").display().to_string();
    std::fs::create_dir(&repository_path).unwrap();
    std::fs::create_dir(&other_path).unwrap();
    let adapter = temp.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/09");
    std::fs::create_dir_all(&dated).unwrap();
    std::fs::set_permissions(&adapter, std::fs::Permissions::from_mode(0o700)).unwrap();
    let session = "019d0000-0000-7000-8000-000000000021";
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
            "[projects.{}]\ntrust_level = \"trusted\"\n[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(&repository_path).unwrap(),
            serde_json::to_string(&other_path).unwrap()
        ),
    )
    .unwrap();
    let report = evertrace_engine::repository::observe_session_catalog_report(
        transcript.to_str(),
        session,
        "tool",
        None,
    )
    .unwrap();
    let runtime = runtime_snapshot(temp.path());
    let store = temp.path().join("store");
    let writer = open_writer(&store).await.unwrap();
    let (handle, writer_task) = spawn_writer(writer, 8).unwrap();
    let repository_id = RepositoryId::new_v7();
    let other_repository = RepositoryId::new_v7();
    let task_id = TaskId::new_v7();
    let other_task = TaskId::new_v7();
    for (sequence, payload) in [
        (
            1,
            JournalPayload::RepositoryInstanceRecorded(Box::new(repository(
                repository_id,
                &repository_path,
            ))),
        ),
        (
            2,
            JournalPayload::RepositoryInstanceRecorded(Box::new(repository(
                other_repository,
                &other_path,
            ))),
        ),
    ] {
        handle
            .commit(
                JournalCommand::new(
                    CommandId::new_v7(),
                    vec![JournalEventDraft::runtime(
                        sequence,
                        [0x20; 32],
                        "s20-test-v1",
                        payload,
                    )],
                )
                .unwrap(),
                sequence,
            )
            .await
            .unwrap();
    }
    for (sequence, value) in [
        (3, task(task_id, repository_id)),
        (4, task(other_task, other_repository)),
    ] {
        handle
            .commit(
                create_task(
                    WorkCommandContext {
                        command_id: CommandId::new_v7(),
                        occurred_at_us: sequence,
                        effective_config_hash: [0x20; 32],
                        algorithm_revision: "s20-test-v1",
                    },
                    value,
                )
                .unwrap(),
                sequence,
            )
            .await
            .unwrap();
    }
    let key = DeviceKeyStore::new(&runtime.device_key_dir)
        .load_or_create()
        .unwrap();
    let mut capture = CaptureRuntime::open(runtime.clone()).unwrap();
    capture
        .capture(capture_input(
            "task-route",
            1,
            Some(task_id),
            Some(repository_id),
        ))
        .unwrap();
    capture
        .capture(capture_input("repo-route", 2, None, Some(repository_id)))
        .unwrap();
    capture
        .capture(capture_input(
            "unrelated",
            3,
            Some(other_task),
            Some(other_repository),
        ))
        .unwrap();
    drop(capture);
    assert_eq!(
        EvidenceIngestor::new(runtime.clone(), handle.clone(), [0x20; 32], "s20-test-v1")
            .unwrap()
            .drain_once()
            .await
            .unwrap()
            .committed_frames,
        3
    );
    let (task_atom, task_revision) = atom_command(
        "task-route",
        "needle-s20 task continuity",
        AtomScope::Task { task_id },
        5,
    );
    let (repo_atom, repo_revision) = atom_command(
        "repo-route",
        "needle-s20 repository memory",
        AtomScope::Repository {
            repository_instance_id: repository_id,
        },
        6,
    );
    let (unrelated_atom, unrelated_revision) = atom_command(
        "unrelated",
        "needle-s20 unrelated",
        AtomScope::Task {
            task_id: other_task,
        },
        7,
    );
    for (sequence, command) in [(5, task_atom), (6, repo_atom), (7, unrelated_atom)] {
        handle.commit(command, sequence).await.unwrap();
    }
    let projected = handle.project().await.unwrap();
    assert!(
        projected
            .rows
            .iter()
            .any(|row| row.current_revision_id.as_deref()
                == Some(task_revision.to_string().as_str())),
        "{:?}",
        projected
            .rows
            .iter()
            .map(|row| (&row.object_kind, &row.current_revision_id))
            .collect::<Vec<_>>()
    );

    let search_index = SearchIndex::open(&store).await.unwrap();
    let search_rows = search_index.all().await.unwrap();
    assert!(
        search_rows
            .iter()
            .any(|row| row.candidate_id.as_deref() == Some(task_revision.to_string().as_str())),
        "{:?}",
        search_rows
            .iter()
            .map(|row| (
                &row.candidate_id,
                &row.text,
                &row.task_id,
                &row.repository_id,
                &row.lifecycle
            ))
            .collect::<Vec<_>>()
    );
    let task_search_row = search_rows
        .iter()
        .find(|row| row.candidate_id.as_deref() == Some(task_revision.to_string().as_str()))
        .unwrap();
    assert_eq!(
        task_search_row.task_id.as_deref(),
        Some(task_id.to_string().as_str())
    );
    let repo_search_row = search_rows
        .iter()
        .find(|row| row.candidate_id.as_deref() == Some(repo_revision.to_string().as_str()))
        .unwrap();
    assert_eq!(
        repo_search_row.repository_id.as_deref(),
        Some(repository_id.to_string().as_str())
    );
    let search = ProductionSearch::new(search_index)
        .search(SearchContext {
            query_anchor: evertrace_domain::query::QueryAnchor::unavailable(),
            execution: None,
            intent: SearchIntent::StageAssistance,
            raw_query: "needle".into(),
            protected_query: "needle".into(),
            protected_facets: Default::default(),
            query_facets: QueryFacetSet {
                object_kind: None,
                record_states: None,
                capture_completeness: None,
                parse_status: FacetParseStatus::Complete,
                target_anchors: Vec::new(),
                exact_identifiers: Vec::new(),
                condition_literals: Vec::new(),
                relation_requirements: Vec::new(),
                polarity: Polarity::Positive,
                explicit_exclusions: Vec::new(),
                temporal_mode: TemporalMode::Current,
                temporal_qualifiers: Vec::new(),
                quantity_constraints: vec![QuantityConstraint::ResultLimit { limit: 3 }],
                scope_boundary: None,
                source_boundary: None,
                answer_shape: None,
                statement_role: evertrace_domain::query::StatementRole::Unknown,
                lifecycle_boundary: LifecycleBoundary::Any,
            },
            task_id: Some(task_id),
            repository_id: Some(repository_id),
            worktree_id: None,
            suppression: SuppressionSnapshot::Current {
                generation: 0,
                ref_hashes: BTreeSet::new(),
            },
            budget: RetrievalBudget {
                candidates_remaining: 3,
                tokens_remaining: 1_200,
                latency_us_remaining: 30_000_000,
                hops_remaining: 0,
                follow_ups_remaining: 0,
            },
        })
        .await
        .unwrap();
    let candidates = search
        .candidates
        .iter()
        .map(|candidate| candidate.candidate_id.as_str())
        .collect::<BTreeSet<_>>();
    assert!(
        candidates.contains(task_revision.to_string().as_str()),
        "candidates={candidates:?} result={search:?}"
    );
    assert!(
        candidates.contains(repo_revision.to_string().as_str()),
        "{candidates:?}"
    );
    assert!(!candidates.contains(unrelated_revision.to_string().as_str()));

    let service = McpActionService::open(
        McpBindingAuthority::new(key),
        &store,
        handle.clone(),
        runtime.clone(),
    )
    .await
    .unwrap()
    .with_session_report(Arc::new(tokio::sync::RwLock::new(Some(report))));
    let workspace = repository_id.to_string();
    for (case, action, case_workspace, input, refs) in [
        (
            "unregistered_path_add",
            McpServiceAction::Add,
            "/unregistered/repository/path".to_owned(),
            "unbound annotation".to_owned(),
            Vec::new(),
        ),
        (
            "foreign_task",
            McpServiceAction::Add,
            workspace.clone(),
            "foreign task annotation".to_owned(),
            vec![other_task.to_string()],
        ),
        (
            "multiple_tasks",
            McpServiceAction::Add,
            workspace.clone(),
            "ambiguous task annotation".to_owned(),
            vec![task_id.to_string(), other_task.to_string()],
        ),
        (
            "explicit_due",
            McpServiceAction::Search,
            workspace.clone(),
            "@due".to_owned(),
            Vec::new(),
        ),
        (
            "cwd_due",
            McpServiceAction::Search,
            "@active".to_owned(),
            "@due".to_owned(),
            Vec::new(),
        ),
    ] {
        let before = handle.project().await.unwrap();
        let rejected = service
            .handle(
                "connection-actions",
                McpServiceRequest {
                    request_id: RequestId::new_v7(),
                    action,
                    workspace: case_workspace,
                    input,
                    refs,
                    client_cwd: repository_path.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            rejected.status,
            McpServiceStatus::ScopeUnresolved,
            "{case}: {rejected:?}"
        );
        assert_eq!(
            handle.project().await.unwrap(),
            before,
            "{case} wrote state"
        );
    }
    let oversized = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: workspace.clone(),
                input: "x".repeat(4_097),
                refs: Vec::new(),
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(oversized.status, McpServiceStatus::InvalidInput);
    let action_search = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: workspace.clone(),
                input: "needle".into(),
                refs: Vec::new(),
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        action_search.status,
        McpServiceStatus::Ok | McpServiceStatus::Partial
    ));
    assert!(action_search.items.iter().any(|item| {
        item.object_revision_ref.as_deref() == Some(repo_revision.to_string().as_str())
            && item.partition == evertrace_engine::McpItemPartition::Evidence
            && item.authority.as_deref() == Some("agent_inferred")
    }));
    assert!(!action_search.items.iter().any(|item| {
        item.object_revision_ref.as_deref() == Some(unrelated_revision.to_string().as_str())
    }));
    assert!(action_search.next_refs.len() <= 32);
    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    8,
                    [0x20; 32],
                    "s20-test-v1",
                    JournalPayload::DirtyTarget(DirtyTarget {
                        target_kind: DirtyTargetKind::ObjectsProjection,
                        target_id: "unrelated-normal-search-work".into(),
                        algorithm_revision: "s20-test-v1".into(),
                        source_watermark: 7,
                    }),
                )],
            )
            .unwrap(),
            8,
        )
        .await
        .unwrap();
    let after_unrelated_append = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Search,
                workspace: workspace.clone(),
                input: "needle".into(),
                refs: Vec::new(),
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        after_unrelated_append.status,
        McpServiceStatus::Ok | McpServiceStatus::Partial
    ));
    assert!(after_unrelated_append.items.iter().any(|item| {
        item.object_revision_ref.as_deref() == Some(repo_revision.to_string().as_str())
    }));
    let projected = handle.project().await.unwrap();
    let base = projected
        .rows
        .iter()
        .find(|row| row.current_revision_id.as_deref() == Some(repo_revision.to_string().as_str()))
        .and_then(|row| row.payload_json.as_deref())
        .and_then(|payload| serde_json::from_str::<JournalPayload>(payload).ok())
        .and_then(|payload| match payload {
            JournalPayload::AtomRecorded(atom) => Some(*atom),
            _ => None,
        })
        .unwrap();
    let repo_atom_id = base.atom_id;
    let mut successor = base.clone();
    successor.revision_id = RevisionId::new_v7();
    successor.parent_revision_id = Some(base.revision_id);
    successor.value.text = "needle-s20 repository memory successor".into();
    successor.created_at_us = 8;
    base.validate_successor(&successor).unwrap();
    let successor_revision = successor.revision_id;
    handle
        .commit(
            JournalCommand::new(
                CommandId::new_v7(),
                vec![JournalEventDraft::runtime(
                    8,
                    [0x20; 32],
                    "s20-test-v1",
                    JournalPayload::AtomRecorded(Box::new(successor)),
                )],
            )
            .unwrap(),
            8,
        )
        .await
        .unwrap();
    let get = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Get,
                workspace: workspace.clone(),
                input: repo_revision.to_string(),
                refs: Vec::new(),
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(get.status, McpServiceStatus::Ok);
    assert!(
        !get.items.is_empty()
            && get.items[1..]
                .iter()
                .all(|item| item.kind == "evidence_surface")
    );
    assert_eq!(
        get.items[0].partition,
        evertrace_engine::McpItemPartition::Evidence
    );
    assert_eq!(
        get.items[0].object_revision_ref.as_deref(),
        Some(repo_revision.to_string().as_str())
    );
    assert!(
        get.items[0]
            .text
            .as_deref()
            .unwrap()
            .contains("repository memory")
    );
    assert!(!get.items[0].text.as_deref().unwrap().contains("successor"));
    let stable_get = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Get,
                workspace: workspace.clone(),
                input: repo_atom_id.to_string(),
                refs: Vec::new(),
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(stable_get.status, McpServiceStatus::Ok);
    assert!(
        !stable_get.items.is_empty()
            && stable_get.items[1..]
                .iter()
                .all(|item| item.kind == "evidence_surface")
    );
    assert_eq!(
        stable_get.items[0].object_revision_ref.as_deref(),
        Some(successor_revision.to_string().as_str())
    );
    assert!(
        stable_get.items[0]
            .text
            .as_deref()
            .unwrap()
            .contains("repository memory successor")
    );

    let before_add = handle.project().await.unwrap();
    let atom_count = before_add
        .rows
        .iter()
        .filter(|row| row.object_kind.as_deref() == Some("atom_revision"))
        .count();
    let add = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Add,
                workspace: workspace.clone(),
                input: "agent annotation only".into(),
                refs: vec![task_id.to_string()],
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(add.status, McpServiceStatus::Ok);
    assert_eq!(add.completeness, "proposal_only");
    assert_eq!(add.warnings, vec!["pending_human_review"]);
    let add_details: serde_json::Value =
        serde_json::from_str(add.items[0].text.as_deref().unwrap()).unwrap();
    assert_eq!(add_details["authorization_status"], "unverified");
    assert_eq!(add_details["proposal_created"], true);
    let proposal_ref = add_details["proposal_ref"].as_str().unwrap().to_owned();
    assert!(proposal_ref.starts_with("proposal:"));
    assert_eq!(add.next_refs, vec![proposal_ref.clone()]);
    assert!(
        !add.items[0]
            .text
            .as_deref()
            .unwrap()
            .contains("agent annotation only")
    );
    assert!(
        add.items[0]
            .source_revision_ref
            .as_deref()
            .is_some_and(|value| value.starts_with("mcp-v1-"))
    );
    let observation_ref = add.items[0].object_ref.clone().unwrap();
    let after_add = handle.project().await.unwrap();
    assert!(after_add.rows.iter().any(|row| {
        row.object_kind.as_deref() == Some("source_observation")
            && row.object_id.as_deref() == Some(observation_ref.as_str())
    }));
    assert!(after_add.rows.iter().any(|row| {
        row.object_kind.as_deref() == Some("revision_proposal_revision")
            && row.object_id.as_deref() == Some(proposal_ref.as_str())
    }));
    assert!(after_add.rows.iter().any(|row| {
        row.payload_json
            .as_deref()
            .and_then(|value| serde_json::from_str::<JournalPayload>(value).ok())
            .is_some_and(|payload| {
                matches!(payload,
                JournalPayload::SourceReceiptRecorded(receipt)
                    if receipt.source_observation_id.to_string() == observation_ref
                        && receipt.task_id == Some(task_id)
                        && receipt.repository_instance_id == Some(repository_id))
            })
    }));
    assert_eq!(
        after_add
            .rows
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("atom_revision"))
            .count(),
        atom_count
    );

    // Repository-scoped add without an active task_id using a bare absolute path workspace
    let repo_only_add = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Add,
                workspace: repository_path.clone(),
                input:
                    "User preference: always maintain architecture.svg as single source of truth."
                        .into(),
                refs: Vec::new(),
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(repo_only_add.status, McpServiceStatus::Ok);
    assert_eq!(repo_only_add.completeness, "proposal_only");
    let repo_add_details: serde_json::Value =
        serde_json::from_str(repo_only_add.items[0].text.as_deref().unwrap()).unwrap();
    assert_eq!(repo_add_details["proposal_created"], true);
    let repo_proposal_ref = repo_add_details["proposal_ref"].as_str().unwrap();
    let after_repo_add = handle.project().await.unwrap();
    assert!(after_repo_add.rows.iter().any(|row| {
        row.object_kind.as_deref() == Some("revision_proposal_revision")
            && row.object_id.as_deref() == Some(repo_proposal_ref)
    }));
    assert_eq!(
        after_repo_add
            .rows
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("atom_revision"))
            .count(),
        atom_count
    );

    let raw_get = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Get,
                workspace: workspace.clone(),
                input: observation_ref.clone(),
                refs: Vec::new(),
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(raw_get.status, McpServiceStatus::Ok);
    let raw_metadata = raw_get.items[0].text.as_deref().unwrap();
    assert!(raw_metadata.contains("source_observation_recorded"));
    assert!(raw_metadata.contains("agent_claim"));
    assert!(!raw_metadata.contains("agent annotation only"));
    assert_eq!(
        raw_get.items[0].capture_completeness.as_deref(),
        Some("complete")
    );
    assert!(
        raw_get.items[0]
            .source_revision_ref
            .as_deref()
            .is_some_and(|value| value.starts_with("mcp-v1-"))
    );

    let organize_input = format!(
        "{{\"v\":1,\"op\":\"deprecate\",\"target\":\"{repo_atom_id}\",\
         \"expected_revision\":\"{successor_revision}\",\"patch\":{{}},\"reason\":\"manual review\"}}"
    );
    let before_protected = handle.project().await.unwrap();
    let protected = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Organize,
                workspace: workspace.clone(),
                input: format!(
                    "{{\"v\":1,\"op\":\"deprecate\",\"target\":\"{repo_atom_id}\",\
                     \"expected_revision\":\"{successor_revision}\",\
                     \"patch\":{{\"nested\":{{\"authority\":\"user_explicit\"}}}},\"reason\":\"malicious\"}}"
                ),
                refs: vec![observation_ref.clone()],
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(protected.status, McpServiceStatus::Conflict);
    assert_eq!(handle.project().await.unwrap(), before_protected);
    let before_organize = handle.project().await.unwrap();
    let organize = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Organize,
                workspace: workspace.clone(),
                input: organize_input.clone(),
                refs: vec![observation_ref.clone()],
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(organize.status, McpServiceStatus::Ok, "{organize:?}");
    assert_eq!(organize.completeness, "proposal_only");
    let proposal_ref = organize.items[0].object_ref.clone().unwrap();
    let proposal_revision_ref = organize.items[0].object_revision_ref.clone().unwrap();
    assert_eq!(
        organize.items[0].text.as_deref(),
        Some(
            format!(
                "{{\"target\":\"{repo_atom_id}\",\"operation\":\"deprecate\",\"status\":\"pending\"}}"
            )
            .as_str()
        )
    );
    let after_organize = handle.project().await.unwrap();
    assert!(after_organize.rows.iter().any(|row| {
        row.object_kind.as_deref() == Some("revision_proposal_revision")
            && row.object_id.as_deref() == Some(proposal_ref.as_str())
            && row.current_revision_id.as_deref() == Some(proposal_revision_ref.as_str())
            && row.lifecycle.as_deref() == Some("pending")
    }));
    let duplicate = service
        .handle(
            "connection-actions",
            McpServiceRequest {
                request_id: RequestId::new_v7(),
                action: McpServiceAction::Organize,
                workspace: workspace.clone(),
                input: organize_input,
                refs: vec![observation_ref.clone()],
                client_cwd: repository_path.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(duplicate.status, McpServiceStatus::Ok, "{duplicate:?}");
    assert_eq!(duplicate.completeness, "no_delta");
    assert!(duplicate.items.is_empty());
    assert_eq!(duplicate.warnings, ["proposal_no_delta"]);
    assert_eq!(
        handle.project().await.unwrap().frontier,
        after_organize.frontier
    );
    assert_eq!(
        after_organize
            .rows
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("atom_revision"))
            .count(),
        atom_count
    );
    assert_eq!(
        before_organize
            .rows
            .iter()
            .filter(|row| row.object_kind.as_deref() == Some("atom_revision"))
            .count(),
        atom_count
    );

    let mut disabled = repository(repository_id, &repository_path);
    disabled.repository_revision = 2;
    disabled.predecessor_revision = Some(1);
    disabled.recorded_at_us = 9;
    disabled.user_disabled = true;
    let mut event = JournalEventDraft::runtime(
        9,
        [0x20; 32],
        "s20-test-v1",
        JournalPayload::RepositoryInstanceRecorded(Box::new(disabled)),
    );
    event.source_kind = evertrace_store::command::SourceKind::Manual;
    handle
        .commit(
            JournalCommand::new(CommandId::new_v7(), vec![event]).unwrap(),
            9,
        )
        .await
        .unwrap();
    let closed = handle.project().await.unwrap().frontier;
    for (action, input) in [
        (McpServiceAction::Search, "needle".into()),
        (McpServiceAction::Get, task_revision.to_string()),
        (McpServiceAction::Get, repo_revision.to_string()),
    ] {
        let denied = service
            .handle(
                "connection-actions",
                McpServiceRequest {
                    request_id: RequestId::new_v7(),
                    action,
                    workspace: workspace.clone(),
                    input,
                    refs: Vec::new(),
                    client_cwd: repository_path.clone(),
                },
            )
            .await
            .unwrap();
        assert!(
            denied.items.is_empty(),
            "disabled context exposed a scoped asset: {denied:?}"
        );
        assert_eq!(handle.project().await.unwrap().frontier, closed);
    }

    handle.shutdown().await.unwrap();
    writer_task.await.unwrap().unwrap();
    let reopened = open_writer(&store).await.unwrap();
    let snapshot = reopened.project().await.unwrap();
    assert!(snapshot.rows.iter().any(|row| {
        row.object_kind.as_deref() == Some("source_observation")
            && row.object_id.as_deref() == Some(observation_ref.as_str())
    }));
    assert!(snapshot.rows.iter().any(|row| {
        row.object_kind.as_deref() == Some("revision_proposal_revision")
            && row.object_id.as_deref() == Some(proposal_ref.as_str())
            && row.current_revision_id.as_deref() == Some(proposal_revision_ref.as_str())
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_daemon_issue_mcp_binding_bound_cwd_selects_bound_repository_over_plugin_cwd() {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        process::{Command as ProcessCommand, Stdio},
        time::Instant,
    };

    use evertrace_domain::config::EffectiveConfig;
    use evertrace_protocol::{LocalClient, command::McpCallCommand, request_health};

    let temp = TempDir::new().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let bound_repo_dir = temp.path().join("bound-repo");
    let plugin_repo_dir = temp.path().join("plugin-repo");
    fs::create_dir(&bound_repo_dir).unwrap();
    fs::create_dir(&plugin_repo_dir).unwrap();
    let bound_path = bound_repo_dir.display().to_string();
    let plugin_path = plugin_repo_dir.display().to_string();

    let adapter = temp.path().join("adapter");
    let dated = adapter.join("sessions/2026/09/09");
    fs::create_dir_all(&dated).unwrap();
    fs::set_permissions(&adapter, fs::Permissions::from_mode(0o700)).unwrap();
    let session = "019d0000-0000-7000-8000-000000000099";
    let transcript = dated.join(format!("rollout-2026-09-09T00-00-00-{session}.jsonl"));
    fs::write(
        &transcript,
        format!(
            "{}\n",
            serde_json::json!({
                "ordinal": 0,
                "timestamp": "2026-09-09T00:00:00Z",
                "type": "session_meta",
                "payload": {
                    "id": session,
                    "session_id": session,
                    "cwd": bound_path,
                    "originator": "codex_cli_rs",
                    "model_provider": "test",
                    "git": null
                }
            })
        ),
    )
    .unwrap();
    fs::write(
        adapter.join("config.toml"),
        format!(
            "[projects.{}]\ntrust_level = \"trusted\"\n[projects.{}]\ntrust_level = \"trusted\"\n",
            serde_json::to_string(&bound_path).unwrap(),
            serde_json::to_string(&plugin_path).unwrap()
        ),
    )
    .unwrap();

    let data_root = temp.path().join("data");
    let default = EffectiveConfig::default();
    let mut source = default.config().clone();
    source.runtime.data_dir = data_root.to_string_lossy().into_owned();
    source.llm.enabled = false;
    let config = EffectiveConfig::new(source).unwrap();
    let config_path = temp.path().join("evertrace.toml");
    fs::write(&config_path, config.to_toml().unwrap()).unwrap();
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();

    fs::create_dir_all(&data_root).unwrap();
    fs::set_permissions(&data_root, fs::Permissions::from_mode(0o700)).unwrap();
    let runtime = evertrace_engine::publish_recovery_runtime(&data_root, &config, None).unwrap();
    DeviceKeyStore::new(&runtime.device_key_dir)
        .load_or_create()
        .unwrap();
    let writer = open_writer(&data_root).await.unwrap();
    let (handle, writer_task) = spawn_writer(writer, 8).unwrap();

    let bound_repo_id = RepositoryId::new_v7();
    let plugin_repo_id = RepositoryId::new_v7();
    for (seq, repo_val) in [
        (1, repository(bound_repo_id, &bound_path)),
        (2, repository(plugin_repo_id, &plugin_path)),
    ] {
        handle
            .commit(
                JournalCommand::new(
                    CommandId::new_v7(),
                    vec![JournalEventDraft::runtime(
                        seq,
                        config.hash(),
                        "bound-cwd-test-v1",
                        JournalPayload::RepositoryInstanceRecorded(Box::new(repo_val)),
                    )],
                )
                .unwrap(),
                seq,
            )
            .await
            .unwrap();
    }
    let mut capture = CaptureRuntime::open(runtime.clone()).unwrap();
    capture
        .capture(capture_input("bound-ev", 1, None, Some(bound_repo_id)))
        .unwrap();
    capture
        .capture(capture_input("plugin-ev", 2, None, Some(plugin_repo_id)))
        .unwrap();
    drop(capture);
    assert_eq!(
        EvidenceIngestor::new(
            runtime.clone(),
            handle.clone(),
            config.hash(),
            "bound-cwd-test-v1"
        )
        .unwrap()
        .drain_once()
        .await
        .unwrap()
        .committed_frames,
        2
    );
    let (bound_atom_cmd, bound_rev) = atom_command(
        "bound-ev",
        "sharedboundneedle BOUND_REPO_MARKER",
        AtomScope::Repository {
            repository_instance_id: bound_repo_id,
        },
        3,
    );
    let (plugin_atom_cmd, plugin_rev) = atom_command(
        "plugin-ev",
        "sharedboundneedle PLUGIN_REPO_MARKER",
        AtomScope::Repository {
            repository_instance_id: plugin_repo_id,
        },
        4,
    );
    handle.commit(bound_atom_cmd, 3).await.unwrap();
    handle.commit(plugin_atom_cmd, 4).await.unwrap();
    handle.project().await.unwrap();
    handle.shutdown().await.unwrap();
    writer_task.await.unwrap().unwrap();

    struct DaemonGuard(std::process::Child);
    impl Drop for DaemonGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let daemon_bin = evertrace_testkit::harness::package_bin_dir().join("evertraced");
    let mut daemon = DaemonGuard(
        ProcessCommand::new(&daemon_bin)
            .arg("--config")
            .arg(&config_path)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn real evertraced daemon"),
    );
    let socket = data_root.join("runtime/evertraced-v1.sock");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !request_health(&socket, env!("CARGO_PKG_VERSION"), Duration::from_secs(2))
        .await
        .is_ok_and(|h| h.validate())
    {
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "evertraced exited early"
        );
        assert!(
            Instant::now() < deadline,
            "timed out waiting for evertraced socket"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let mut hook = LocalClient::connect(
        &socket,
        "bound-cwd-hook",
        ClientKind::Hook,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let Response::McpBindingIssued(grant) = hook
        .request(
            RequestId::new_v7(),
            Command::IssueMcpBinding(McpBindingIssueCommand {
                session_id: session.into(),
                turn_id: "turn-bound".into(),
                tool_use_id: "tool-bound".into(),
                agent_id: None,
                transcript_path: Some(transcript.to_string_lossy().into_owned()),
                bound_cwd: Some(bound_path.clone()),
                original_input: McpToolInput {
                    action: McpAction::Search,
                    workspace: "@active".into(),
                    input: "sharedboundneedle".into(),
                    refs: Vec::new(),
                },
                launcher_protocol_revision: BINDING_PROTOCOL_REVISION,
            }),
        )
        .await
        .unwrap()
    else {
        panic!("expected McpBindingIssued response");
    };

    let mut mcp = LocalClient::connect(
        &socket,
        "bound-cwd-mcp",
        ClientKind::Mcp,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let Response::McpResult(bound_result) = mcp
        .request(
            RequestId::new_v7(),
            Command::McpCall(McpCallCommand {
                input: McpToolInput {
                    action: McpAction::Search,
                    workspace: grant.bound_workspace,
                    input: "sharedboundneedle".into(),
                    refs: Vec::new(),
                },
                client_cwd: plugin_path.clone(),
            }),
        )
        .await
        .unwrap()
    else {
        panic!("expected McpResult response for bound_cwd search");
    };
    let collect_revs = |result: &evertrace_protocol::envelope::McpResultEnvelope| -> Vec<String> {
        result
            .items
            .normative_constraints
            .iter()
            .chain(&result.items.procedures)
            .chain(&result.items.evidence)
            .filter_map(|item| item.object_revision_ref.clone())
            .collect()
    };
    let bound_revs = collect_revs(&bound_result);
    assert!(
        bound_revs.iter().any(|rev| rev == &bound_rev.to_string()),
        "real daemon must select bound_cwd repository rather than plugin client_cwd: {bound_result:?}"
    );
    assert!(
        bound_revs.iter().all(|rev| rev != &plugin_rev.to_string()),
        "bound_cwd search must not leak plugin client_cwd repository: {bound_result:?}"
    );

    // Control check: an unbound @active call with plugin_path selects plugin_repo, proving bound_cwd drove selection.
    let Response::McpResult(unbound_result) = mcp
        .request(
            RequestId::new_v7(),
            Command::McpCall(McpCallCommand {
                input: McpToolInput {
                    action: McpAction::Search,
                    workspace: "@active".into(),
                    input: "sharedboundneedle".into(),
                    refs: Vec::new(),
                },
                client_cwd: plugin_path,
            }),
        )
        .await
        .unwrap()
    else {
        panic!("expected McpResult response for unbound control search");
    };
    let unbound_revs = collect_revs(&unbound_result);
    assert!(
        unbound_revs
            .iter()
            .any(|rev| rev == &plugin_rev.to_string()),
        "control unbound search should select plugin client_cwd repository: {unbound_result:?}"
    );
    assert!(
        unbound_revs.iter().all(|rev| rev != &bound_rev.to_string()),
        "control unbound search must stay scoped to plugin client_cwd repository: {unbound_result:?}"
    );

    drop(daemon);
}
